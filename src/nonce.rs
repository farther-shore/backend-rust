use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::time::{Duration, SystemTime};

use crate::http_client::{BoxError, Clock};
use crate::usage::{lock, BoxFuture};
use crate::wire;

/// Remembers accepted request ids so a replayed request is refused.
///
/// The default store is in memory, so replay protection covers one process.
/// To cover several replicas, implement this over a shared store (for
/// example Redis `SET key 1 NX EX 610`) and pass it to
/// [`ClientBuilder::nonce_store`](crate::ClientBuilder::nonce_store).
///
/// ```
/// use farthershore_backend::{BoxError, NonceStore};
/// use std::future::Future;
/// use std::pin::Pin;
///
/// struct Shared;
///
/// impl NonceStore for Shared {
///     fn check_and_remember<'a>(
///         &'a self,
///         id: &'a str,
///     ) -> Pin<Box<dyn Future<Output = Result<bool, BoxError>> + Send + 'a>> {
///         Box::pin(async move {
///             // SET {id} 1 NX EX 610; return Ok(true) when the key existed.
///             let _ = id;
///             Ok(false)
///         })
///     }
/// }
/// ```
pub trait NonceStore: Send + Sync + 'static {
    /// Reports whether `id` was already seen within the replay window, and
    /// remembers it if not. An error refuses the request: a store that cannot
    /// answer never lets a request through.
    fn check_and_remember<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<bool, BoxError>>;
}

const DEFAULT_MAX_ENTRIES: usize = 1_000_000;

// A request signed at the far edge of the replay window stays valid for a
// whole window after it is first accepted, so an id is remembered for twice
// the window plus the clock-skew allowance.
const DEFAULT_TTL: Duration =
    Duration::from_secs((2 * (wire::REPLAY_WINDOW_SECONDS + wire::CLOCK_SKEW_SECONDS)) as u64);

const SHARDS: usize = 64;

/// The default, in-process [`NonceStore`]: one million ids, each remembered
/// for 610 seconds (twice the replay window plus the clock-skew allowance).
/// That is room for about 1,600 requests a second, sustained; use
/// [`with_capacity`](Self::with_capacity) for more.
///
/// Ids are spread over independently locked shards, so requests on different
/// cores rarely wait for each other. When a shard is full of unexpired ids it
/// reports every new id as seen, refusing requests rather than forgetting
/// ones it must still reject.
pub struct MemoryNonceStore {
    shard_capacity: usize,
    ttl: Duration,
    clock: Clock,
    hasher: std::collections::hash_map::RandomState,
    shards: Vec<Mutex<MemoryState>>,
}

#[derive(Default)]
struct MemoryState {
    seen: HashMap<String, SystemTime>,
    order: VecDeque<(String, SystemTime)>,
}

impl MemoryNonceStore {
    /// A store with the default limits.
    pub fn new() -> Self {
        Self::with(DEFAULT_MAX_ENTRIES, std::sync::Arc::new(SystemTime::now))
    }

    /// A store that remembers up to `max_entries` ids. Each costs roughly
    /// 200 bytes while it is remembered. Size it for your peak request rate
    /// times 610 seconds.
    pub fn with_capacity(max_entries: usize) -> Self {
        Self::with(max_entries, std::sync::Arc::new(SystemTime::now))
    }

    pub(crate) fn with(max_entries: usize, clock: Clock) -> Self {
        let shards = if max_entries < SHARDS * 16 { 1 } else { SHARDS };
        Self {
            // Ids do not spread perfectly evenly, so each shard gets some slack.
            shard_capacity: if shards == 1 {
                max_entries
            } else {
                max_entries.div_ceil(shards) * 9 / 8
            },
            ttl: DEFAULT_TTL,
            clock,
            hasher: std::collections::hash_map::RandomState::new(),
            shards: (0..shards).map(|_| Mutex::default()).collect(),
        }
    }

    /// The number of ids currently remembered.
    pub fn len(&self) -> usize {
        self.shards.iter().map(|shard| lock(shard).seen.len()).sum()
    }

    /// Whether no id is remembered.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn check(&self, id: &str) -> bool {
        use std::hash::BuildHasher as _;
        let now = (self.clock)();
        let expired = |at: SystemTime| now.duration_since(at).unwrap_or(Duration::ZERO) >= self.ttl;
        let shard = (self.hasher.hash_one(id) as usize) % self.shards.len();
        let mut state = lock(&self.shards[shard]);
        if let Some(previous) = state.seen.get(id) {
            if !expired(*previous) {
                return true;
            }
            state.seen.remove(id);
        }
        while let Some((oldest, at)) = state.order.front() {
            if !expired(*at) {
                break;
            }
            // An id that expired and was accepted again has a newer entry
            // later in the queue; only the entry that matches the stored time
            // owns the id.
            if state.seen.get(oldest) == Some(at) {
                let oldest = oldest.clone();
                state.seen.remove(&oldest);
            }
            state.order.pop_front();
        }
        if state.seen.len() >= self.shard_capacity {
            return true;
        }
        state.seen.insert(id.to_owned(), now);
        state.order.push_back((id.to_owned(), now));
        false
    }
}

impl Default for MemoryNonceStore {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for MemoryNonceStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemoryNonceStore")
            .field("len", &self.len())
            .finish_non_exhaustive()
    }
}

impl NonceStore for MemoryNonceStore {
    fn check_and_remember<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<bool, BoxError>> {
        let seen = self.check(id);
        Box::pin(async move { Ok(seen) })
    }
}

/// Admits at most one configuration refresh per key per window, so a flood of
/// requests naming unknown routes cannot fan out to the platform.
pub(crate) struct RefreshLimiter {
    window: Duration,
    max_keys: usize,
    clock: Clock,
    state: Mutex<(HashMap<String, SystemTime>, VecDeque<String>)>,
}

impl RefreshLimiter {
    pub(crate) fn new(clock: Clock) -> Self {
        Self {
            window: Duration::from_secs(30),
            max_keys: 64,
            clock,
            state: Mutex::default(),
        }
    }

    pub(crate) fn try_acquire(&self, key: &str) -> bool {
        let now = (self.clock)();
        let mut state = lock(&self.state);
        let (last, order) = &mut *state;
        if let Some(previous) = last.get(key) {
            if now.duration_since(*previous).unwrap_or(Duration::ZERO) < self.window {
                return false;
            }
            order.retain(|existing| existing != key);
        }
        last.insert(key.to_owned(), now);
        order.push_back(key.to_owned());
        while order.len() > self.max_keys {
            if let Some(oldest) = order.pop_front() {
                last.remove(&oldest);
            }
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn clock() -> (Clock, Arc<Mutex<SystemTime>>) {
        let now = Arc::new(Mutex::new(
            SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000),
        ));
        let shared = Arc::clone(&now);
        (Arc::new(move || *lock(&shared)), now)
    }

    fn advance(now: &Arc<Mutex<SystemTime>>, seconds: u64) {
        *lock(now) += Duration::from_secs(seconds);
    }

    #[test]
    fn an_id_is_accepted_once_until_it_expires() {
        let (clock, now) = clock();
        let store = MemoryNonceStore::with(10, clock);
        assert!(!store.check("a"));
        assert!(store.check("a"));
        advance(&now, 609);
        assert!(store.check("a"));
        advance(&now, 1);
        assert!(!store.check("a"));
        assert_eq!(store.len(), 1);
    }

    #[test]
    fn a_full_store_refuses_new_ids_instead_of_forgetting() {
        let (clock, now) = clock();
        let store = MemoryNonceStore::with(2, clock);
        assert!(!store.check("a"));
        assert!(!store.check("b"));
        assert!(store.check("c"));
        assert!(store.check("a"));
        advance(&now, 610);
        assert!(!store.check("c"));
        assert_eq!(store.len(), 1);
    }

    #[test]
    fn expiry_does_not_evict_an_id_accepted_again() {
        let (clock, now) = clock();
        let store = MemoryNonceStore::with(10, clock);
        assert!(!store.check("a"));
        advance(&now, 610);
        assert!(!store.check("a"));
        advance(&now, 10);
        assert!(!store.check("b"));
        assert!(store.check("a"));
    }

    #[test]
    fn the_limiter_admits_one_refresh_per_key_per_window() {
        let (clock, now) = clock();
        let limiter = RefreshLimiter::new(clock);
        assert!(limiter.try_acquire("route:a"));
        assert!(!limiter.try_acquire("route:a"));
        assert!(limiter.try_acquire("route:b"));
        advance(&now, 30);
        assert!(limiter.try_acquire("route:a"));
        for i in 0..64 {
            assert!(limiter.try_acquire(&format!("route:{i}")));
        }
        assert!(limiter.try_acquire("route:a"));
    }
}

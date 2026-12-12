//! The one way the SDK calls builder warning code.

use std::sync::Arc;

/// Where the SDK's warnings go (the client's configured warning sink).
pub(crate) type Warn = Arc<dyn Fn(&str) + Send + Sync>;

/// Every builder warning goes through here. A panicking sink is caught, so
/// builder code can never change an SDK outcome; callers settle custody and
/// publish outcomes before calling.
pub(crate) fn safe_warn(warn: &Warn, message: &str) {
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| warn(message)));
    if let Err(payload) = result {
        // Dropping a panic payload runs builder code that may panic again,
        // outside this catch; leak it instead.
        std::mem::forget(payload);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct PanicsOnDrop;

    impl Drop for PanicsOnDrop {
        fn drop(&mut self) {
            panic!("payload drop panicked");
        }
    }

    #[test]
    fn a_panic_payload_that_panics_on_drop_stays_inside_the_boundary() {
        let warn: Warn = Arc::new(|_| std::panic::panic_any(PanicsOnDrop));
        let escaped =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| safe_warn(&warn, "warning")));
        assert!(escaped.is_ok());
    }
}

//! The one way the SDK calls builder code whose failure must not change an
//! SDK outcome: warning sinks, webhook handlers and webhook observers.

use std::fmt::Write;
use std::future::Future;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::Arc;
use std::task::Poll;

/// Where the SDK's warnings go (the client's configured warning sink).
pub(crate) type Warn = Arc<dyn Fn(&str) + Send + Sync>;

/// The sink of a client that sets none: the `log` facade.
pub(crate) fn default_warn() -> Warn {
    Arc::new(|message| log::warn!(target: "farthershore", "{message}"))
}

/// Every builder warning goes through here. A panicking sink is caught, so
/// builder code can never change an SDK outcome; callers settle custody and
/// publish outcomes before calling.
pub(crate) fn safe_warn(warn: &Warn, message: &str) {
    let _ = contain(|| warn(message));
}

const MAX_NAME_CHARS: usize = 64;

/// A name a builder supplied, for a warning: in double quotes, on one line,
/// and cut to its first 64 characters.
pub(crate) fn quoted(name: &str) -> String {
    let mut text: String = name.chars().take(MAX_NAME_CHARS).collect();
    if text.len() < name.len() {
        text.push('…');
    }
    // JSON escapes the quote, the backslash and the controls below U+0020.
    let json = serde_json::Value::from(text).to_string();
    let mut quoted = String::with_capacity(json.len());
    for character in json.chars() {
        // What JSON leaves as it is and a log would still break a line on.
        if matches!(character, '\u{7f}'..='\u{9f}' | '\u{2028}' | '\u{2029}') {
            let _ = write!(quoted, "\\u{:04x}", u32::from(character));
        } else {
            quoted.push(character);
        }
    }
    quoted
}

/// Several such names, as a warning lists them.
pub(crate) fn quoted_list<S: AsRef<str>>(names: &[S]) -> String {
    let names: Vec<String> = names.iter().map(|name| quoted(name.as_ref())).collect();
    names.join(", ")
}

/// Runs builder code. An error says that it panicked, and with what message.
pub(crate) fn contain<T>(call: impl FnOnce() -> T) -> Result<T, String> {
    match catch_unwind(AssertUnwindSafe(call)) {
        Ok(value) => Ok(value),
        Err(payload) => {
            let message = payload
                .downcast_ref::<&str>()
                .copied()
                .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
                .map_or_else(|| "panicked".to_owned(), |text| format!("panicked: {text}"));
            // Dropping a panic payload runs builder code that may panic
            // again, outside this catch; leak it instead.
            std::mem::forget(payload);
            Err(message)
        }
    }
}

/// Runs a builder's future to its end, as [`contain`] does a call.
pub(crate) async fn contain_future<F: Future>(future: F) -> Result<F::Output, String> {
    let mut future = std::pin::pin!(future);
    std::future::poll_fn(move |cx| match contain(|| future.as_mut().poll(cx)) {
        Ok(Poll::Pending) => Poll::Pending,
        Ok(Poll::Ready(value)) => Poll::Ready(Ok(value)),
        Err(panicked) => Poll::Ready(Err(panicked)),
    })
    .await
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
    fn a_name_is_quoted_on_one_line_and_cut_to_64_characters() {
        assert_eq!(quoted("report.exported"), "\"report.exported\"");
        assert_eq!(quoted("a\"b\\c"), r#""a\"b\\c""#);
        assert_eq!(
            quoted("a\nb\tc\u{7f}d\u{85}e\u{2028}f\u{2029}g"),
            r#""a\nb\tc\u007fd\u0085e\u2028f\u2029g""#
        );
        assert_eq!(quoted(&"é".repeat(64)), format!("\"{}\"", "é".repeat(64)));
        assert_eq!(quoted(&"é".repeat(65)), format!("\"{}…\"", "é".repeat(64)));
        assert_eq!(quoted_list(&["Title", "note"]), r#""Title", "note""#);
        assert_eq!(quoted_list::<&str>(&[]), "");
    }

    #[test]
    fn a_panic_payload_that_panics_on_drop_stays_inside_the_boundary() {
        let warn: Warn = Arc::new(|_| std::panic::panic_any(PanicsOnDrop));
        let escaped =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| safe_warn(&warn, "warning")));
        assert!(escaped.is_ok());
    }
}

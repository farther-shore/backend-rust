use http::Method;

const WILDCARD: &str = "*";
const READ: &str = "read";
const WRITE: &str = "write";

/// Whether the granted permissions satisfy the required one: by the global
/// `"*"` grant, by the exact key, or by `"<subject>:*"`. A required
/// `"<subject>:*"` is satisfied by any grant on that subject.
///
/// This is the pure rule. Use
/// [`Context::has_permission`](crate::Context::has_permission) to check a
/// request: it also denies a request that has no permission set at all.
///
/// ```
/// use farthershore_backend::permission_satisfies;
///
/// assert!(permission_satisfies("widgets:write", &["widgets:*"]));
/// assert!(!permission_satisfies("widgets:write", &["widgets:read"]));
/// ```
#[must_use]
pub fn permission_satisfies<S: AsRef<str>>(required: &str, granted: &[S]) -> bool {
    let has = |key: &str| granted.iter().any(|grant| grant.as_ref() == key);
    if has(WILDCARD) || has(required) {
        return true;
    }
    let Some((subject, verb)) = required.split_once(':') else {
        return false;
    };
    // A literal "*" subject never takes the subject-wildcard rule: only the
    // bare "*" grant is global.
    if subject.is_empty() || verb.is_empty() || subject == WILDCARD {
        return false;
    }
    if has(&format!("{subject}:{WILDCARD}")) {
        return true;
    }
    verb == WILDCARD
        && granted.iter().any(|grant| {
            grant
                .as_ref()
                .strip_prefix(subject)
                .is_some_and(|rest| rest.starts_with(':'))
        })
}

/// The conventional permission for a subject and an HTTP method:
/// `"<subject>:read"` for GET, HEAD and OPTIONS, and `"<subject>:write"` for
/// everything else.
///
/// A method is compared by name, ignoring case.
///
/// ```
/// use farthershore_backend::{route_permission, Method};
///
/// assert_eq!(route_permission("widgets", &Method::GET), "widgets:read");
/// assert_eq!(route_permission("widgets", &Method::DELETE), "widgets:write");
/// ```
#[must_use]
pub fn route_permission(subject: &str, method: &Method) -> String {
    let reads = [Method::GET, Method::HEAD, Method::OPTIONS]
        .iter()
        .any(|read| method.as_str().eq_ignore_ascii_case(read.as_str()));
    let verb = if reads { READ } else { WRITE };
    format!("{subject}:{verb}")
}

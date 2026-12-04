use http::Method;

const WILDCARD: &str = "*";
const READ: &str = "read";
const WRITE: &str = "write";

/// Whether the granted permissions satisfy the required one: by the global
/// `"*"` grant, by the exact key, or by `"<subject>:*"`. A required
/// `"<subject>:*"` is satisfied by any valid grant on that subject.
/// Malformed requirements are denied and malformed grants are ignored.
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
    let required_parts = permission_parts(required);
    if required != WILDCARD && required_parts.is_none() {
        return false;
    }
    granted.iter().any(|grant| {
        let grant = grant.as_ref();
        if grant == WILDCARD {
            return true;
        }
        match (required_parts, permission_parts(grant)) {
            (Some((subject, verb)), Some((grant_subject, grant_verb))) => {
                subject == grant_subject
                    && (verb == WILDCARD || grant_verb == WILDCARD || grant_verb == verb)
            }
            _ => false,
        }
    })
}

fn permission_parts(token: &str) -> Option<(&str, &str)> {
    let (subject, verb) = token.split_once(':')?;
    if subject.is_empty() || subject == WILDCARD || verb.is_empty() {
        return None;
    }
    Some((subject, verb))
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

#[cfg(test)]
mod tests {
    use super::permission_satisfies;

    #[test]
    fn malformed_permissions_are_inert() {
        for token in ["", "reports", ":read", "reports:", "*:read", "*:*"] {
            assert!(!permission_satisfies(token, &["*", token]), "{token}");
            assert!(!permission_satisfies("reports:*", &[token]), "{token}");
        }
        assert!(permission_satisfies("reports:*", &["reports:read:detail"]));
        assert!(!permission_satisfies(
            "reports:read:detail",
            &["reports:read"]
        ));
    }
}

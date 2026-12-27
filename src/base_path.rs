//! The path a backend is served under, which the gateway does not sign.
//!
//! The gateway signs the path the customer called and sends the request to the
//! backend's origin joined with that path. A backend whose origin has a path of
//! its own receives a longer path than the one signed, unless its host removes
//! the prefix on the way.

use crate::{Error, ErrorCode};

/// Refuses a base path that is not whole segments after a leading slash.
pub(crate) fn validate(base_path: &str) -> Result<(), Error> {
    let valid = base_path.strip_prefix('/').is_some_and(|rest| {
        rest.split('/').all(|segment| {
            !matches!(segment, "" | "." | "..")
                && !segment.contains(|c: char| !c.is_ascii_graphic() || c == '?' || c == '#')
        })
    });
    if valid {
        return Ok(());
    }
    Err(Error::new(
        ErrorCode::InvalidConfiguration,
        format!(
            "{base_path:?} is not the path of this backend's origin, such as \"/api\": \
             it starts with a slash, does not end with one, and is percent-encoded \
             as in the URL"
        ),
    ))
}

/// The path without the base path. One that lacks it is returned unchanged.
pub(crate) fn without<'a>(base_path: Option<&str>, path: &'a str) -> &'a str {
    match base_path.and_then(|base| path.strip_prefix(base)) {
        Some("") => "/",
        Some(rest) if rest.starts_with('/') => rest,
        _ => path,
    }
}

//! Compares the routes an app serves with the routes its business declares.

use std::cmp::Reverse;
use std::collections::HashSet;

use http::Method;
use serde::Serialize;

use crate::client::Client;
use crate::error::Error;
use crate::platform::Config;
use crate::wire;

/// The methods a business can declare a route for.
const METHODS: [Method; 7] = [
    Method::GET,
    Method::HEAD,
    Method::POST,
    Method::PUT,
    Method::PATCH,
    Method::DELETE,
    Method::OPTIONS,
];
const ANY_METHOD: &str = "*";

/// A parameter that matches the rest of the path, in the platform's form.
const REST: &str = "{__fs_rest}";
const SINGLE: &str = "{splat}";
/// How an actix-web route spells the pattern of such a parameter.
const REST_PATTERN: &str = ".*";

/// The platform orders routes the way JavaScript's default string comparison
/// does, which is not code-point order: punctuation sorts before digits and
/// letters, and a letter's case only breaks ties. This is that order for
/// printable ASCII.
const ORDER: &str = " _-,;:!?.'\"()[]{}@*/\\&#%`^+<=>|~$0123456789abcdefghijklmnopqrstuvwxyz";
/// Where a character outside [`ORDER`] sorts: after all of it.
const OUTSIDE_ORDER: u32 = 1000;

/// What [`Client::ready_with_routes`] found.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct RouteReport {
    /// The app serves exactly the routes the business declares.
    pub in_sync: bool,
    /// A difference was reported to the platform.
    pub reported_drift: bool,
    /// Declared routes that were waiting for a backend to serve them, and
    /// that this one was found to serve.
    pub confirmed_route_ids: Vec<String>,
    /// Why the platform could not be told, when it could not.
    pub report_error: Option<String>,
}

/// One served route in the platform's form.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize)]
struct Served {
    method: String,
    path: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Confirmation<'a> {
    backend_id: &'a str,
    lock_version: i64,
    served_route_ids: &'a [String],
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Drift<'a> {
    backend_id: &'a str,
    lock_version: i64,
    reflected_surface_hash: &'a str,
    routes: &'a [Served],
}

impl Client {
    /// Does what [`ready`](Self::ready) does, and compares the routes this
    /// app serves with the ones its business declares.
    ///
    /// A router cannot be asked for its routes, so pass them, with the paths
    /// as you gave them to it: `/items/{id}`, `/files/{*path}` (axum) and
    /// `/files/{path:.*}` (actix-web) are understood. A declared route that was
    /// waiting to be served is confirmed, and a difference is reported to the
    /// platform, where you see it before a customer reaches a route that is
    /// declared but not served.
    ///
    /// ```no_run
    /// use farthershore_backend::{Client, Method};
    ///
    /// # async fn start(fs: Client) -> Result<(), farthershore_backend::Error> {
    /// let report = fs
    ///     .ready_with_routes([
    ///         (Method::POST, "/v1/widgets"),
    ///         (Method::GET, "/v1/widgets/{id}"),
    ///     ])
    ///     .await?;
    /// if !report.in_sync {
    ///     log::warn!("this app does not serve the routes its business declares");
    /// }
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// Only when the configuration cannot be loaded, as for
    /// [`ready`](Self::ready). A difference, or a report the platform did not
    /// take, is told in the [`RouteReport`] and never stops an app from
    /// starting.
    pub async fn ready_with_routes<P: AsRef<str>>(
        &self,
        routes: impl IntoIterator<Item = (Method, P)>,
    ) -> Result<RouteReport, Error> {
        let served = canonical(
            routes
                .into_iter()
                .map(|(method, path)| (method, self.public_path(path.as_ref()).to_owned())),
        );
        let config = self.shared.config.current().await?;
        let report = self.reconcile(&config, &served).await;
        self.shared.report_health(wire::HEALTH_READY).await;
        Ok(report)
    }

    async fn reconcile(&self, config: &Config, served: &[Served]) -> RouteReport {
        let reflected = surface_hash(served);
        let in_sync = reflected == config.lock.surface_hash;
        let found: HashSet<(&str, &str)> = served
            .iter()
            .map(|route| (route.method.as_str(), route.path.as_str()))
            .collect();
        let confirmed: Vec<String> = config
            .routes
            .iter()
            .filter(|route| route.pending && !route.id.is_empty())
            .filter(|route| {
                found.contains(&(
                    route.method.to_ascii_uppercase().as_str(),
                    route.path.as_str(),
                ))
            })
            .map(|route| route.id.clone())
            .collect();
        match self
            .report_routes(config, served, &reflected, &confirmed, in_sync)
            .await
        {
            Ok(()) => RouteReport {
                in_sync,
                reported_drift: !in_sync,
                confirmed_route_ids: confirmed,
                report_error: None,
            },
            Err(error) => RouteReport {
                in_sync,
                report_error: Some(error),
                ..RouteReport::default()
            },
        }
    }

    async fn report_routes(
        &self,
        config: &Config,
        served: &[Served],
        reflected: &str,
        confirmed: &[String],
        in_sync: bool,
    ) -> Result<(), String> {
        let backend_id = &config.identity.backend_id;
        let lock_version = config.lock.version();
        if !confirmed.is_empty() {
            let confirmation = Confirmation {
                backend_id,
                lock_version,
                served_route_ids: confirmed,
            };
            self.post_report(wire::HEALTH_PATH, &confirmation).await?;
        }
        if !in_sync {
            let drift = Drift {
                backend_id,
                lock_version,
                reflected_surface_hash: reflected,
                routes: served,
            };
            self.post_report(wire::DRIFT_PATH, &drift).await?;
        }
        Ok(())
    }

    async fn post_report(&self, path: &str, report: &impl Serialize) -> Result<(), String> {
        let payload = serde_json::to_value(report).map_err(|error| error.to_string())?;
        self.shared.post_runtime(path, &payload).await
    }
}

/// The served routes, each once, in the platform's form and the order given.
fn canonical<P: AsRef<str>>(routes: impl IntoIterator<Item = (Method, P)>) -> Vec<Served> {
    let mut seen = HashSet::new();
    routes
        .into_iter()
        .filter(|(method, _)| METHODS.contains(method))
        .map(|(method, path)| Served {
            method: method.as_str().to_owned(),
            path: normalize_path(&without_patterns(path.as_ref())),
        })
        .filter(|route| seen.insert(route.clone()))
        .collect()
}

/// Reduces a router's own parameter syntax to a plain name: `{id:\d+}`
/// becomes `{id}`, and `{*path}` or `{path:.*}`, which match the rest of the
/// path, become the platform's [`REST`].
fn without_patterns(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    let mut rest = path;
    while let Some((before, parameter)) = rest.split_once('{') {
        let Some(end) = closing_brace(parameter) else {
            break;
        };
        out.push_str(before);
        let (name, pattern) = parameter[..end]
            .split_once(':')
            .unwrap_or((&parameter[..end], ""));
        if name.starts_with('*') || pattern == REST_PATTERN {
            out.push_str(REST);
        } else {
            out.push('{');
            out.push_str(name);
            out.push('}');
        }
        rest = &parameter[end + 1..];
    }
    out.push_str(rest);
    out
}

/// Where the parameter that was just opened ends. A pattern may hold braces
/// of its own.
fn closing_brace(parameter: &str) -> Option<usize> {
    let mut depth = 1;
    for (index, character) in parameter.char_indices() {
        match character {
            '{' => depth += 1,
            '}' => depth -= 1,
            _ => {}
        }
        if depth == 0 {
            return Some(index);
        }
    }
    None
}

/// Writes a route path the way the platform does: `/items/{id}`.
fn normalize_path(path: &str) -> String {
    if path.is_empty() || path == "/" {
        return "/".to_owned();
    }
    let segments: Vec<String> = path
        .split('/')
        .filter(|segment| !segment.is_empty())
        .map(normalize_segment)
        .collect();
    let joined = segments.join("/");
    if path.starts_with('/') {
        return format!("/{joined}");
    }
    joined
}

fn normalize_segment(segment: &str) -> String {
    match segment {
        "**" => return REST.to_owned(),
        "*" => return SINGLE.to_owned(),
        _ => {}
    }
    let name = segment.strip_prefix(':').or_else(|| {
        segment
            .strip_prefix('[')
            .and_then(|rest| rest.strip_suffix(']'))
    });
    name.map_or_else(|| segment.to_owned(), |name| format!("{{{name}}}"))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Segment {
    Literal,
    Greedy,
    Parameter,
}

fn segment_kind(segment: &str) -> Segment {
    let enclosed = |open: char, close: char| {
        segment.len() >= 3 && segment.starts_with(open) && segment.ends_with(close)
    };
    if segment == "**" || segment == REST {
        return Segment::Greedy;
    }
    if segment == "*" || (segment.starts_with(':') && segment.len() >= 2) {
        return Segment::Parameter;
    }
    if enclosed('{', '}') || enclosed('[', ']') {
        return Segment::Parameter;
    }
    Segment::Literal
}

type Collation = (Vec<u32>, Vec<bool>);

fn collation(text: &str) -> Collation {
    let rank = |character: char| {
        let mut lower = character.to_lowercase();
        let folded = lower.next().filter(|_| lower.next().is_none());
        folded
            .and_then(|folded| ORDER.chars().position(|known| known == folded))
            .map_or(OUTSIDE_ORDER + u32::from(character), |rank| rank as u32)
    };
    (
        text.chars().map(rank).collect(),
        text.chars().map(char::is_uppercase).collect(),
    )
}

/// The platform's route order: more literal segments first, then fewer that
/// match the rest of the path, then more segments, then an exact method, then
/// method and path as text.
fn precedence(
    route: &Served,
) -> (
    Reverse<usize>,
    usize,
    Reverse<usize>,
    bool,
    Collation,
    Collation,
) {
    let kinds: Vec<Segment> = route
        .path
        .split('/')
        .filter(|segment| !segment.is_empty())
        .map(segment_kind)
        .collect();
    let count = |kind: Segment| kinds.iter().filter(|found| **found == kind).count();
    (
        Reverse(count(Segment::Literal)),
        count(Segment::Greedy),
        Reverse(kinds.len()),
        route.method == ANY_METHOD,
        collation(&route.method),
        collation(&route.path),
    )
}

/// Hashes a set of routes the way the platform hashes a business's routes.
fn surface_hash(routes: &[Served]) -> String {
    let mut ordered: Vec<&Served> = routes.iter().collect();
    ordered.sort_by_cached_key(|route| precedence(route));
    let lines: Vec<String> = ordered
        .iter()
        .map(|route| format!("{} {}", route.method.to_uppercase(), route.path))
        .collect();
    let encoded = serde_json::Value::from(lines).to_string();
    format!("sha256:{}", wire::sha256_hex(encoded.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(serde::Deserialize)]
    struct Surface {
        cases: Vec<Case>,
        sorted: Vec<String>,
    }

    #[derive(serde::Deserialize)]
    struct Case {
        routes: Vec<(String, String)>,
        hash: String,
    }

    fn surface() -> Surface {
        serde_json::from_str(include_str!("../tests/data/route-surface.json")).unwrap()
    }

    #[test]
    fn every_shared_route_surface_hashes_alike() {
        let cases = surface().cases;
        assert_eq!(cases.len(), 453);
        for (index, case) in cases.iter().enumerate() {
            let routes: Vec<Served> = case
                .routes
                .iter()
                .map(|(method, path)| Served {
                    method: method.clone(),
                    path: path.clone(),
                })
                .collect();
            assert_eq!(surface_hash(&routes), case.hash, "case {index}");
        }
    }

    #[test]
    fn text_sorts_the_way_the_platform_sorts_it() {
        let expected = surface().sorted;
        assert_eq!(expected.len(), 400);
        let mut sorted = expected.clone();
        sorted.reverse();
        sorted.sort_by_cached_key(|text| collation(text));
        assert_eq!(sorted, expected);
    }

    #[test]
    fn paths_are_written_the_platforms_way() {
        for (given, expected) in [
            ("", "/"),
            ("/", "/"),
            ("/v1//widgets/", "/v1/widgets"),
            ("v1/widgets", "v1/widgets"),
            ("/items/:id", "/items/{id}"),
            ("/items/[id]", "/items/{id}"),
            ("/items/{id}", "/items/{id}"),
            ("/files/*", "/files/{splat}"),
            ("/files/**", "/files/{__fs_rest}"),
            ("/files/{*path}", "/files/{__fs_rest}"),
            ("/files/{path:.*}", "/files/{__fs_rest}"),
            (r"/years/{year:\d{4}}/x", "/years/{year}/x"),
            ("/a/{id:[^/]+}/b", "/a/{id}/b"),
            ("/a/{open", "/a/{open"),
        ] {
            let served = canonical([(Method::GET, given)]);
            assert_eq!(served[0].path, expected, "{given}");
        }
    }

    #[test]
    fn a_route_is_listed_once_and_only_for_a_declarable_method() {
        let served = canonical([
            (Method::GET, "/a/:id"),
            (Method::GET, "/a/{id}"),
            (Method::TRACE, "/a/{id}"),
            (Method::POST, "/a/{id}"),
        ]);
        let methods: Vec<_> = served.iter().map(|route| route.method.as_str()).collect();
        assert_eq!(methods, ["GET", "POST"]);
    }
}

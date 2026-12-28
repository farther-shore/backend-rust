//! Keeps the crate's structure: which modules may depend on which, what the
//! framework integrations may reach, what the core depends on, and how long
//! a file may grow. A new module must be placed in `LAYERS` to pass.

// The limits on library code do not apply to test drivers, which should
// fail loudly.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

/// Every module and its layer. A module may depend only on modules in a
/// lower layer.
const LAYERS: &[(&str, u8)] = &[
    ("vocabulary", 0),
    ("names", 0),
    ("signing", 2),
    ("warning", 0),
    ("wire", 0),
    ("instant", 0),
    ("error", 1),
    ("usage", 5),
    ("post_stream", 6),
    ("tracked", 5),
    ("usage_totals", 0),
    ("properties", 1),
    ("reporter_phase", 1),
    ("request_analytics", 6),
    ("events", 4),
    ("costs", 3),
    ("analytics_id", 1),
    ("analytics_json", 0),
    ("webhook_types", 2),
    ("http_client", 3),
    ("permissions", 3),
    ("claims", 3),
    ("request", 6),
    ("nonce", 4),
    ("platform", 4),
    ("webhook_envelope", 5),
    ("webhook_signature", 7),
    ("webhooks", 8),
    ("base_path", 9),
    ("shared", 9),
    ("context", 10),
    ("events_report", 10),
    ("verify", 11),
    ("webhook_receiver", 11),
    ("client", 12),
    ("background_usage", 13),
    ("routes", 13),
    ("track", 13),
    ("integration", 13),
    ("tower", 14),
    ("actix", 14),
    ("axum", 15),
    ("testing", 15),
];

/// The framework integrations, and the only modules each may name. Anything
/// else they use must come from the crate root: the public API.
const INTEGRATIONS: &[(&str, &[&str])] = &[
    ("tower", &["integration", "webhooks"]),
    ("actix", &["integration", "webhooks"]),
    ("axum", &["integration", "tower"]),
];

/// What the crate depends on with no feature enabled.
const CORE_DEPENDENCIES: &[&str] = &[
    "arc-swap",
    "base64",
    "bytes",
    "ed25519-dalek",
    "getrandom",
    "hmac",
    "http",
    "httpdate",
    "log",
    "serde",
    "serde_json",
    "sha2",
    "tokio",
];

/// The most lines of non-test code a file may hold.
const MAX_LINES: usize = 800;

fn root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

/// Removes a file's unit-test module, wherever it sits, and keeps the rest.
fn without_tests(source: &str) -> String {
    let Some((before, tests)) = source.split_once("\n#[cfg(test)]\nmod tests {") else {
        return source.to_owned();
    };
    let after = tests.split_once("\n}\n").map_or("", |(_, after)| after);
    format!("{before}\n{after}")
}

/// A source file's code: no comments, and without its unit tests.
fn code_of(module: &str) -> String {
    let source = fs::read_to_string(root().join("src").join(format!("{module}.rs"))).unwrap();
    without_tests(&source)
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n")
}

fn collect(directory: &Path, prefix: &str, found: &mut Vec<String>) {
    for entry in fs::read_dir(directory).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name().into_string().unwrap();
        if entry.file_type().unwrap().is_dir() {
            collect(&entry.path(), &format!("{prefix}{name}/"), found);
        } else if let Some(module) = name.strip_suffix(".rs") {
            found.push(format!("{prefix}{module}"));
        }
    }
}

/// Every source file under `src/`, in any directory, except the crate root
/// and the unit-test file.
fn modules() -> Vec<String> {
    let mut modules = Vec::new();
    collect(&root().join("src"), "", &mut modules);
    modules.retain(|name| name != "lib" && name != "tests");
    modules.sort();
    modules
}

fn is_name(character: char) -> bool {
    character.is_ascii_alphanumeric() || character == '_'
}

/// The first path segments a file names under `crate::`, including each
/// member of a `crate::{a, b::{c}, d}` group.
fn crate_references(code: &str) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    for (index, _) in code.match_indices("crate::") {
        let rest = &code[index + "crate::".len()..];
        let Some(group) = rest.strip_prefix('{') else {
            names.insert(rest.chars().take_while(|c| is_name(*c)).collect());
            continue;
        };
        let (mut depth, mut at_start, mut name) = (1, true, String::new());
        for character in group.chars() {
            match character {
                '{' => depth += 1,
                '}' => depth -= 1,
                _ => {}
            }
            if depth == 0 {
                break;
            }
            if depth == 1 && at_start && is_name(character) {
                name.push(character);
                continue;
            }
            if !name.is_empty() {
                names.insert(std::mem::take(&mut name));
                // What follows a name (`as`, `::`) is not another member.
                at_start = false;
            }
            if depth == 1 && character == ',' {
                at_start = true;
            } else if !character.is_whitespace() {
                at_start = false;
            }
        }
        if !name.is_empty() {
            names.insert(name);
        }
    }
    names.remove("");
    names.remove("self");
    names
}

/// Paths the checks cannot follow, so no module may use them: a glob of the
/// crate root, an alias for it, and `super::`, which from a top-level module
/// is the crate root under another name.
fn unfollowable_paths(module: &str) -> Vec<&'static str> {
    let code = code_of(module);
    let mut found: Vec<&'static str> = ["crate::*", "super::", "crate as "]
        .into_iter()
        .filter(|path| code.contains(path))
        .collect();
    for (index, _) in code.match_indices("crate::{") {
        let group = &code[index..];
        if group[..group.find(';').unwrap_or(group.len())].contains('*') {
            found.push("a glob inside crate::{..}");
        }
    }
    found
}

/// Maps each name re-exported at the crate root to the module defining it.
fn root_exports() -> BTreeMap<String, String> {
    let lib = fs::read_to_string(root().join("src/lib.rs")).unwrap();
    let mut exports = BTreeMap::new();
    for statement in lib.split(';') {
        let Some(path) = statement
            .trim()
            .rsplit("pub use ")
            .next()
            .filter(|_| statement.contains("pub use "))
        else {
            continue;
        };
        let Some((module, items)) = path.split_once("::") else {
            continue;
        };
        for item in items.trim_matches(|c| c == '{' || c == '}').split(',') {
            exports.insert(item.trim().to_owned(), module.trim().to_owned());
        }
    }
    exports
}

#[test]
fn every_module_has_a_layer_and_depends_only_on_lower_ones() {
    let layers: BTreeMap<&str, u8> = LAYERS.iter().copied().collect();
    let exports = root_exports();
    let found = modules();
    let known: Vec<&str> = {
        let mut known: Vec<&str> = layers.keys().copied().collect();
        known.sort_unstable();
        known
    };
    assert_eq!(
        found, known,
        "every file in src/ must be placed in LAYERS, and nothing else"
    );

    for module in &found {
        assert_eq!(
            unfollowable_paths(module),
            Vec::<&str>::new(),
            "{module}.rs must name what it uses as crate::module::item"
        );
        let layer = layers[module.as_str()];
        for name in crate_references(&code_of(module)) {
            // Defined in lib.rs itself, below every module.
            if name == "VERSION" {
                continue;
            }
            let target = match layers.contains_key(name.as_str()) {
                true => name.clone(),
                false => exports
                    .get(&name)
                    .unwrap_or_else(|| panic!("{module}.rs names crate::{name}, which is neither a module nor a root export"))
                    .clone(),
            };
            if target == *module {
                continue;
            }
            assert!(
                layers[target.as_str()] < layer,
                "{module}.rs (layer {layer}) must not depend on {target}.rs (layer {})",
                layers[target.as_str()]
            );
        }
    }
}

#[test]
fn framework_integrations_use_only_the_public_api() {
    let layers: BTreeMap<&str, u8> = LAYERS.iter().copied().collect();
    // Names of crate-private functions that no public function shares.
    let mut private = BTreeSet::new();
    let mut public = BTreeSet::new();
    for module in modules() {
        let code = code_of(&module);
        for (marker, is_private) in [
            ("pub(crate) fn ", true),
            ("pub(crate) async fn ", true),
            ("pub fn ", false),
            ("pub async fn ", false),
        ] {
            for (index, _) in code.match_indices(marker) {
                let name: String = code[index + marker.len()..]
                    .chars()
                    .take_while(|c| is_name(*c))
                    .collect();
                match is_private {
                    true => private.insert(name),
                    false => public.insert(name),
                };
            }
        }
    }
    for (integration, allowed) in INTEGRATIONS {
        let code = code_of(integration);
        // A grouped import may list root exports only, so every module path
        // an integration uses is spelled out where the checks below see it.
        for (index, _) in code.match_indices("crate::{") {
            let group = &code[index + "crate::{".len()..];
            let group = &group[..group.find(';').unwrap_or(group.len())];
            assert!(
                !group.contains("::"),
                "{integration}.rs must import module items as crate::module::{{..}}, not inside crate::{{..}}"
            );
        }
        for name in crate_references(&code) {
            assert!(
                !layers.contains_key(name.as_str()) || allowed.contains(&name.as_str()),
                "{integration}.rs reaches into crate::{name}; an integration is built on the public API"
            );
        }
        for name in private.difference(&public) {
            for call in [format!(".{name}("), format!("::{name}(")] {
                assert!(
                    !code.contains(&call),
                    "{integration}.rs calls the crate-private function {name}"
                );
            }
        }
        for module in *allowed {
            let source = code_of(module);
            for (index, _) in code.match_indices(&format!("crate::{module}::")) {
                let rest = &code[index + "crate::".len() + module.len() + 2..];
                let group = rest.strip_prefix('{').map_or_else(
                    || rest.chars().take_while(|c| is_name(*c)).collect::<String>(),
                    |group| group[..group.find('}').unwrap_or(group.len())].to_owned(),
                );
                for item in group
                    .split(',')
                    .map(str::trim)
                    .filter(|item| !item.is_empty())
                {
                    let declared = [
                        "fn",
                        "struct",
                        "enum",
                        "const",
                        "trait",
                        "type",
                        "use crate::tower::",
                    ]
                    .iter()
                    .any(|kind| {
                        source.contains(&format!("pub {kind} {item}"))
                            || source.contains(&format!("pub {kind}{item}"))
                    });
                    assert!(
                        declared,
                        "{integration}.rs imports {module}::{item}, which is not public"
                    );
                }
            }
        }
    }
}

#[test]
fn the_core_has_a_fixed_dependency_set_and_no_web_framework() {
    let manifest = fs::read_to_string(root().join("Cargo.toml")).unwrap();
    let section = manifest
        .split("\n[dependencies]\n")
        .nth(1)
        .and_then(|rest| rest.split("\n[").next())
        .unwrap();
    let mut core = Vec::new();
    for line in section.lines().filter(|line| line.contains('=')) {
        let name = line.split('=').next().unwrap().trim();
        if !line.contains("optional = true") {
            core.push(name);
        }
    }
    assert_eq!(
        core, CORE_DEPENDENCIES,
        "a new always-on dependency must be justified and listed here"
    );
    // Everything the default features turn on, followed through other
    // features.
    let features: BTreeMap<&str, Vec<&str>> = manifest
        .split("\n[features]\n")
        .nth(1)
        .and_then(|rest| rest.split("\n[").next())
        .unwrap()
        .lines()
        .filter(|line| !line.trim().is_empty() && !line.starts_with('#'))
        .map(|line| {
            let (name, members) = line.split_once(" = [").expect("one feature per line");
            let members = members.strip_suffix(']').expect("one feature per line");
            (
                name,
                members
                    .split(',')
                    .map(|member| member.trim().trim_matches('"'))
                    .collect(),
            )
        })
        .collect();
    let mut enabled = vec!["default"];
    let mut next = 0;
    while let Some(feature) = enabled.get(next).copied() {
        next += 1;
        for member in features.get(feature).into_iter().flatten() {
            if !member.is_empty() && !enabled.contains(member) {
                enabled.push(member);
            }
        }
    }
    for framework in [
        "axum",
        "actix-web",
        "tower",
        "tower-layer",
        "tower-service",
        "http-body",
    ] {
        assert!(
            !enabled.iter().any(
                |member| *member == framework || member.strip_prefix("dep:") == Some(framework)
            ),
            "{framework} must not be turned on by default"
        );
    }
    assert!(
        !manifest.contains("[dependencies.") && !manifest.contains(".dependencies]"),
        "declare dependencies inline under [dependencies] so this check sees them"
    );
    for framework in [
        "axum",
        "actix-web",
        "tower-layer",
        "tower-service",
        "reqwest",
        "http-body",
    ] {
        assert!(
            section
                .lines()
                .any(|line| line.starts_with(framework) && line.contains("optional = true")),
            "{framework} must stay optional"
        );
    }
}

#[test]
fn files_stay_readable_in_one_sitting() {
    for module in modules().into_iter().chain(["lib".to_owned()]) {
        let lines = code_of(&module)
            .lines()
            .filter(|line| !line.trim().is_empty())
            .count();
        assert!(
            lines <= MAX_LINES,
            "{module}.rs has {lines} lines of code; the limit is {MAX_LINES}"
        );
    }
}

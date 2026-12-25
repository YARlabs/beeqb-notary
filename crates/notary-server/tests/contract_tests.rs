//! The OpenAPI document names exactly the routes of the server, and the SDKs, the console and
//! the MCP server call nothing else. The other suites compare requests and answers with it.

#[path = "support/contract.rs"]
#[allow(dead_code)]
mod contract;

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use contract::{DOCUMENT, documented_path};

fn repository() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

#[test]
fn every_route_is_documented() {
    let mut routes = BTreeSet::new();
    for file in fs::read_dir(repository().join("crates/notary-server/src/api")).unwrap() {
        let text = fs::read_to_string(file.unwrap().path()).unwrap();
        for part in text.split(".route(").skip(1) {
            let mut quoted = part.split('"');
            let path = quoted.nth(1).unwrap().to_string();
            let handlers = quoted
                .next()
                .unwrap()
                .split("\n        .route(")
                .next()
                .unwrap();
            let handlers = handlers.split("\n}").next().unwrap();
            for method in ["get", "post", "put", "delete"] {
                let called = |c: char| handlers.contains(&format!("{c}{method}("));
                if called(' ') || called('.') {
                    routes.insert((path.clone(), method.to_string()));
                }
            }
        }
    }
    let documented: BTreeSet<(String, String)> = DOCUMENT["paths"]
        .as_object()
        .unwrap()
        .iter()
        .flat_map(|(path, ops)| {
            let methods = ops.as_object().unwrap().keys();
            methods
                .map(|m| (path.clone(), m.clone()))
                .collect::<Vec<_>>()
        })
        .collect();
    assert_eq!(routes, documented);
}

#[test]
fn clients_call_documented_paths_only() {
    let mut checked = 0;
    for source in [
        "crates/notary-cli/src/main.rs",
        "crates/notary-mcp/src/lib.rs",
        "crates/notary-server/ui/console.mjs",
        "mcp/notary-mcp/src/server.mjs",
        "sdk/dart/lib/notary_sdk.dart",
        "sdk/python/notary_sdk/client.py",
        "sdk/rust/src/lib.rs",
        "sdk/typescript/src/index.ts",
    ] {
        let text = fs::read_to_string(repository().join(source)).expect(source);
        for (at, _) in text.match_indices("/v1/") {
            // Only what a string starts with, or what follows the address of the server.
            if !text[..at].ends_with(['"', '\'', '`', '}']) {
                continue;
            }
            let mut path: String = text[at..].lines().next().unwrap().into();
            // `${encodeURIComponent(id)}`, `$id` or `{id}` stands for one segment.
            while let Some(open) = path.find("${").or_else(|| path.find('{')) {
                let close = path[open..].find('}').map_or(path.len(), |c| open + c + 1);
                path.replace_range(open..close, "*");
            }
            path.truncate(path.find(['"', '\'', '`', '?', ' ']).unwrap_or(path.len()));
            // `/v1/log/entries{query}`
            if path.ends_with('*') && !path.ends_with("/*") {
                path.pop();
            }
            assert!(documented_path(&path).is_some(), "{source}: {path}");
            checked += 1;
        }
    }
    assert!(checked > 80, "only {checked} paths found");
}

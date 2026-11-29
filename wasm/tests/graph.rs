//! The WebAssembly's crate graph, as `build.sh` builds it (`-p ipir-sp-wasm` alone, for `wasm32-unknown-unknown`):
//! the client's crates with no feature turned on, so that no server feature (the faster block compile among them) and
//! no seeded entry reaches the wallet's binary, and no server crate at all.
use std::process::Command;

/// Each package of the graph with the features it is built with: `cargo tree` over the locked graph, offline.
fn graph() -> Vec<(String, String)> {
    let output = Command::new(env!("CARGO"))
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .args([
            "tree",
            "--locked",
            "--offline",
            "-p",
            "ipir-sp-wasm",
            "--target",
            "wasm32-unknown-unknown",
            "-e",
            "normal",
            "--prefix",
            "none",
            "--format",
            "{p}|{f}",
        ])
        .output()
        .expect("cargo tree runs");
    assert!(
        output.status.success(),
        "cargo tree: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let mut packages: Vec<(String, String)> = String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .filter_map(|line| {
            let (package, features) = line.split_once('|')?;
            let name = package.split_whitespace().next()?.to_string();
            Some((name, features.trim_end_matches(" (*)").to_string()))
        })
        .collect();
    packages.sort();
    packages.dedup();
    packages
}

#[test]
fn the_client_crates_are_built_without_features_and_no_server_crate_is_linked() {
    let packages = graph();
    let names: Vec<&str> = packages.iter().map(|(name, _)| name.as_str()).collect();
    for name in [
        "ipir-sp-wasm",
        "ipir-sp-client",
        "ipir-native-client",
        "reinspiring",
        "inspiring",
    ] {
        let features: Vec<&str> = packages
            .iter()
            .filter(|(package, _)| package == name)
            .map(|(_, features)| features.as_str())
            .collect();
        assert_eq!(
            features,
            vec![""],
            "{name} in the WebAssembly's graph: {features:?}"
        );
    }
    for server in ["ipir-sp", "simplepir-kernel", "ipir-sp-checks"] {
        assert!(
            !names.contains(&server),
            "{server} is in the WebAssembly's graph"
        );
    }
}

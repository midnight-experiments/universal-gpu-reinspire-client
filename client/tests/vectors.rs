//! The committed test vectors (`test/private-sync/vectors/ipir-sp-client/`) are what the client and upstream's server
//! give today, byte for byte, and the folder holds nothing else. Rewrite them with the example `write_vectors`.
mod common;

#[test]
fn the_committed_vectors_are_the_ones_the_code_gives() {
    let dir = common::vectors_dir();
    let files = common::vectors();
    let mut committed: Vec<String> = std::fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("{}: {e}", dir.display()))
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    committed.sort();
    let names: Vec<String> = files.iter().map(|(name, _)| name.clone()).collect();
    assert_eq!(committed, names, "the files of {}", dir.display());
    for (name, bytes) in files {
        let on_disk = std::fs::read(dir.join(&name)).unwrap();
        assert!(on_disk == bytes, "{name} differs from what the code gives");
    }
}

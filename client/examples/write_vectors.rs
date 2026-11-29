//! Writes the client's test vectors (`test/private-sync/vectors/ipir-sp-client/`). From `native/ipir-sp/`:
//!
//! ```sh
//! cargo run --locked --release -p ipir-sp-client --example write_vectors
//! ```
//!
//! The test `vectors` fails until the committed files equal what this writes.
#[path = "../tests/common/mod.rs"]
mod common;

fn main() {
    let dir = common::vectors_dir();
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("{}: {e}", dir.display()));
    for (name, bytes) in common::vectors() {
        let path = dir.join(&name);
        std::fs::write(&path, &bytes).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        println!("{name} ({} bytes)", bytes.len());
    }
}

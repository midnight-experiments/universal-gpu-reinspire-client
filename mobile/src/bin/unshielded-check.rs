//! The test binary of the unshielded transfer's cross-check against the web wallet: reads an unshielded transfer input
//! (JSON, the shape of `tests/unshielded/reference.json` without the web wallet's results) on standard input and prints
//! the library's draft of each case (`ps_client::check::unshielded_view`) as JSON. Made-up keys only: its transactions
//! are not secrets.
//!
//!   cargo run --release --features check --bin unshielded-check < input.json

use std::io::Read;

fn main() {
    let mut text = String::new();
    std::io::stdin().read_to_string(&mut text).expect("standard input");
    let input: serde_json::Value = serde_json::from_str(&text).expect("the input is JSON");
    match ps_client::check::unshielded_view(&input) {
        Ok(view) => println!("{}", serde_json::to_string_pretty(&view).expect("JSON")),
        Err(error) => {
            eprintln!("unshielded-check: {error}");
            std::process::exit(1);
        }
    }
}

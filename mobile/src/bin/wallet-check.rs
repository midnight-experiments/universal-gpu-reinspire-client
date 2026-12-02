//! The test binary of the cross-check against the web wallet: reads the cross-check's input (JSON) on standard input
//! and prints the library's view of its wallets (`ps_client::check::view`) as JSON. Test secrets only.
//!
//!   cargo run --release --features check --bin wallet-check < input.json

use std::io::Read;

fn main() {
    let mut text = String::new();
    std::io::stdin().read_to_string(&mut text).expect("standard input");
    let input: serde_json::Value = serde_json::from_str(&text).expect("the input is JSON");
    match ps_client::check::view(&input) {
        Ok(view) => println!("{}", serde_json::to_string_pretty(&view).expect("JSON")),
        Err(error) => {
            eprintln!("wallet-check: {error}");
            std::process::exit(1);
        }
    }
}

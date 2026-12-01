//! `transactionHash` against the ledger package's `Transaction.transactionHash()` (`@midnightntwrk/ledger-v9` 1.0.2,
//! what the web wallet marks a transfer's spent coins with), for project 00068's synthetic Zswap transfer and Dust
//! spend proved by `prove` (`tests/prove/*.proved.bin`, made-up keys, public by design; verified outside this
//! repository by the native ledger verifier). The package's hashes are in `tests/prove/transaction-hashes.json`,
//! written by `tests/node/transaction-hash.mjs`.

use ps_client::{PsError, transaction_hash};
use sha2::{Digest, Sha256};

fn read(file: &str) -> Vec<u8> {
    std::fs::read(format!("{}/tests/prove/{file}", env!("CARGO_MANIFEST_DIR"))).unwrap()
}

fn package_hash(file: &str) -> String {
    let reference: serde_json::Value = serde_json::from_slice(&read("transaction-hashes.json")).unwrap();
    reference["transactions"][file]["transactionHash"]
        .as_str()
        .unwrap()
        .to_string()
}

#[test]
fn the_hash_of_a_proved_transaction_is_the_ledger_packages() {
    for file in ["zswap-transfer.proved.bin", "dust-spend.proved.bin"] {
        let bytes = read(file);
        let hash = transaction_hash(bytes.clone()).unwrap();
        assert_eq!(hash, package_hash(file), "{file}");
        // The serialized `TransactionHash` is the SHA-256 of the tagged bytes.
        assert_eq!(hash, hex::encode(Sha256::digest(&bytes)), "{file}");
    }
}

#[test]
fn an_unproved_transaction_and_other_bytes_have_no_hash() {
    for bytes in [
        read("zswap-transfer.unproven.bin"),
        read("dust-spend.unproven.bin"),
        vec![],
        vec![0; 64],
    ] {
        let refused = transaction_hash(bytes);
        assert!(
            matches!(&refused, Err(PsError::Failed { reason }) if reason == "the bytes are not a proved, signed and bound transaction"),
            "{refused:?}"
        );
    }
    // A proved transaction cut short.
    let mut cut = read("zswap-transfer.proved.bin");
    cut.truncate(cut.len() - 1);
    assert!(transaction_hash(cut).is_err());
}

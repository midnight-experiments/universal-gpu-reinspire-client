//! The library equals the web wallet for fixed test secrets: `web-wallet-reference.json` holds the cross-check's input
//! (three mnemonics made from fixed entropy, one of them typed with spaces and capitals, three Zswap seeds, a coin and
//! a Night output) and the web wallet's view of it, read in Node from `keysFromSecret`, `addressesOf` and the ledger
//! package `@midnightntwrk/ledger-v9` 1.0.1 at umbra-web-client `912f19c` (the cross-check of plan 00067, phase 1,
//! which also runs the `wallet-check` binary against the web wallet directly). None of these secrets is a wallet's.

use serde_json::Value;

#[test]
fn keys_addresses_identifier_and_ledger_functions_equal_the_web_wallets() {
    let file = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/web-wallet-reference.json");
    let reference: Value = serde_json::from_str(&std::fs::read_to_string(file).unwrap()).unwrap();
    let view = ps_client::check::view(&reference["input"]).unwrap();
    let web = &reference["view"]["wallets"];
    let rust = &view["wallets"];
    assert_eq!(rust.as_array().unwrap().len(), 7);
    for (i, (web, rust)) in web.as_array().unwrap().iter().zip(rust.as_array().unwrap()).enumerate() {
        assert_eq!(rust, web, "wallet {i}");
    }
    // The typed phrase is the first phrase: the same keys.
    assert_eq!(rust[3], rust[0]);
}

#[test]
fn a_mistyped_mnemonic_is_refused_before_anything_is_derived() {
    let reference: Value = serde_json::from_str(
        &std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/web-wallet-reference.json")).unwrap(),
    )
    .unwrap();
    let phrase = reference["input"]["secrets"][0].as_str().unwrap();
    let words: Vec<&str> = phrase.split(' ').collect();
    assert!(ps_client::mnemonic_is_valid(phrase.to_string()));
    let cases = [
        format!("{} notaword", words[..23].join(" ")),
        words[..23].join(" "),
        format!("{phrase} {}", words[0]),
        format!(
            "{} {}",
            words[..23].join(" "),
            if words[23] == "abandon" { "ability" } else { "abandon" }
        ),
        String::new(),
        "   ".to_string(),
    ];
    for case in &cases {
        // A changed last word may still be a valid checksum by chance; such a case is a valid phrase, not a refusal.
        let valid = bip39::Mnemonic::parse_in(bip39::Language::English, case.as_str()).is_ok();
        assert_eq!(ps_client::mnemonic_is_valid(case.clone()), valid, "{case:?}");
        assert_eq!(
            ps_client::WalletKeys::from_mnemonic(case.clone()).is_ok(),
            valid,
            "{case:?}"
        );
        assert_eq!(
            ps_client::WalletKeys::from_secret(case.clone()).is_ok(),
            valid,
            "{case:?}"
        );
    }
    assert!(!ps_client::mnemonic_is_valid(cases[0].clone()));
}

#[test]
fn new_mnemonics_are_24_valid_words_and_differ() {
    let a = ps_client::new_mnemonic().unwrap();
    let b = ps_client::new_mnemonic().unwrap();
    assert_eq!(a.split(' ').count(), 24);
    assert_ne!(a, b);
    assert!(ps_client::mnemonic_is_valid(a.clone()));
    let keys = ps_client::WalletKeys::from_mnemonic(a).unwrap();
    assert!(keys.has_dust());
    assert!(keys.unshielded_address().is_some());
}

#[test]
fn a_zswap_seed_gives_a_shielded_only_wallet() {
    let keys = ps_client::WalletKeys::from_zswap_seed(vec![1; 32]).unwrap();
    assert!(!keys.has_dust());
    assert_eq!(keys.dust_public_key(), None);
    assert_eq!(keys.unshielded_address(), None);
    let addresses = keys.addresses("preprod".into()).unwrap();
    assert!(addresses.shielded.starts_with("mn_shield-addr_preprod1"));
    assert_eq!((addresses.unshielded, addresses.dust), (None, None));
    assert!(ps_client::WalletKeys::from_zswap_seed(vec![1; 31]).is_err());
    let coin = ps_client::QualifiedDustOutput {
        initial_value: "0".into(),
        owner: vec![0; 32],
        nonce: vec![0; 32],
        seq: 0,
        ctime: 0,
        backing_night: vec![0; 32],
        mt_index: 0,
    };
    assert!(ps_client::dust_nullifier(coin, keys).is_err(), "no Dust key");
}

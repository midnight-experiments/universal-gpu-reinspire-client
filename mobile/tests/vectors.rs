//! The library against UmbraDB's client vectors (`vectors/`, copied by `scripts/vendor-umbradb-vectors.sh` from the
//! commit `vectors/COMMIT` names): the assertions the web wallet's `test/shielded.test.ts` and `test/dust.test.ts` make
//! through the WebAssembly kernel and the ledger package, here through the functions Swift calls, and the Merkle paths
//! of the Zswap, Dust commitment and generation trees recomputed with the tree hashes.

use ps_client::{
    DustGenerationInfo, QualifiedDustOutput, ShieldedCoin, WalletKeys, coin_commitment, dust_commitment,
    dust_first_nonce, dust_generation_value, pads, scan, scan_entry_bytes, tree_leaf, tree_node,
};
use serde_json::Value;
use std::sync::Arc;
use transient_crypto::curve::Fr;

fn vector(path: &str) -> Value {
    let file = format!("{}/tests/vectors/{path}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(&file).unwrap_or_else(|e| panic!("{file}: {e}"))).unwrap()
}

fn bytes(value: &Value) -> Vec<u8> {
    hex::decode(value.as_str().unwrap_or_else(|| panic!("not text: {value}"))).unwrap()
}

fn hex(bytes: &[u8]) -> String {
    hex::encode(bytes)
}

/// An integer the vectors write as a number or, past 2^53, as a decimal string.
fn decimal(value: &Value) -> String {
    value.as_u64().map(|v| v.to_string()).unwrap_or_else(|| {
        value
            .as_str()
            .unwrap_or_else(|| panic!("not an integer: {value}"))
            .into()
    })
}

fn positions(value: &Value) -> Vec<u32> {
    value
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_u64().unwrap() as u32)
        .collect()
}

fn keys_of_stream(wallet: &Value) -> Arc<WalletKeys> {
    WalletKeys::from_zswap_seed(bytes(&wallet["stream"])).unwrap()
}

fn uint(bytes: &[u8]) -> u128 {
    bytes.iter().rev().fold(0u128, |v, b| (v << 8) | *b as u128)
}

fn fr(bytes: &[u8]) -> Fr {
    Fr::from_le_bytes(bytes).unwrap()
}

// ---- The scan (commitments-file/, poseidon/, output-ciphertext/) ----

/// `test/shielded.test.ts`, "scans the fixture chain's commitments file with each wallet's secret".
#[test]
fn scans_the_fixture_chains_commitments_file_with_each_wallets_key() {
    assert_eq!(scan_entry_bytes(), 36);
    let chain = vector("commitments-file/fixture-chain.json");
    let file = bytes(&chain["heights"].as_array().unwrap().last().unwrap()["file"]);
    let vector = vector("commitments-file/scan.json");
    for wallet in vector["wallets"].as_array().unwrap() {
        let keys = keys_of_stream(wallet);
        assert_eq!(
            scan(file.clone(), keys.clone()).unwrap(),
            positions(&wallet["matches"]),
            "wallet {}",
            wallet["name"]
        );
        for (i, pad) in wallet["pads"].as_array().unwrap().iter().enumerate() {
            let got = pads(file[36 * i..36 * i + 32].to_vec(), keys.clone()).unwrap();
            match pad {
                Value::Null => assert_eq!(got, None, "wallet {} entry {i}", wallet["name"]),
                pad => assert_eq!(
                    hex(&got.unwrap()[..32]),
                    pad.as_str().unwrap(),
                    "wallet {} entry {i}",
                    wallet["name"]
                ),
            }
        }
    }
    // A forged entry matches the scan and is a candidate like the wallet's own; only the record settles them.
    let candidates = &vector["candidates"];
    let a = vector["wallets"]
        .as_array()
        .unwrap()
        .iter()
        .find(|w| w["name"] == candidates["wallet"])
        .unwrap();
    assert_eq!(
        scan(bytes(&candidates["file"]), keys_of_stream(a)).unwrap(),
        positions(&candidates["matches"])
    );
}

/// The scalar a scan on the GPU takes is the scan vector's secret of each wallet: the scalar the CPU scan uses.
#[test]
fn the_gpu_scan_secret_is_the_scalar_the_scan_takes() {
    for wallet in vector("commitments-file/scan.json")["wallets"].as_array().unwrap() {
        assert_eq!(
            hex(&keys_of_stream(wallet).gpu_scan_secret()),
            wallet["secret"].as_str().unwrap(),
            "wallet {}",
            wallet["name"]
        );
    }
}

#[test]
fn a_scan_refuses_a_partial_entry_and_takes_an_empty_file() {
    let keys = keys_of_stream(&vector("commitments-file/scan.json")["wallets"][0]);
    assert!(scan(vec![0; 35], keys.clone()).is_err());
    assert_eq!(scan(Vec::new(), keys.clone()).unwrap(), Vec::<u32>::new());
    assert_eq!(
        scan(vec![0; 36 * 3], keys.clone()).unwrap(),
        Vec::<u32>::new(),
        "an entry of zeros never matches"
    );
    assert!(pads(vec![0; 31], keys).is_err());
}

/// The Poseidon hashes of two elements, and the scan's pads of wallet A for the scan vector's first point.
#[test]
fn tree_node_is_the_ledgers_poseidon_of_two_elements() {
    let vector = vector("poseidon/hashes.json");
    for case in vector["hashes"].as_array().unwrap() {
        assert_eq!(
            hex(&tree_node(bytes(&case["a"]), bytes(&case["b"])).unwrap()),
            case["hash"].as_str().unwrap()
        );
    }
    let scan_case = &vector["scan"];
    let wallets = vector_wallet(scan_case["wallet"].as_str().unwrap());
    let got = pads(bytes(&scan_case["point"]), keys_of_stream(&wallets))
        .unwrap()
        .unwrap();
    let expected: Vec<String> = scan_case["pads"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p.as_str().unwrap().to_string())
        .collect();
    assert_eq!(got.chunks(32).map(hex).collect::<Vec<_>>(), expected);
}

fn vector_wallet(name: &str) -> Value {
    vector("commitments-file/scan.json")["wallets"]
        .as_array()
        .unwrap()
        .iter()
        .find(|w| w["name"] == name)
        .unwrap()
        .clone()
}

/// Real Preprod outputs: each ciphertext's point is one the ledger accepts (its pads exist), and the split is the first
/// ciphertext cut into its point and six field elements.
#[test]
fn real_ciphertexts_have_points_the_ledger_accepts() {
    let vector = vector("output-ciphertext/outputs.json");
    let keys = keys_of_stream(&vector_wallet("A"));
    let mut with_ciphertext = 0;
    for output in vector["outputs"].as_array().unwrap() {
        if output["ciphertext"].is_null() {
            assert_ne!(output["evidence"], "ciphertext");
            continue;
        }
        let ciphertext = bytes(&output["ciphertext"]);
        assert_eq!(ciphertext.len(), 224);
        assert!(
            pads(ciphertext[..32].to_vec(), keys.clone()).unwrap().is_some(),
            "{}",
            output["commitment"]
        );
        for element in ciphertext[32..].chunks(32) {
            assert!(Fr::from_le_bytes(element).is_some());
        }
        with_ciphertext += 1;
    }
    assert!(with_ciphertext >= 8);
    let split = &vector["split"];
    let mut joined = bytes(&split["point"]);
    for element in split["elements"].as_array().unwrap() {
        joined.extend(bytes(element));
    }
    let first = vector["outputs"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| !o["ciphertext"].is_null())
        .unwrap();
    assert_eq!(hex(&joined), first["ciphertext"].as_str().unwrap());
}

// ---- The read record (read-record/) ----

/// Elements 1 to 5 of a read record: (element, bytes kept).
const READ_RECORD_ELEMENTS: [(usize, usize); 5] = [(1, 1), (2, 32), (3, 1), (4, 32), (5, 16)];

/// `rebuildElements` of UmbraDB's client library: an element kept to its low `b` bytes is `pad + m`, with
/// `m = (low − pad) mod 2^(8b)`.
fn rebuild_elements(shortened: &[u8], pads: &[u8]) -> Vec<Fr> {
    let mut at = 0;
    let mut out = Vec::new();
    for (element, kept) in READ_RECORD_ELEMENTS {
        let low = &shortened[at..at + kept];
        at += kept;
        if kept == 32 {
            out.push(fr(low));
            continue;
        }
        let pad = &pads[32 * element..32 * element + 32];
        let mask = if kept >= 16 {
            u128::MAX
        } else {
            (1u128 << (8 * kept)) - 1
        };
        let message = uint(low).wrapping_sub(uint(&pad[..kept])) & mask;
        out.push(fr(&pad[..]) + fr(&message.to_le_bytes()));
    }
    out
}

/// `coinOf` of the web wallet's `src/sync/shielded-crypto.ts`: the coin elements 1 to 5 decrypt to, or `None` when a
/// message is out of its range.
fn coin_of(elements: &[Fr], pads: &[u8]) -> Option<ShieldedCoin> {
    let m: Vec<Vec<u8>> = (1..=5)
        .map(|i| (elements[i - 1] - fr(&pads[32 * i..32 * i + 32])).as_le_bytes())
        .collect();
    let below = |bytes: &[u8], n: usize| bytes[n..].iter().all(|b| *b == 0);
    if !(below(&m[0], 1) && below(&m[1], 31) && below(&m[2], 1) && below(&m[3], 31) && below(&m[4], 16)) {
        return None;
    }
    let bytes32 = |last: &[u8], rest: &[u8]| [&rest[..31], &last[..1]].concat();
    Some(ShieldedCoin {
        nonce: bytes32(&m[0], &m[1]),
        token_type: bytes32(&m[2], &m[3]),
        value: uint(&m[4][..16]).to_string(),
    })
}

/// `settleOutput` of `src/sync/shielded-crypto.ts`, through the library's `pads` and `coinCommitment`.
fn settle(keys: &Arc<WalletKeys>, entry: &[u8], record: &[u8]) -> Result<(ShieldedCoin, Vec<u8>), &'static str> {
    assert_eq!(record.len(), 16 + 82);
    if record[16..].iter().all(|b| *b == 0) {
        return Err("the record is of an output with no ciphertext");
    }
    let pads = pads(entry[..32].to_vec(), keys.clone())
        .unwrap()
        .ok_or("the entry's point is not one the ledger accepts")?;
    let coin =
        coin_of(&rebuild_elements(&record[16..], &pads), &pads).ok_or("the record does not decrypt to a coin")?;
    let commitment = coin_commitment(coin.clone(), keys.coin_public_key()).unwrap();
    if commitment[..16] != record[..16] {
        return Err("the coin's commitment is not the record's");
    }
    Ok((coin, commitment))
}

/// `test/shielded.test.ts`, "settles each match with its read record, and drops the other wallet's outputs".
#[test]
fn settles_each_match_with_its_read_record_and_drops_the_other_wallets_outputs() {
    let vector = vector("read-record/decrypt.json");
    let mut settled = 0;
    for wallet in vector["wallets"].as_array().unwrap() {
        let keys = keys_of_stream(wallet);
        assert_eq!(hex(&keys.coin_public_key()), wallet["coinPublicKey"].as_str().unwrap());
        for output in wallet["outputs"].as_array().unwrap() {
            let entry = bytes(&output["entry"]);
            let pads_got = pads(entry[..32].to_vec(), keys.clone()).unwrap().unwrap();
            let pads_expected: Vec<String> = output["pads"]
                .as_array()
                .unwrap()
                .iter()
                .map(|p| p.as_str().unwrap().into())
                .collect();
            assert_eq!(pads_got.chunks(32).map(hex).collect::<Vec<_>>(), pads_expected);
            let (coin, commitment) = settle(&keys, &entry, &bytes(&output["record"]))
                .unwrap_or_else(|reason| panic!("position {}: {reason}", output["position"]));
            assert_eq!(hex(&commitment), output["commitment"].as_str().unwrap());
            assert_eq!(hex(&coin.nonce), output["coin"]["nonce"].as_str().unwrap());
            assert_eq!(hex(&coin.token_type), output["coin"]["type"].as_str().unwrap());
            assert_eq!(coin.value, decimal(&output["coin"]["value"]));
            settled += 1;
        }
        for other in wallet["others"].as_array().unwrap() {
            assert!(
                settle(&keys, &bytes(&other["entry"]), &bytes(&other["record"])).is_err(),
                "position {}",
                other["position"]
            );
        }
    }
    assert!(settled > 5);
}

// ---- Dust: first coins (first-coins/) ----

const DUST_EPOCH_UNIX_SECONDS: u64 = 946_684_800;

struct FirstCoinRecord {
    initial_nonce: Vec<u8>,
    initial_value: u128,
    creation_time: u64,
    position: u64,
    night_value: u128,
    spent_time: Option<u64>,
}

/// `firstCoinRecordParts` of UmbraDB's client library: the 64-byte first-coin record.
fn first_coin_record(record: &[u8]) -> FirstCoinRecord {
    assert_eq!(record.len(), 64);
    let spent = uint(&record[60..64]) as u64;
    FirstCoinRecord {
        initial_nonce: record[..32].to_vec(),
        initial_value: uint(&record[32..44]),
        creation_time: uint(&record[44..48]) as u64 + DUST_EPOCH_UNIX_SECONDS,
        position: uint(&record[48..52]) as u64,
        night_value: uint(&record[52..60]),
        spent_time: (spent != 0xffff_ffff).then_some(spent + DUST_EPOCH_UNIX_SECONDS),
    }
}

fn generation_of(owner: &[u8], record: &FirstCoinRecord) -> DustGenerationInfo {
    DustGenerationInfo {
        value: record.night_value.to_string(),
        owner: owner.to_vec(),
        nonce: record.initial_nonce.clone(),
        dtime: record.spent_time,
    }
}

/// `test/dust.test.ts`, "computes a first coin's nonce, commitment and generation leaf from its record and the
/// owner's key", on real Preprod first coins, with the Night updates and the spent-in-place record.
#[test]
fn computes_a_first_coins_nonce_commitment_and_generation_leaf_from_its_record() {
    let vector = vector("first-coins/records.json");
    let first_coins = vector["firstCoins"].as_array().unwrap();
    assert!(!first_coins.is_empty());
    for first in first_coins {
        let owner = bytes(&first["owner"]);
        let record = first_coin_record(&bytes(&first["record"]));
        let nonce = dust_first_nonce(record.initial_nonce.clone(), owner.clone()).unwrap();
        assert_eq!(hex(&nonce), first["nonce"].as_str().unwrap());
        let coin = QualifiedDustOutput {
            initial_value: record.initial_value.to_string(),
            owner: owner.clone(),
            nonce,
            seq: 0,
            ctime: record.creation_time,
            backing_night: record.initial_nonce.clone(),
            mt_index: record.position,
        };
        assert_eq!(
            hex(&dust_commitment(coin).unwrap()),
            first["commitment"].as_str().unwrap()
        );
        assert_eq!(
            hex(&dust_generation_value(generation_of(&owner, &record)).unwrap()),
            first["generationLeaf"].as_str().unwrap()
        );
    }
    for update in vector["updates"].as_array().unwrap() {
        let generation = DustGenerationInfo {
            value: decimal(&update["nightValue"]),
            owner: bytes(&update["owner"]),
            nonce: bytes(&update["initialNonce"]),
            dtime: Some(decimal(&update["spentTime"]).parse().unwrap()),
        };
        assert_eq!(
            hex(&dust_generation_value(generation).unwrap()),
            update["generationLeaf"].as_str().unwrap()
        );
    }
    let spent = &vector["spentInPlace"];
    let owner = bytes(&spent["owner"]);
    for (record, leaf) in [("before", "leafBefore"), ("after", "leafAfter")] {
        let parts = first_coin_record(&bytes(&spent[record]));
        assert_eq!(
            hex(&dust_generation_value(generation_of(&owner, &parts)).unwrap()),
            spent[leaf].as_str().unwrap(),
            "{record}"
        );
    }
}

// ---- Merkle paths: the Zswap tree (merkle-path/, shielded-path/), the Dust trees (dust-*-path/) ----

const GROUP_SIZE: usize = 256;
const ZERO: [u8; 32] = [0; 32];

/// The levels of a group from its record, `filled` of its positions filled (`path.ts` of UmbraDB's Merkle library):
/// level 0 its 256 leaves, zero where not filled; above, zero for an empty subtree, else the node of the two below.
fn group_levels(record: &[u8], filled: usize) -> Vec<Vec<Vec<u8>>> {
    let mut levels = vec![
        (0..GROUP_SIZE)
            .map(|s| {
                if s < filled {
                    tree_leaf(record[32 * s..32 * s + 32].to_vec()).unwrap()
                } else {
                    ZERO.to_vec()
                }
            })
            .collect::<Vec<_>>(),
    ];
    let mut width = 1;
    while levels.last().unwrap().len() > 1 {
        width *= 2;
        let below = levels.last().unwrap();
        let level = (0..below.len() / 2)
            .map(|j| {
                if j * width >= filled {
                    ZERO.to_vec()
                } else {
                    tree_node(below[2 * j].clone(), below[2 * j + 1].clone()).unwrap()
                }
            })
            .collect();
        levels.push(level);
    }
    levels
}

/// The root from a leaf and its 32 siblings: at each level, the node goes left (`goesLeft`) or right of its sibling.
fn fold(leaf: &[u8], siblings: &Value, goes_left: &Value) -> Vec<u8> {
    let siblings = siblings.as_array().unwrap();
    let goes_left = goes_left.as_array().unwrap();
    assert_eq!((siblings.len(), goes_left.len()), (32, 32));
    let mut node = leaf.to_vec();
    for (sibling, left) in siblings.iter().zip(goes_left) {
        node = if left.as_bool().unwrap() {
            tree_node(node, bytes(sibling)).unwrap()
        } else {
            tree_node(bytes(sibling), node).unwrap()
        };
    }
    node
}

/// `test/dust.test.ts`, "assembles the Mainnet Zswap vectors' paths to their roots": the leaf, the group's root and the
/// lower 8 siblings from the group's record, and the root from the 32 siblings.
#[test]
fn the_mainnet_zswap_paths_reach_their_roots() {
    for file in ["merkle-path/full-group.json", "merkle-path/open-group.json"] {
        let vector = vector(file);
        let (given, computed) = (&vector["given"], &vector["computed"]);
        let record = bytes(&given["record"]);
        let slot = computed["slot"].as_u64().unwrap() as usize;
        let filled = computed["filled"].as_u64().unwrap() as usize;
        let leaf = tree_leaf(record[32 * slot..32 * slot + 32].to_vec()).unwrap();
        assert_eq!(hex(&leaf), computed["leaf"].as_str().unwrap(), "{file}");
        let levels = group_levels(&record, filled);
        assert_eq!(hex(&levels[8][0]), computed["groupRoot"].as_str().unwrap(), "{file}");
        for level in 0..8 {
            let sibling = &levels[level][(slot >> level) ^ 1];
            assert_eq!(
                hex(sibling),
                computed["siblings"][level].as_str().unwrap(),
                "{file} level {level}"
            );
            assert_eq!(
                computed["goesLeft"][level].as_bool().unwrap(),
                (slot >> level) & 1 == 0,
                "{file} level {level}"
            );
        }
        let root = fold(&leaf, &computed["siblings"], &computed["goesLeft"]);
        assert_eq!(hex(&root), computed["root"].as_str().unwrap(), "{file}");
        assert_eq!(hex(&root), given["root"].as_str().unwrap(), "{file}");
    }
}

/// The ledger chain's shielded groups and the Dust commitment tree's groups: each read's slot holds its commitment, and
/// the commitment's leaf with the read's siblings reaches the root; a full group's record gives the lower 8 siblings.
#[test]
fn the_shielded_and_dust_commitment_paths_reach_their_roots() {
    for file in ["shielded-path/groups.json", "dust-commitment-path/groups.json"] {
        let vector = vector(file);
        let mut checked = 0;
        for height in vector["heights"].as_array().unwrap() {
            for read in height["reads"].as_array().unwrap() {
                let record = bytes(&read["record"]);
                let slot = read["slot"].as_u64().unwrap() as usize;
                let commitment = bytes(&read["commitment"]);
                assert_eq!(&record[32 * slot..32 * slot + 32], &commitment[..], "{file}");
                let leaf = tree_leaf(commitment).unwrap();
                if read["open"] == false {
                    let levels = group_levels(&record, GROUP_SIZE);
                    for level in 0..8 {
                        assert_eq!(
                            hex(&levels[level][(slot >> level) ^ 1]),
                            read["siblings"][level].as_str().unwrap(),
                            "{file} level {level}"
                        );
                    }
                }
                let root = fold(&leaf, &read["siblings"], &read["goesLeft"]);
                assert_eq!(
                    hex(&root),
                    read["root"].as_str().unwrap(),
                    "{file} position {}",
                    read["position"]
                );
                assert_eq!(hex(&root), height["ledgerRoot"].as_str().unwrap(), "{file}");
                checked += 1;
            }
        }
        assert!(checked >= 2, "{file}");
    }
}

/// `test/dust.test.ts`, "assembles the generation tree's paths, whose leaves change in place": each read's leaf is the
/// generation value of its first-coin record and the owner's key, its slot holds it, and its siblings reach the root.
#[test]
fn the_generation_tree_paths_reach_their_roots() {
    let vector = vector("dust-generation-path/groups.json");
    let mut checked = 0;
    for height in vector["heights"].as_array().unwrap() {
        let manifest: Value = match &height["manifest"] {
            Value::String(text) => serde_json::from_str(text).unwrap(),
            other => other.clone(),
        };
        let root = manifest["generation-paths"]["root"].as_str().unwrap();
        for read in height["reads"].as_array().unwrap() {
            let owner = bytes(&read["owner"]);
            let parts = first_coin_record(&bytes(&read["firstCoinRecord"]));
            let value = dust_generation_value(generation_of(&owner, &parts)).unwrap();
            assert_eq!(hex(&value), read["leaf"].as_str().unwrap());
            let record = bytes(&read["record"]);
            let slot = read["slot"].as_u64().unwrap() as usize;
            assert_eq!(&record[32 * slot..32 * slot + 32], &value[..]);
            let got = fold(&tree_leaf(value).unwrap(), &read["siblings"], &read["goesLeft"]);
            assert_eq!(hex(&got), root, "index {}", read["index"]);
            checked += 1;
        }
    }
    assert!(checked > 5);
}

//! A request's bytes: their length at every row count of the profile, their header, their independence from the
//! column count, and the same bytes from the same randomness.
mod common;

use ipir_sp_client::{profile, TableSetup};

/// The setup identifiers recorded with the setup without the column count
/// (`test/private-sync/vectors/setup-identifier/identifiers.json`), by row count.
fn recorded_setup_ids() -> Vec<(usize, String)> {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../test-vectors/setup-identifier/identifiers.json");
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let vectors: serde_json::Value = serde_json::from_str(&text).unwrap();
    vectors["setups"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| {
            (
                s["rows"].as_u64().unwrap() as usize,
                s["setupId"].as_str().unwrap().to_string(),
            )
        })
        .collect()
}

#[test]
fn the_profile_gives_the_documented_lengths() {
    assert_eq!(profile::KEY_BYTES, 27_648);
    assert_eq!(profile::request_bytes(2048), 40_228);
    assert_eq!(profile::request_bytes(32_768), 228_388);
    assert_eq!(profile::response_bytes(2048), 5_700);
    assert_eq!(profile::response_bytes(4096), 11_332);
    assert_eq!(profile::masks_bytes(2048), 14_884);
    assert_eq!(profile::PHASE_LIMIT_LOG2, 37);
    let counts: Vec<usize> = profile::row_counts().collect();
    assert_eq!(counts.len(), 16);
    assert_eq!(counts[0], 2048);
    assert_eq!(counts[15], 32_768);
}

#[test]
fn a_request_has_the_documented_length_and_header_at_every_row_count() {
    let recorded = recorded_setup_ids();
    assert_eq!(recorded.len(), 16);
    for (rows, (recorded_rows, recorded_id)) in profile::row_counts().zip(recorded) {
        assert_eq!(rows, recorded_rows);
        let setup = TableSetup::new(rows, profile::RING).unwrap();
        assert_eq!(
            common::hex(&setup.id()),
            recorded_id,
            "setup identifier at {rows} rows"
        );
        for row in common::rows_read(rows) {
            let bytes = setup
                .request_from_randomness(row, common::randomness(rows, row))
                .unwrap();
            assert_eq!(bytes.len(), setup.request_bytes());
            assert_eq!(
                bytes.len(),
                36 + 27_648 + (49 * rows).div_ceil(8),
                "{rows} rows"
            );
            assert_eq!(&bytes[..4], b"RNQ3");
            assert_eq!(&bytes[4..36], &setup.id());
        }
    }
}

#[test]
fn the_same_randomness_gives_the_same_request() {
    for rows in [2048, 32_768] {
        let setup = TableSetup::new(rows, profile::RING).unwrap();
        let r = common::randomness(rows, 7);
        let first = setup.request_from_randomness(7, r).unwrap();
        let again = setup.request_from_randomness(7, r).unwrap();
        assert!(
            first == again,
            "{rows} rows: two requests from one randomness differ"
        );
        // Another randomness, or another row, gives another request of the same length.
        let other = setup
            .request_from_randomness(7, common::randomness(rows, 8))
            .unwrap();
        assert_eq!(other.len(), first.len());
        assert!(other != first);
        let other_row = setup.request_from_randomness(8, r).unwrap();
        assert!(other_row != first);
    }
}

#[test]
fn a_request_does_not_depend_on_the_column_count() {
    for rows in [2048, 8192] {
        let r = common::randomness(rows, rows - 1);
        let narrow = TableSetup::new(rows, 2048).unwrap();
        let want = narrow.request_from_randomness(rows - 1, r).unwrap();
        for cols in [4096, 8192, 16_384] {
            let setup = TableSetup::new(rows, cols).unwrap();
            assert_eq!(setup.id(), narrow.id(), "{rows} × {cols}");
            assert!(
                setup.request_from_randomness(rows - 1, r).unwrap() == want,
                "the request at {rows} × {cols} differs from {rows} × 2048"
            );
        }
    }
}

/// The one test of this file on the platform's source, which cannot be seeded: it checks only what holds for any draw
/// (the length, and that two draws give two requests), not the bytes.
#[test]
fn requests_with_platform_randomness_differ() {
    let (_, client) = common::table(2048, 2048);
    let a = client.request(5).unwrap();
    let b = client.request(5).unwrap();
    assert_eq!(a.bytes().len(), profile::request_bytes(2048));
    assert!(a.bytes() != b.bytes());
    assert_eq!(a.shape(), (2048, 2048));
}

//! The round trip through ps-client's UniFFI-facing API, with upstream's server in process: for each shape, load the
//! masks, make requests, answer them, decode, and check that the decoded row equals the table's row byte for byte.
//! Also checks the errors the bindings surface.

use ipir_sp::native::NativeServer;
use ipir_sp_client::TableSetup;
use ps_client::{PsClient, PsError, masks_bytes, request_bytes, response_bytes};
use rand_chacha::{
    ChaCha20Rng,
    rand_core::{RngCore, SeedableRng},
};

fn round_trip(rows: usize, cols: usize) {
    let mut rng = ChaCha20Rng::seed_from_u64((rows * cols) as u64);
    let cells: Vec<u16> = (0..rows * cols).map(|_| rng.next_u32() as u16).collect();
    let setup = TableSetup::new(rows, cols).unwrap();
    let id = setup.id();
    let table = NativeServer::build(setup.into_native(), cells.clone()).unwrap();
    let masks = table.published().to_bytes();
    assert_eq!(masks.len(), masks_bytes(cols as u32) as usize);

    let client = PsClient::new(rows as u32, cols as u32, masks).unwrap();
    assert_eq!(client.setup_id(), id.to_vec());
    for row in [0, 5, rows / 2 + 1, rows - 1] {
        let request = client.request(row as u32).unwrap();
        let bytes = request.bytes();
        assert_eq!(bytes.len(), request_bytes(rows as u32) as usize);
        let (answer, _) = table.respond(&bytes).unwrap();
        assert_eq!(answer.len(), response_bytes(cols as u32) as usize);
        let decoded = client.decode(request, answer).unwrap();
        let expected: Vec<u8> = (0..cols)
            .flat_map(|col| cells[col * rows + row].to_le_bytes())
            .collect();
        assert_eq!(decoded, expected, "{rows} x {cols}, row {row}");
    }
}

#[test]
fn round_trip_2048_x_2048() {
    round_trip(2048, 2048);
}

#[test]
fn round_trip_8192_x_4096() {
    round_trip(8192, 4096);
}

#[test]
fn errors_reach_the_bindings() {
    let failed = |r: Result<_, PsError>| match r {
        Err(PsError::Failed { reason }) => reason,
        Ok(_) => panic!("expected an error"),
    };
    // A shape that is not a multiple of 2,048.
    assert!(failed(PsClient::new(1000, 2048, vec![])).contains("2048"));
    // Masks of the wrong length.
    assert!(failed(PsClient::new(2048, 2048, vec![0; 10])).contains("masks"));
}

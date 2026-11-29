//! Requests answered by upstream's server over the same setup decode to the true cells, and a request's state decodes
//! only answers of the width its client was made for.
mod common;

use ipir_sp_client::{profile, Client, TableSetup};

#[test]
fn answers_decode_to_the_true_cells() {
    for (rows, cols) in [(2048, 2048), (2048, 4096), (4096, 8192)] {
        let (server, client) = common::table(rows, cols);
        assert_eq!(client.setup().id(), server.setup().id());
        for row in [0, 1, rows / 2 + 1, rows - 1] {
            let want = common::row_cells(rows, cols, row);
            // From fixed randomness, and from the platform's, which cannot be seeded: what is checked of it holds for
            // any draw (the answer decodes to the true cells), not its bytes.
            let fixed = client
                .request_from_randomness(row, common::randomness(rows, row))
                .unwrap();
            let fresh = client.request(row).unwrap();
            for state in [&fixed, &fresh] {
                assert_eq!(state.bytes().len(), profile::request_bytes(rows));
                let (answer, _) = server.respond(state.bytes()).unwrap();
                assert_eq!(answer.len(), profile::response_bytes(cols));
                assert_eq!(&answer[..4], b"RNR2");
                assert_eq!(
                    client.decode(state, &answer).unwrap(),
                    want,
                    "{rows} × {cols}, row {row}"
                );
            }
        }
    }
}

#[test]
fn a_request_state_decodes_only_its_own_width() {
    let rows = 2048;
    let (narrow_server, narrow) = common::table(rows, 2048);
    let (wide_server, wide) = common::table(rows, 4096);
    for row in [0, 1234, rows - 1] {
        let r = common::randomness(rows, row);
        let narrow_state = narrow.request_from_randomness(row, r).unwrap();
        let wide_state = wide.request_from_randomness(row, r).unwrap();
        // One request: the same bytes for both widths, and both tables accept it.
        assert!(narrow_state.bytes() == wide_state.bytes());
        let (narrow_answer, _) = narrow_server.respond(narrow_state.bytes()).unwrap();
        let (wide_answer, _) = wide_server.respond(narrow_state.bytes()).unwrap();
        // Each answer decodes through the client of its own width.
        assert_eq!(
            narrow.decode(&narrow_state, &narrow_answer).unwrap(),
            common::row_cells(rows, 2048, row)
        );
        let wide_cells = wide.decode(&wide_state, &wide_answer).unwrap();
        assert_eq!(wide_cells, common::row_cells(rows, 4096, row));
        assert_eq!(wide_cells[..2048], common::row_cells(rows, 2048, row)[..]);
        // The narrow request's state does not decode the wide answer, by either client.
        let error = narrow.decode(&narrow_state, &wide_answer).unwrap_err();
        assert!(
            error.to_string().contains("is 5700 bytes, got 11332"),
            "{error}"
        );
        let error = wide.decode(&narrow_state, &wide_answer).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("made for a 2048 × 2048 table, not this 2048 × 4096 one"),
            "{error}"
        );
    }
}

#[test]
fn a_client_from_masks_written_by_the_server_has_the_servers_setup() {
    let (server, _) = common::table(4096, 2048);
    let masks = server.published().to_bytes();
    let client = Client::new(TableSetup::new(4096, 2048).unwrap(), &masks).unwrap();
    assert_eq!(client.setup().id(), server.setup().id());
    assert_eq!(client.setup().rows(), 4096);
    assert_eq!(client.setup().cols(), 2048);
    assert_eq!(client.setup().masks_bytes(), masks.len());
}

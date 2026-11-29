//! What the client refuses, each with an error that says what: shapes outside the profile, a row outside the table
//! (with a message that does not give the row), masks of another length or another setup, an answer of another length,
//! another setup or another request, and a request's state used with another table's masks. And what it does not
//! refuse, because nothing in an answer or in masks can show it: a forged body under a right header, and masks of the
//! same setup with other contents, both decode with no error to other cells.
mod common;

use ipir_sp_client::{check_shape, profile, Client, TableSetup};

fn message<T>(result: Result<T, ipir_sp_client::Error>) -> String {
    match result {
        Ok(_) => panic!("expected an error"),
        Err(e) => e.to_string(),
    }
}

#[test]
fn shapes_outside_the_profile_are_refused() {
    for (rows, cols) in [(0, 2048), (1000, 2048), (34_816, 2048), (65_536, 2048)] {
        let text = message(TableSetup::new(rows, cols));
        assert!(
            text.contains("rows must be a multiple of 2048 from 2048 to 32768"),
            "{text}"
        );
    }
    for (rows, cols) in [(2048, 0), (2048, 3000), (2048, 526_336)] {
        let text = message(TableSetup::new(rows, cols));
        assert!(
            text.contains("columns must be a multiple of 2048 from 2048 to 524288"),
            "{text}"
        );
    }
    let text = message(check_shape(32_768, 34_816));
    assert!(
        text.contains("at most 2^30 cells, 32768 × 34816 is more"),
        "{text}"
    );
    assert!(check_shape(32_768, 32_768).is_ok());
    assert!(check_shape(2048, 524_288).is_ok());
}

#[test]
fn a_row_outside_the_table_is_refused_without_naming_the_row() {
    let setup = TableSetup::new(2048, 2048).unwrap();
    let (_, client) = common::table(2048, 2048);
    for row in [2048, 4095, 1_234_567, usize::MAX] {
        for text in [
            message(setup.request_from_randomness(row, [1; 32])),
            message(client.request(row)),
            message(client.request_from_randomness(row, [1; 32])),
        ] {
            assert_eq!(text, "the row asked for is outside a table of 2048 rows");
            // The one row whose digits are the table's own row count aside, the message does not show it.
            assert!(row == 2048 || !text.contains(&row.to_string()), "{text}");
        }
    }
}

#[test]
fn masks_of_another_length_or_setup_are_refused() {
    let (server, _) = common::table(2048, 2048);
    let masks = server.published().to_bytes();
    let text = message(Client::new(
        TableSetup::new(2048, 2048).unwrap(),
        &masks[1..],
    ));
    assert_eq!(
        text,
        "the masks of a 2048 × 2048 table are 14884 bytes, got 14883"
    );
    // The masks of a 4,096-row table of the same width have the same length and another setup identifier.
    let (other, _) = common::table(4096, 2048);
    let other_masks = other.published().to_bytes();
    assert_eq!(other_masks.len(), masks.len());
    let text = message(Client::new(
        TableSetup::new(2048, 2048).unwrap(),
        &other_masks,
    ));
    assert!(
        text.starts_with("these masks are not those of a 2048 × 2048 table"),
        "{text}"
    );
    // A mask coefficient changed keeps the header, and the masks are accepted: the client cannot know the table's
    // cells, and the identifier binds masks to a setup, not to contents. What that does to decoding is in
    // `masks_of_the_same_setup_and_other_contents_decode_an_answer_to_other_cells` below.
    let mut tampered = masks.clone();
    tampered[40] ^= 1;
    assert!(Client::new(TableSetup::new(2048, 2048).unwrap(), &tampered).is_ok());
}

#[test]
fn answers_of_another_length_setup_or_request_are_refused() {
    let (server, client) = common::table(2048, 2048);
    let a = client.request_from_randomness(3, [3; 32]).unwrap();
    let b = client.request_from_randomness(4, [4; 32]).unwrap();
    let (answer_a, _) = server.respond(a.bytes()).unwrap();
    // Another length.
    assert_eq!(
        message(client.decode(&a, &answer_a[..answer_a.len() - 1])),
        "an answer from a table of 2048 columns is 5700 bytes, got 5699"
    );
    assert_eq!(
        message(client.decode(&a, &[])),
        "an answer from a table of 2048 columns is 5700 bytes, got 0"
    );
    // Another request's answer: it carries the other request's SHA-256.
    let text = message(client.decode(&b, &answer_a));
    assert!(
        text.starts_with("this answer is not bound to this request"),
        "{text}"
    );
    // Another setup's answer, of the same length: a 4,096-row table of the same width.
    let (other_server, other_client) = common::table(4096, 2048);
    let other = other_client.request_from_randomness(3, [3; 32]).unwrap();
    let (other_answer, _) = other_server.respond(other.bytes()).unwrap();
    assert_eq!(other_answer.len(), answer_a.len());
    let text = message(client.decode(&a, &other_answer));
    assert!(
        text.starts_with("this answer is not bound to this request"),
        "{text}"
    );
    // The right answer still decodes after all of that.
    assert_eq!(
        client.decode(&a, &answer_a).unwrap(),
        common::row_cells(2048, 2048, 3)
    );
}

#[test]
fn a_state_decodes_only_with_the_masks_it_was_made_with() {
    // Two tables of one shape and other cells: one setup, other masks.
    let rows = 2048;
    let (_, client) = common::table(rows, 2048);
    let zero = common::server(rows, 2048, vec![0; rows * 2048]);
    let zero_client = Client::new(
        TableSetup::new(rows, 2048).unwrap(),
        &zero.published().to_bytes(),
    )
    .unwrap();
    let state = zero_client.request_from_randomness(9, [9; 32]).unwrap();
    let (answer, _) = zero.respond(state.bytes()).unwrap();
    assert_eq!(zero_client.decode(&state, &answer).unwrap(), vec![0; 2048]);
    let text = message(client.decode(&state, &answer));
    assert!(
        text.starts_with("this answer is not bound to this request"),
        "{text}"
    );
    assert!(text.contains("mask digest"), "{text}");
    assert_eq!(profile::response_bytes(2048), answer.len());
}

/// The answer's body starts after the magic, the setup identifier and the request's SHA-256.
const BODY: usize = profile::HEADER_BYTES + profile::REQUEST_DIGEST_BYTES;

#[test]
fn a_forged_body_under_a_right_header_decodes_to_other_cells_without_an_error() {
    let (server, client) = common::table(2048, 2048);
    let want = common::row_cells(2048, 2048, 3);
    let state = client.request_from_randomness(3, [3; 32]).unwrap();
    let (answer, _) = server.respond(state.bytes()).unwrap();
    assert_eq!(client.decode(&state, &answer).unwrap(), want);

    // The top bit of the body's first 22-bit coefficient (bit 21) moves one cell by half the plaintext modulus, 2^15,
    // and no other.
    let mut flipped = answer.clone();
    flipped[BODY + 2] ^= 1 << 5;
    let cells = client.decode(&state, &flipped).unwrap();
    let moved: Vec<usize> = (0..cells.len()).filter(|&i| cells[i] != want[i]).collect();
    assert_eq!(moved.len(), 1, "{moved:?}");
    assert_eq!(cells[moved[0]], want[moved[0]] ^ 0x8000);

    // A body of zeros, of ones, and of bytes from a seeded stream: each decodes, to cells that are not the row's.
    let stream: Vec<u8> = (0..answer.len() - BODY)
        .map(|i| common::cell(i as u32 ^ 0x5eed) as u8)
        .collect();
    for body in [
        vec![0u8; answer.len() - BODY],
        vec![0xff; answer.len() - BODY],
        stream,
    ] {
        let mut forged = answer[..BODY].to_vec();
        forged.extend(body);
        let cells = client.decode(&state, &forged).unwrap();
        assert_eq!(cells.len(), 2048);
        assert_ne!(cells, want);
    }
}

#[test]
fn masks_of_the_same_setup_and_other_contents_decode_an_answer_to_other_cells() {
    let rows = 2048;
    let (server, client) = common::table(rows, 2048);
    let want = common::row_cells(rows, 2048, 9);
    let masks = server.published().to_bytes();

    // The masks of another table of the same shape (all cells zero): same setup, other contents. The request does
    // not depend on the masks, so the real table's server answers it; decoding with the other masks gives other cells.
    let zero = common::server(rows, 2048, vec![0; rows * 2048]);
    let other = Client::new(
        TableSetup::new(rows, 2048).unwrap(),
        &zero.published().to_bytes(),
    )
    .unwrap();
    let state = other.request_from_randomness(9, [9; 32]).unwrap();
    let (answer, _) = server.respond(state.bytes()).unwrap();
    let cells = other.decode(&state, &answer).unwrap();
    assert_ne!(cells, want);
    assert_eq!(
        client
            .decode(
                &client.request_from_randomness(9, [9; 32]).unwrap(),
                &answer
            )
            .unwrap(),
        want
    );

    // The real masks with one bit changed: the top bit of the first 29-bit mask coefficient (byte 39, bit 4) changes
    // the decoded row; a low bit (byte 40, bit 0: bit 3 of the second coefficient) stays within the decoding's error
    // margin and changes nothing.
    for (byte, bit, decodes_true) in [(39, 4, false), (40, 0, true)] {
        let mut tampered = masks.clone();
        tampered[byte] ^= 1 << bit;
        let changed = Client::new(TableSetup::new(rows, 2048).unwrap(), &tampered).unwrap();
        let state = changed.request_from_randomness(9, [9; 32]).unwrap();
        let cells = changed.decode(&state, &answer).unwrap();
        assert_eq!(cells == want, decodes_true, "byte {byte}, bit {bit}");
    }
}

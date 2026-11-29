//! What the client's tests and its test vectors share: the cells of the vector tables, the randomness of each vector
//! request, a server over a table (upstream's `NativeServer`, the same setup), and the vectors themselves
//! (`test/private-sync/vectors/ipir-sp-client/`, written by the example `write_vectors`).
#![allow(dead_code)]

use ipir_sp::native::NativeServer;
use ipir_sp_client::{profile, Client, TableSetup};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::path::PathBuf;

/// The tables of the round-trip vectors, rows × columns.
pub const SHAPES: [(usize, usize); 5] = [
    (2048, 2048),
    (2048, 4096),
    (4096, 8192),
    (8192, 2048),
    (32768, 2048),
];

/// The row counts of the request vectors.
pub const REQUEST_ROWS: [usize; 3] = [2048, 8192, 32768];

/// The rows each vector reads in a table of `rows` rows: the first, one past the middle, the last.
pub fn rows_read(rows: usize) -> [usize; 3] {
    [0, rows / 2 + 1, rows - 1]
}

/// The cell at `index` (`col × rows + row`) of every vector table: the low 16 bits of `lowbias32(index)` (Chris
/// Wellons's integer hash: `x ^= x >> 16; x *= 0x7feb352d; x ^= x >> 15; x *= 0x846ca68b; x ^= x >> 16`, wrapping 32-bit
/// products). A client computes the true cells of a row without the table.
pub fn cell(index: u32) -> u16 {
    let mut x = index;
    x ^= x >> 16;
    x = x.wrapping_mul(0x7feb_352d);
    x ^= x >> 15;
    x = x.wrapping_mul(0x846c_a68b);
    x ^= x >> 16;
    x as u16
}

/// A vector table's cells, column-major (cell (row, col) is `cells[col * rows + row]`).
pub fn cells(rows: usize, cols: usize) -> Vec<u16> {
    (0..rows * cols).map(|i| cell(i as u32)).collect()
}

/// The true cells of one row of a vector table.
pub fn row_cells(rows: usize, cols: usize, row: usize) -> Vec<u16> {
    (0..cols)
        .map(|col| cell((col * rows + row) as u32))
        .collect()
}

/// The 32 bytes a vector request draws: SHA-256 of ASCII `ipir-sp-client/vector/`, then `rows` and `row` as `u64`
/// little-endian. The request for one row of tables of one row count is the same at every width.
pub fn randomness(rows: usize, row: usize) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"ipir-sp-client/vector/");
    h.update((rows as u64).to_le_bytes());
    h.update((row as u64).to_le_bytes());
    h.finalize().into()
}

/// A server over a table of this profile, with the client's setup.
pub fn server(rows: usize, cols: usize, cells: Vec<u16>) -> NativeServer {
    NativeServer::build(TableSetup::new(rows, cols).unwrap().into_native(), cells).unwrap()
}

/// A server over a vector table, and the client of that table.
pub fn table(rows: usize, cols: usize) -> (NativeServer, Client) {
    let server = server(rows, cols, cells(rows, cols));
    let masks = server.published().to_bytes();
    let client = Client::new(TableSetup::new(rows, cols).unwrap(), &masks).unwrap();
    (server, client)
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

/// A row's cells as the WebAssembly writes them: `u16` little-endian.
pub fn cell_bytes(cells: &[u16]) -> Vec<u8> {
    cells.iter().flat_map(|c| c.to_le_bytes()).collect()
}

/// The folder of the vectors.
pub fn vectors_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../test-vectors/ipir-sp-client")
}

fn json_file(value: &Value) -> Vec<u8> {
    let mut text = serde_json::to_string_pretty(value).unwrap();
    text.push('\n');
    text.into_bytes()
}

/// Every file of the vectors, by name: `requests.json`, `round-trips.json`, and the masks and answers it names. Each
/// answer is checked to decode to its row's true cells before it is written.
pub fn vectors() -> Vec<(String, Vec<u8>)> {
    let mut files = Vec::new();

    let mut requests = Vec::new();
    for rows in REQUEST_ROWS {
        let setup = TableSetup::new(rows, profile::RING).unwrap();
        for row in rows_read(rows) {
            let r = randomness(rows, row);
            let bytes = setup.request_from_randomness(row, r).unwrap();
            assert_eq!(bytes.len(), profile::request_bytes(rows));
            requests.push(json!({
                "rows": rows,
                "row": row,
                "randomness": hex(&r),
                "setupId": hex(&setup.id()),
                "length": bytes.len(),
                "sha256": sha256_hex(&bytes),
                "firstBytes": hex(&bytes[..64]),
                "lastBytes": hex(&bytes[bytes.len() - 32..]),
            }));
        }
    }
    files.push((
        "requests.json".to_string(),
        json_file(&json!({
            "description": "Requests of the IPIR+SP profile ipir-sp-1 built from fixed randomness (docs/private-sync/ipir-sp/wasm-client.md). For each: the table's rows, the row read, the 32 bytes of randomness the request draws (SHA-256 of ASCII ipir-sp-client/vector/, then rows and row as u64 little-endian), the setup identifier, and the request: its length, its SHA-256, its first 64 bytes and its last 32 bytes, in hex. A request does not depend on the table's column count.",
            "profile": profile::NAME,
            "requests": requests,
        })),
    ));

    let mut tables = Vec::new();
    for (rows, cols) in SHAPES {
        let (server, client) = table(rows, cols);
        let masks = server.published().to_bytes();
        assert_eq!(masks.len(), profile::masks_bytes(cols));
        let masks_name = format!("masks-{rows}x{cols}.bin");
        let mut reads = Vec::new();
        for row in rows_read(rows) {
            let r = randomness(rows, row);
            let state = client.request_from_randomness(row, r).unwrap();
            let (answer, _) = server.respond(state.bytes()).unwrap();
            assert_eq!(answer.len(), profile::response_bytes(cols));
            let want = row_cells(rows, cols, row);
            assert_eq!(
                client.decode(&state, &answer).unwrap(),
                want,
                "{rows} × {cols}, row {row}"
            );
            let answer_name = format!("answer-{rows}x{cols}-row-{row}.bin");
            reads.push(json!({
                "row": row,
                "randomness": hex(&r),
                "requestSha256": sha256_hex(state.bytes()),
                "answer": answer_name,
                "answerBytes": answer.len(),
                "answerSha256": sha256_hex(&answer),
                "cellsSha256": sha256_hex(&cell_bytes(&want)),
                "firstCells": want[..4],
                "lastCells": want[cols - 4..],
            }));
            files.push((answer_name, answer));
        }
        tables.push(json!({
            "rows": rows,
            "cols": cols,
            "setupId": hex(&client.setup().id()),
            "masks": masks_name,
            "masksBytes": masks.len(),
            "masksSha256": sha256_hex(&masks),
            "reads": reads,
        }));
        files.push((masks_name, masks));
    }
    files.push((
        "round-trips.json".to_string(),
        json_file(&json!({
            "description": "Tables of the IPIR+SP profile ipir-sp-1, each with its published masks, and for three rows of each a request built from fixed randomness (as in requests.json), the server's answer, and the row's true cells (docs/private-sync/ipir-sp/wasm-client.md). Cell (row, col) of every table is the low 16 bits of lowbias32(col * rows + row). Masks and answers are the .bin files named; cellsSha256 is the SHA-256 of the row's cells as u16 little-endian; firstCells and lastCells are its first and last four cells.",
            "profile": profile::NAME,
            "tables": tables,
        })),
    ));
    files.sort_by(|a, b| a.0.cmp(&b.0));
    files
}

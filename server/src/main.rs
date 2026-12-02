//! ps-server: builds IPIR+SP tables of random cells and answers requests over plain HTTP (std only, one connection at
//! a time), so that each platform's client does a full round trip against the native server code.
//!
//!   ps-server [--port 8787] [--listen 127.0.0.1] [--web DIR] [--reports FILE] [--table ROWSxCOLS]...
//!   (default table: 2048x2048)
//!
//! It listens on 127.0.0.1 unless `--listen` gives another address: a phone on the network needs the machine's
//! local address there, and then `POST /report` and every table are open to that network while it runs.
//!
//! Routes (a table is named `ROWSxCOLS`):
//!   GET  /tables                  JSON list of the tables (rows, cols, setup identifier, byte lengths)
//!   GET  /t/{name}/masks          the published masks
//!   GET  /t/{name}/row/{n}        the expected row, `u16` little-endian (for the byte-for-byte check)
//!   POST /t/{name}/answer         body: one request; answer: its response
//!   POST /report                  body: one JSON line, appended to the reports file and printed
//!   GET  /{path}                  a file of the web folder

use ipir_sp::native::NativeServer;
use ipir_sp_client::{TableSetup, profile};
use rand_chacha::{
    ChaCha20Rng,
    rand_core::{RngCore, SeedableRng},
};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::time::Instant;

struct Table {
    name: String,
    rows: usize,
    cols: usize,
    cells: Vec<u16>,
    id: [u8; 32],
    server: NativeServer,
    masks: Vec<u8>,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn build(rows: usize, cols: usize) -> Table {
    let mut rng = ChaCha20Rng::seed_from_u64((rows * cols) as u64);
    let cells: Vec<u16> = (0..rows * cols).map(|_| rng.next_u32() as u16).collect();
    // The setup of the profile `ipir-sp-1`: it depends on the rows, with zero seed and snapshot (the client crate).
    let setup = TableSetup::new(rows, cols).expect("shape");
    let id = setup.id();
    let t = Instant::now();
    let server = NativeServer::build(setup.into_native(), cells.clone()).expect("build");
    let masks = server.published().to_bytes();
    eprintln!("built {rows}x{cols} in {:?} (masks {} bytes)", t.elapsed(), masks.len());
    Table {
        name: format!("{rows}x{cols}"),
        rows,
        cols,
        cells,
        id,
        server,
        masks,
    }
}

fn setup_json(t: &Table) -> String {
    format!(
        r#"{{"name":"{}","rows":{},"cols":{},"id":"{}","masksBytes":{},"requestBytes":{},"responseBytes":{}}}"#,
        t.name,
        t.rows,
        t.cols,
        hex(&t.id),
        t.masks.len(),
        profile::request_bytes(t.rows),
        profile::response_bytes(t.cols)
    )
}

fn reply(stream: &mut TcpStream, status: &str, kind: &str, body: &[u8]) {
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {kind}\r\nContent-Length: {}\r\nAccess-Control-Allow-Origin: *\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(head.as_bytes()).and_then(|_| stream.write_all(body));
}

fn handle(mut stream: TcpStream, tables: &[Table], web: &PathBuf, reports: &PathBuf) -> std::io::Result<()> {
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut line = String::new();
    reader.read_line(&mut line)?;
    let mut parts = line.split_whitespace();
    let (method, path) = (
        parts.next().unwrap_or("").to_string(),
        parts.next().unwrap_or("/").to_string(),
    );
    let mut length = 0usize;
    loop {
        let mut header = String::new();
        if reader.read_line(&mut header)? == 0 || header == "\r\n" || header == "\n" {
            break;
        }
        if let Some((k, v)) = header.split_once(':')
            && k.eq_ignore_ascii_case("content-length")
        {
            length = v.trim().parse().unwrap_or(0);
        }
    }
    let mut body = vec![0u8; length];
    reader.read_exact(&mut body)?;
    let path = path.split('?').next().unwrap_or("/").to_string();
    let segments: Vec<&str> = path.trim_start_matches('/').split('/').collect();

    match (method.as_str(), segments.as_slice()) {
        ("OPTIONS", _) => {
            let head = "HTTP/1.1 204 No Content\r\nAccess-Control-Allow-Origin: *\r\nAccess-Control-Allow-Methods: GET, POST\r\nAccess-Control-Allow-Headers: content-type\r\nConnection: close\r\n\r\n";
            stream.write_all(head.as_bytes())?;
        }
        ("GET", ["tables"]) => {
            let list: Vec<String> = tables.iter().map(setup_json).collect();
            reply(
                &mut stream,
                "200 OK",
                "application/json",
                format!("[{}]", list.join(",")).as_bytes(),
            );
        }
        (_, ["t", name, rest @ ..]) => {
            let Some(t) = tables.iter().find(|t| t.name == *name) else {
                reply(&mut stream, "404 Not Found", "text/plain", b"no such table");
                return Ok(());
            };
            match (method.as_str(), rest) {
                ("GET", ["masks"]) => reply(&mut stream, "200 OK", "application/octet-stream", &t.masks),
                ("GET", ["row", n]) => match n.parse::<usize>() {
                    Ok(row) if row < t.rows => {
                        let bytes: Vec<u8> = (0..t.cols)
                            .flat_map(|col| t.cells[col * t.rows + row].to_le_bytes())
                            .collect();
                        reply(&mut stream, "200 OK", "application/octet-stream", &bytes)
                    }
                    _ => reply(&mut stream, "400 Bad Request", "text/plain", b"bad row"),
                },
                ("POST", ["answer"]) => {
                    let start = Instant::now();
                    match t.server.respond(&body) {
                        Ok((answer, _)) => {
                            eprintln!(
                                "{}: answered a {}-byte request in {:?}",
                                t.name,
                                body.len(),
                                start.elapsed()
                            );
                            reply(&mut stream, "200 OK", "application/octet-stream", &answer)
                        }
                        Err(e) => reply(&mut stream, "400 Bad Request", "text/plain", e.to_string().as_bytes()),
                    }
                }
                _ => reply(&mut stream, "404 Not Found", "text/plain", b"not found"),
            }
        }
        ("POST", ["report"]) => {
            let text = String::from_utf8_lossy(&body).replace('\n', " ");
            println!("REPORT {text}");
            let mut file = std::fs::OpenOptions::new().create(true).append(true).open(reports)?;
            writeln!(file, "{text}")?;
            reply(&mut stream, "200 OK", "text/plain", b"ok");
        }
        ("GET", _) => {
            let rel = if path == "/" {
                "index.html".to_string()
            } else {
                path.trim_start_matches('/').to_string()
            };
            if rel.contains("..") {
                reply(&mut stream, "400 Bad Request", "text/plain", b"bad path");
                return Ok(());
            }
            match std::fs::read(web.join(&rel)) {
                Ok(bytes) => {
                    let kind = match rel.rsplit('.').next() {
                        Some("html") => "text/html; charset=utf-8",
                        Some("js" | "mjs") => "text/javascript",
                        Some("wasm") => "application/wasm",
                        _ => "application/octet-stream",
                    };
                    reply(&mut stream, "200 OK", kind, &bytes)
                }
                Err(_) => reply(&mut stream, "404 Not Found", "text/plain", b"not found"),
            }
        }
        _ => reply(&mut stream, "405 Method Not Allowed", "text/plain", b""),
    }
    Ok(())
}

fn main() {
    let mut args = std::env::args().skip(1);
    let (mut port, mut listen, mut web, mut reports, mut shapes) = (
        8787u16,
        String::from("127.0.0.1"),
        PathBuf::from("web"),
        PathBuf::from("results/reports.jsonl"),
        Vec::new(),
    );
    while let Some(arg) = args.next() {
        let value = args.next().expect("a value after each flag");
        match arg.as_str() {
            "--port" => port = value.parse().expect("port"),
            "--listen" => listen = value,
            "--web" => web = value.into(),
            "--reports" => reports = value.into(),
            "--table" => {
                let (r, c) = value.split_once('x').expect("ROWSxCOLS");
                shapes.push((r.parse().expect("rows"), c.parse().expect("cols")));
            }
            _ => panic!("unknown flag {arg}"),
        }
    }
    if shapes.is_empty() {
        shapes.push((2048, 2048));
    }
    if let Some(dir) = reports.parent() {
        std::fs::create_dir_all(dir).expect("reports folder");
    }
    let tables: Vec<Table> = shapes.into_iter().map(|(r, c)| build(r, c)).collect();
    let listener = TcpListener::bind((listen.as_str(), port)).expect("bind");
    eprintln!("listening on http://{listen}:{port}");
    for stream in listener.incoming().flatten() {
        if let Err(e) = handle(stream, &tables, &web, &reports) {
            eprintln!("connection: {e}");
        }
    }
}

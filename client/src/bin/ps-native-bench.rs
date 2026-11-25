//! The native baseline: the same round trip as the platforms, through `ps_client`'s UniFFI-facing API, on the host.
//!
//!   ps-native-bench [http://127.0.0.1:8787] [requests per table, default 5]

use ps_client::PsClient;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Instant;

fn http(base: &str, method: &str, path: &str, body: &[u8]) -> Vec<u8> {
    let host = base.trim_start_matches("http://");
    let mut s = TcpStream::connect(host).expect("connect");
    let head = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    s.write_all(head.as_bytes()).unwrap();
    s.write_all(body).unwrap();
    let mut out = Vec::new();
    s.read_to_end(&mut out).unwrap();
    let split = out.windows(4).position(|w| w == b"\r\n\r\n").expect("headers") + 4;
    assert!(
        out.starts_with(b"HTTP/1.1 200"),
        "{}",
        String::from_utf8_lossy(&out[..split])
    );
    out[split..].to_vec()
}

fn field<'a>(obj: &'a str, key: &str) -> &'a str {
    let at = obj.find(&format!("\"{key}\":")).expect(key) + key.len() + 3;
    let rest = &obj[at..];
    let end = rest.find([',', '}']).unwrap();
    rest[..end].trim_matches('"')
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn peak_rss_bytes() -> u64 {
    let mut usage = std::mem::MaybeUninit::<[i64; 18]>::zeroed();
    unsafe extern "C" {
        fn getrusage(who: i32, usage: *mut [i64; 18]) -> i32;
    }
    unsafe { getrusage(0, usage.as_mut_ptr()) };
    // ru_maxrss: the third i64 after two timevals (4 × i64); bytes on macOS.
    unsafe { usage.assume_init()[4] as u64 }
}

fn main() {
    let mut args = std::env::args().skip(1);
    let base = args.next().unwrap_or_else(|| "http://127.0.0.1:8787".into());
    let n: usize = args.next().map(|s| s.parse().unwrap()).unwrap_or(5);
    let list = String::from_utf8(http(&base, "GET", "/tables", b"")).unwrap();
    for obj in list.trim_matches(['[', ']']).split("},{") {
        let (name, rows, cols) = (
            field(obj, "name"),
            field(obj, "rows").parse::<u32>().unwrap(),
            field(obj, "cols").parse::<u32>().unwrap(),
        );
        let masks = http(&base, "GET", &format!("/t/{name}/masks"), b"");
        let t = Instant::now();
        let client = PsClient::new(
            rows,
            cols,
            unhex(field(obj, "seed")),
            unhex(field(obj, "snapshot")),
            masks.clone(),
        )
        .unwrap();
        let load_ms = t.elapsed().as_secs_f64() * 1e3;
        assert_eq!(client.setup_id(), unhex(field(obj, "id")));
        let (mut q, mut d, mut ok) = (Vec::new(), Vec::new(), true);
        let (mut qlen, mut alen) = (0, 0);
        for i in 0..n {
            let row = (i as u32 * 7919 + 5) % rows;
            let t = Instant::now();
            let request = client.request(row).unwrap();
            let bytes = request.bytes();
            q.push(t.elapsed().as_secs_f64() * 1e3);
            let answer = http(&base, "POST", &format!("/t/{name}/answer"), &bytes);
            let t = Instant::now();
            let decoded = client.decode(request, answer.clone()).unwrap();
            d.push(t.elapsed().as_secs_f64() * 1e3);
            ok &= decoded == http(&base, "GET", &format!("/t/{name}/row/{row}"), b"");
            (qlen, alen) = (bytes.len(), answer.len());
        }
        let med = |v: &mut Vec<f64>| {
            v.sort_by(|a, b| a.partial_cmp(b).unwrap());
            v[v.len() / 2]
        };
        let report = format!(
            r#"{{"platform":"macos-native","table":"{name}","match":{ok},"requests":{n},"loadMs":{load_ms:.2},"queryMsMedian":{:.2},"decodeMsMedian":{:.2},"masksBytes":{},"requestBytes":{qlen},"answerBytes":{alen},"peakRssBytes":{}}}"#,
            med(&mut q),
            med(&mut d),
            masks.len(),
            peak_rss_bytes()
        );
        println!("{report}");
        http(&base, "POST", "/report", report.as_bytes());
    }
}

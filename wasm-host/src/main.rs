//! The same round trip as the Web page, with the C-ABI `pss-ipir.wasm` run by wasmtime on the host.
//!
//!   ps-wasm-host <wasm file> <cranelift|pulley> [http://127.0.0.1:8787] [requests per table]
//!
//! `pulley` is wasmtime's portable interpreter: the way an embedded wasm runtime runs on iOS, where an App Store app
//! may not map executable memory (no JIT). `cranelift` compiles to native code, as wasmtime would on Android.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Instant;
use wasmtime::{Caller, Config, Engine, Instance, Linker, Memory, Module, Store, TypedFunc};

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
    rest[..rest.find([',', '}']).unwrap()].trim_matches('"')
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

struct Wasm {
    store: Store<()>,
    memory: Memory,
    alloc: TypedFunc<u32, u32>,
    dealloc: TypedFunc<(u32, u32), ()>,
    client_new: TypedFunc<(u32, u32, u32, u32, u32, u32), u32>,
    request_new: TypedFunc<(u32, u32, u32, u32), u32>,
    decode: TypedFunc<(u32, u32, u32, u32, u32, u32), i32>,
    request_free: TypedFunc<u32, ()>,
    request_bytes: TypedFunc<u32, u32>,
}

impl Wasm {
    fn put(&mut self, bytes: &[u8]) -> u32 {
        let p = self.alloc.call(&mut self.store, bytes.len() as u32).unwrap();
        self.memory.write(&mut self.store, p as usize, bytes).unwrap();
        p
    }
    fn get(&mut self, p: u32, len: usize) -> Vec<u8> {
        let mut out = vec![0; len];
        self.memory.read(&self.store, p as usize, &mut out).unwrap();
        out
    }
}

fn main() {
    let mut args = std::env::args().skip(1);
    let wasm_path = args.next().expect("wasm file");
    let mode = args.next().expect("cranelift|pulley");
    let base = args.next().unwrap_or_else(|| "http://127.0.0.1:8787".into());
    let n: usize = args.next().map(|s| s.parse().unwrap()).unwrap_or(7);

    let mut config = Config::new();
    if mode == "pulley" {
        config.target("pulley64").unwrap();
    }
    let engine = Engine::new(&config).unwrap();
    let t = Instant::now();
    let module = Module::from_file(&engine, &wasm_path).unwrap();
    let compile_ms = t.elapsed().as_secs_f64() * 1e3;
    let mut linker = Linker::new(&engine);
    linker
        .func_wrap(
            "env",
            "fill_random",
            |mut caller: Caller<'_, ()>, ptr: u32, len: u32| {
                let memory = caller.get_export("memory").unwrap().into_memory().unwrap();
                let mut buf = vec![0u8; len as usize];
                getrandom::getrandom(&mut buf).unwrap();
                memory.write(&mut caller, ptr as usize, &buf).unwrap();
            },
        )
        .unwrap();
    let mut store = Store::new(&engine, ());
    let instance: Instance = linker.instantiate(&mut store, &module).unwrap();
    macro_rules! f {
        ($name:literal) => {
            instance.get_typed_func(&mut store, $name).unwrap()
        };
    }
    let mut w = Wasm {
        memory: instance.get_memory(&mut store, "memory").unwrap(),
        alloc: f!("alloc"),
        dealloc: f!("dealloc"),
        client_new: f!("client_new"),
        request_new: f!("request_new"),
        decode: f!("decode"),
        request_free: f!("request_free"),
        request_bytes: f!("request_bytes"),
        store,
    };

    let list = String::from_utf8(http(&base, "GET", "/tables", b"")).unwrap();
    for obj in list.trim_matches(['[', ']']).split("},{") {
        let (name, rows, cols) = (
            field(obj, "name"),
            field(obj, "rows").parse::<u32>().unwrap(),
            field(obj, "cols").parse::<u32>().unwrap(),
        );
        let masks = http(&base, "GET", &format!("/t/{name}/masks"), b"");
        let (s, k, m) = (
            w.put(&unhex(field(obj, "seed"))),
            w.put(&unhex(field(obj, "snapshot"))),
            w.put(&masks),
        );
        let t = Instant::now();
        let client = w
            .client_new
            .call(&mut w.store, (rows, cols, s, k, m, masks.len() as u32))
            .unwrap();
        let load_ms = t.elapsed().as_secs_f64() * 1e3;
        assert_ne!(client, 0);
        let (mut q, mut d, mut ok) = (Vec::new(), Vec::new(), true);
        let qlen = w.request_bytes.call(&mut w.store, rows).unwrap();
        let mut alen = 0;
        for i in 0..n {
            let row = (i as u32 * 7919 + 5) % rows;
            let out = w.alloc.call(&mut w.store, qlen).unwrap();
            let t = Instant::now();
            let state = w.request_new.call(&mut w.store, (client, row, out, qlen)).unwrap();
            q.push(t.elapsed().as_secs_f64() * 1e3);
            assert_ne!(state, 0);
            let bytes = w.get(out, qlen as usize);
            w.dealloc.call(&mut w.store, (out, qlen)).unwrap();
            let answer = http(&base, "POST", &format!("/t/{name}/answer"), &bytes);
            alen = answer.len();
            let a = w.put(&answer);
            let rowp = w.alloc.call(&mut w.store, 2 * cols).unwrap();
            let t = Instant::now();
            let status = w
                .decode
                .call(&mut w.store, (client, state, a, alen as u32, rowp, 2 * cols))
                .unwrap();
            d.push(t.elapsed().as_secs_f64() * 1e3);
            assert_eq!(status, 0);
            let decoded = w.get(rowp, 2 * cols as usize);
            w.request_free.call(&mut w.store, state).unwrap();
            ok &= decoded == http(&base, "GET", &format!("/t/{name}/row/{row}"), b"");
        }
        let med = |v: &mut Vec<f64>| {
            v.sort_by(|a, b| a.partial_cmp(b).unwrap());
            v[v.len() / 2]
        };
        let report = format!(
            r#"{{"platform":"macos-wasmtime36-{mode}","table":"{name}","match":{ok},"requests":{n},"compileMs":{compile_ms:.2},"loadMs":{load_ms:.2},"queryMsMedian":{:.2},"decodeMsMedian":{:.2},"masksBytes":{},"requestBytes":{qlen},"answerBytes":{alen},"wasmMemoryBytes":{}}}"#,
            med(&mut q),
            med(&mut d),
            masks.len(),
            w.memory.data_size(&w.store)
        );
        println!("{report}");
        http(&base, "POST", "/report", report.as_bytes());
    }
}

//! `prove-bench` (feature `bench`): measures the library's `prove` on the Mac, or in an iOS simulator through
//! `xcrun simctl spawn`. It reads the proving material from a folder (the data provider's file names below it), proves
//! one unproved transaction `--repeat` times with `--threads` threads in this one process, writes each proved
//! transaction to `--out`, and prints one JSON line a proof and one for the run:
//!
//!   {"label":…,"transaction":…,"threads":…,"attempt":…,"ms":…,"cpuMs":…,"peakSampledBytes":…,"bytes":…,"sha256":…,
//!    "load":[1, 5, 15 minutes],"file":…}
//!   {"label":…,"summary":true,"readMs":…,"materialMs":…,"lifetimePeakFootprintBytes":…,"maxRssBytes":…,"load":[…]}
//!
//! The first attempt reads the prover keys (the ledger keeps the last five it read, process-wide), later ones find
//! them read. `peakSampledBytes` is the process's largest physical footprint seen every 2 ms during that proof;
//! `lifetimePeakFootprintBytes` is the kernel's peak footprint of the whole process (`proc_pid_rusage`), the material
//! held. Usage:
//!
//!   prove-bench --material <folder> --transaction <file> --threads <n> [--repeat <r>] [--out <folder>] [--label <l>]

use ps_client::{MaterialFile, ProvingMaterial, prove};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

fn usage() -> ! {
    eprintln!(
        "usage: prove-bench --material <folder> --transaction <file> --threads <n> [--repeat <r>] [--out <folder>] [--label <l>]"
    );
    std::process::exit(2)
}

/// The process's resource usage (`proc_pid_rusage`, `RUSAGE_INFO_V4`).
fn rusage() -> libc::rusage_info_v4 {
    let mut info: libc::rusage_info_v4 = unsafe { std::mem::zeroed() };
    let status = unsafe {
        libc::proc_pid_rusage(
            libc::getpid(),
            libc::RUSAGE_INFO_V4,
            (&mut info as *mut libc::rusage_info_v4).cast(),
        )
    };
    assert_eq!(status, 0, "proc_pid_rusage should succeed for this process");
    info
}

/// The process's user and system CPU time so far, in milliseconds.
fn cpu_ms() -> f64 {
    let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
    unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut usage) };
    let ms = |t: libc::timeval| t.tv_sec as f64 * 1000.0 + t.tv_usec as f64 / 1000.0;
    ms(usage.ru_utime) + ms(usage.ru_stime)
}

/// The largest resident set so far, in bytes (`getrusage`; bytes on Apple systems).
fn max_rss() -> u64 {
    let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
    unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut usage) };
    usage.ru_maxrss as u64
}

/// The load average over 1, 5 and 15 minutes.
fn load() -> String {
    let mut averages = [0f64; 3];
    let n = unsafe { libc::getloadavg(averages.as_mut_ptr(), 3) };
    if n != 3 {
        return "null".into();
    }
    format!("[{:.2},{:.2},{:.2}]", averages[0], averages[1], averages[2])
}

/// The files below `folder`, under their names relative to it, `manifest.json` left out.
fn read_material(folder: &Path) -> Vec<MaterialFile> {
    fn walk(root: &Path, dir: &Path, out: &mut Vec<MaterialFile>) {
        let mut entries: Vec<PathBuf> = std::fs::read_dir(dir)
            .expect("the material folder should be readable")
            .map(|e| e.expect("a folder entry").path())
            .collect();
        entries.sort();
        for path in entries {
            if path.is_dir() {
                walk(root, &path, out);
            } else if path
                .file_name()
                .is_some_and(|n| n != "manifest.json" && !n.to_string_lossy().starts_with('.'))
            {
                let name = path
                    .strip_prefix(root)
                    .expect("below the root")
                    .to_string_lossy()
                    .replace('\\', "/");
                out.push(MaterialFile {
                    name,
                    bytes: std::fs::read(&path).expect("a material file should be readable"),
                });
            }
        }
    }
    let mut files = Vec::new();
    walk(folder, folder, &mut files);
    files
}

fn json_string(text: &str) -> String {
    let mut out = String::from("\"");
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn main() {
    let mut material_dir = None;
    let mut transaction_file = None;
    let mut threads = None;
    let mut repeat = 2u32;
    let mut out_dir = None;
    let mut label = String::from("prove-bench");
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        let mut value = || args.next().unwrap_or_else(|| usage());
        match arg.as_str() {
            "--material" => material_dir = Some(PathBuf::from(value())),
            "--transaction" => transaction_file = Some(PathBuf::from(value())),
            "--threads" => threads = Some(value().parse::<u32>().unwrap_or_else(|_| usage())),
            "--repeat" => repeat = value().parse().unwrap_or_else(|_| usage()),
            "--out" => out_dir = Some(PathBuf::from(value())),
            "--label" => label = value(),
            _ => usage(),
        }
    }
    let (Some(material_dir), Some(transaction_file), Some(threads)) = (material_dir, transaction_file, threads) else {
        usage()
    };
    let transaction_name = transaction_file
        .file_name()
        .map(|n| n.to_string_lossy().trim_end_matches(".unproven.bin").to_string())
        .unwrap_or_default();

    let started = Instant::now();
    let files = read_material(&material_dir);
    let unproven = std::fs::read(&transaction_file).expect("the transaction file should be readable");
    let read_ms = started.elapsed().as_secs_f64() * 1000.0;
    let started = Instant::now();
    let material = ProvingMaterial::new(files).unwrap_or_else(|e| {
        eprintln!("material refused: {e}");
        std::process::exit(1)
    });
    let material_ms = started.elapsed().as_secs_f64() * 1000.0;

    for attempt in 1..=repeat {
        // The physical footprint, sampled every 2 ms while the proof runs.
        let peak = Arc::new(AtomicU64::new(rusage().ri_phys_footprint));
        let done = Arc::new(AtomicBool::new(false));
        let sampler = {
            let (peak, done) = (peak.clone(), done.clone());
            std::thread::spawn(move || {
                while !done.load(Ordering::Acquire) {
                    peak.fetch_max(rusage().ri_phys_footprint, Ordering::AcqRel);
                    std::thread::sleep(Duration::from_millis(2));
                }
            })
        };
        let load_before = load();
        let cpu_before = cpu_ms();
        let started = Instant::now();
        let result = prove(unproven.clone().into(), material.clone(), threads);
        let ms = started.elapsed().as_secs_f64() * 1000.0;
        let cpu = cpu_ms() - cpu_before;
        done.store(true, Ordering::Release);
        sampler.join().expect("the sampler should end");
        peak.fetch_max(rusage().ri_phys_footprint, Ordering::AcqRel);
        let proved = result.unwrap_or_else(|e| {
            eprintln!("refused: {e}");
            std::process::exit(1)
        });
        let file = out_dir.as_ref().map(|dir| {
            std::fs::create_dir_all(dir).expect("the output folder should be creatable");
            let file = dir.join(format!("{label}-a{attempt}.proved.bin"));
            std::fs::write(&file, &proved).expect("the proved transaction should be writable");
            file.to_string_lossy().to_string()
        });
        println!(
            "{{\"label\":{},\"transaction\":{},\"threads\":{threads},\"attempt\":{attempt},\"ms\":{ms:.1},\"cpuMs\":{cpu:.1},\"peakSampledBytes\":{},\"bytes\":{},\"sha256\":\"{}\",\"loadBefore\":{load_before},\"load\":{},\"file\":{}}}",
            json_string(&label),
            json_string(&transaction_name),
            peak.load(Ordering::Acquire),
            proved.len(),
            Sha256::digest(&proved)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>(),
            load(),
            file.map(|f| json_string(&f)).unwrap_or_else(|| "null".into()),
        );
    }
    let info = rusage();
    println!(
        "{{\"label\":{},\"summary\":true,\"transaction\":{},\"threads\":{threads},\"readMs\":{read_ms:.1},\"materialMs\":{material_ms:.1},\"lifetimePeakFootprintBytes\":{},\"maxRssBytes\":{},\"load\":{}}}",
        json_string(&label),
        json_string(&transaction_name),
        info.ri_lifetime_max_phys_footprint,
        max_rss(),
        load(),
    );
}

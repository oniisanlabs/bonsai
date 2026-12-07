//! Compare single-threaded and multi-threaded signing across the 30 fixture messages.
//!
//! Run with `cargo bench --locked --bench sign_parallel` (or add `-- --workers N`, at least 2;
//! defaults to `min(4, CPUs)`).
use std::time::Instant;
use zpq_blake2_160::{verify, KeyMode, SigningKey, SIGNATURE_BYTES};

const MESSAGES: usize = 30;

fn parse_workers(available: usize) -> usize {
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        let value = if arg == "--workers" {
            args.next().expect("--workers requires an integer argument")
        } else if let Some(v) = arg.strip_prefix("--workers=") {
            v.to_owned()
        } else {
            continue;
        };
        let workers = value
            .parse::<usize>()
            .expect("--workers must be an integer");
        assert!(
            workers >= 2,
            "--workers must be at least 2: the serial row already times one"
        );
        return workers;
    }
    available.clamp(2, 4)
}

fn fixture_message(number: u32) -> Vec<u8> {
    let mut message = b"ZPQ-B2SB-160 fixture message no.".to_vec();
    message.extend(number.to_be_bytes());
    message
}

fn time_sign(key: &SigningKey, message: &[u8], workers: usize) -> ([u8; SIGNATURE_BYTES], f64) {
    let start = Instant::now();
    let sig = key.sign_with_workers(message, workers);
    (sig, start.elapsed().as_secs_f64() * 1000.0)
}

/// Returns `(mean, median, p90, min, max)` in milliseconds (nearest-rank p90).
fn summarize(samples_ms: &[f64]) -> (f64, f64, f64, f64, f64) {
    let mut sorted = samples_ms.to_vec();
    sorted.sort_by(f64::total_cmp);
    let n = sorted.len();
    let mean = sorted.iter().sum::<f64>() / n as f64;
    let median = if n % 2 == 1 {
        sorted[n / 2]
    } else {
        (sorted[n / 2 - 1] + sorted[n / 2]) / 2.0
    };
    let p90 = sorted[(9 * n).div_ceil(10) - 1];
    (mean, median, p90, sorted[0], sorted[n - 1])
}

fn bench_mode(label: &str, mode: KeyMode, parallel_workers: usize, default_workers: usize) {
    let mut secret = [1; 40];
    secret[20..].fill(2);
    let start = Instant::now();
    let key = SigningKey::from_seed(mode, secret, [3; 20]);
    let setup_s = start.elapsed().as_secs_f64();
    let pk = key.public_key();

    let (warmup, _) = time_sign(&key, &fixture_message(129), parallel_workers);
    assert!(verify(&pk, &fixture_message(129), &warmup));

    let mut serial_ms = Vec::with_capacity(MESSAGES);
    let mut parallel_ms = Vec::with_capacity(MESSAGES);
    let mut default_ms = Vec::with_capacity(MESSAGES);

    // Interleave serial and parallel runs on the same messages to reduce frequency drift.
    for (i, number) in (130u32..130 + MESSAGES as u32).enumerate() {
        let message = fixture_message(number);
        let ((s_sig, s_ms), (p_sig, p_ms)) = if i % 2 == 0 {
            (
                time_sign(&key, &message, 1),
                time_sign(&key, &message, parallel_workers),
            )
        } else {
            let p = time_sign(&key, &message, parallel_workers);
            let s = time_sign(&key, &message, 1);
            (s, p)
        };
        assert_eq!(p_sig, s_sig, "{label} message {number}: signature mismatch");
        assert!(verify(&pk, &message, &p_sig));
        serial_ms.push(s_ms);
        parallel_ms.push(p_ms);

        let start = Instant::now();
        let d_sig = key.sign(&message);
        default_ms.push(start.elapsed().as_secs_f64() * 1000.0);
        assert_eq!(d_sig, s_sig, "{label} message {number}: sign() mismatch");
    }

    let (s_mean, s_med, s_p90, s_min, s_max) = summarize(&serial_ms);
    let (p_mean, p_med, p_p90, p_min, p_max) = summarize(&parallel_ms);
    let (d_mean, d_med, d_p90, d_min, d_max) = summarize(&default_ms);

    println!("\n=== {label} (setup {setup_s:.3} s, {MESSAGES} messages: 130..159) ===");
    println!(
        "{:<16} {:>9} {:>9} {:>9} {:>9} {:>9}",
        "workers", "mean ms", "median ms", "p90 ms", "min ms", "max ms"
    );
    println!(
        "{:<16} {:>9.2} {:>9.2} {:>9.2} {:>9.2} {:>9.2}",
        "1 (serial)", s_mean, s_med, s_p90, s_min, s_max
    );
    println!(
        "{:<16} {:>9.2} {:>9.2} {:>9.2} {:>9.2} {:>9.2}",
        format!("{parallel_workers} (parallel)"),
        p_mean,
        p_med,
        p_p90,
        p_min,
        p_max
    );
    println!(
        "{:<16} {:>9.2} {:>9.2} {:>9.2} {:>9.2} {:>9.2}",
        format!("{default_workers} (sign)"),
        d_mean,
        d_med,
        d_p90,
        d_min,
        d_max
    );
    println!(
        "speedup: median {:.2}x ({:.1}% less time), p90 {:.2}x ({:.1}% less time)",
        s_med / p_med,
        (1.0 - p_med / s_med) * 100.0,
        s_p90 / p_p90,
        (1.0 - p_p90 / s_p90) * 100.0
    );
    println!(
        "sign() speedup: median {:.2}x ({:.1}% less time), p90 {:.2}x ({:.1}% less time)",
        s_med / d_med,
        (1.0 - d_med / s_med) * 100.0,
        s_p90 / d_p90,
        (1.0 - d_p90 / s_p90) * 100.0
    );
}

fn main() {
    // `cargo bench` passes `--bench`. `cargo test --all-targets` does not, and has nothing to time.
    if !std::env::args().any(|arg| arg == "--bench") {
        return;
    }
    let available = std::thread::available_parallelism().map_or(1, usize::from);
    let parallel_workers = parse_workers(available);
    println!(
        "arch={} available_cpus={available} parallel_workers={parallel_workers}",
        std::env::consts::ARCH
    );
    bench_mode("custody", KeyMode::Custody, parallel_workers, available);
    bench_mode("regular", KeyMode::Regular, parallel_workers, available);
}

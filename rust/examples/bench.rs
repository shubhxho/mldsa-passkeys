//! Rough timings for keygen / sign / verify. Build with --release.
//!
//!     cargo run --release --example bench

use mldsa_passkeys::mldsa::{self, ML_DSA_44, ML_DSA_65, ML_DSA_87};
use std::hint::black_box;
use std::time::Instant;

fn time(iters: u32, mut f: impl FnMut(u32)) -> f64 {
    for i in 0..iters / 10 {
        f(i);
    }
    let t = Instant::now();
    for i in 0..iters {
        f(i);
    }
    t.elapsed().as_secs_f64() * 1e6 / iters as f64
}

fn main() {
    let iters = 2000;
    println!(
        "{:<10} {:>12} {:>12} {:>12}",
        "", "keygen µs", "sign µs", "verify µs"
    );
    for p in [ML_DSA_44, ML_DSA_65, ML_DSA_87] {
        let msg = [0x42u8; 64];
        let keygen = time(iters, |i| {
            black_box(mldsa::keygen(&p, &[i as u8; 32]));
        });
        let (sk, pk) = mldsa::keygen(&p, &[1; 32]);
        // Different rnd each time so the mean includes rejection-loop variance.
        let sign = time(iters, |i| {
            black_box(sk.sign(&msg, b"", &[(i % 251) as u8; 32]).unwrap());
        });
        let sig = sk.sign(&msg, b"", &[0; 32]).unwrap();
        let verify = time(iters, |_| {
            assert!(black_box(mldsa::verify(&p, &pk, &msg, b"", &sig)));
        });
        println!(
            "{:<10} {:>12.1} {:>12.1} {:>12.1}",
            p.name, keygen, sign, verify
        );
    }
}

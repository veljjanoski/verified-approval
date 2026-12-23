//! Times `count` on pseudo-random lists. Rattle assumes an x86-64-v3 processor, so this does too.
//!
//!     verus --compile rattle/verus/bench.rs -o bench -- -C opt-level=3 -C target-cpu=x86-64-v3 && ./bench
#[path = "count.rs"]
mod count;
use count::{count, Verdict};
use std::{hint::black_box, time::Instant};

fn main() {
    let mut x = 1u32;
    let mut bit = || {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        x & 1024 != 0
    };
    for size in [5, 16, 1000, 1_000_000] {
        let list: Vec<Verdict> = (0..size).map(|_| Verdict { classical: bit(), pq: bit() }).collect();
        let rounds = 200_000_000 / size;
        let mut best = f64::MAX;
        let mut total = 0;
        for _ in 0..7 {
            let start = Instant::now();
            for _ in 0..rounds {
                total = count(black_box(3), black_box(&list));
            }
            best = best.min(start.elapsed().as_secs_f64() / rounds as f64);
        }
        println!("{size} signers: {:.1} ns ({:.3} ns each), {total} approve", best * 1e9, best * 1e9 / size as f64);
    }
}

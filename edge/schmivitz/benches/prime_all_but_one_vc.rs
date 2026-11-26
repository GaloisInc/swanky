use std::hint::black_box;

use criterion::{criterion_group, criterion_main, BatchSize, BenchmarkId, Criterion, Throughput};
use rand::{rngs::StdRng, Rng, SeedableRng};

use schmivitz::bench_api::{self, Key, IV};

/// Tree depths to benchmark. Each tree has 2^depth leaves.
const DEPTHS: &[usize] = &[4, 8, 10, 12, 14, 16];

/// Deterministic key, IV and a challenge (leaf index) valid for `depth`.
fn inputs(depth: usize) -> (Key, IV, Vec<u8>) {
    let mut rng = StdRng::seed_from_u64(0xBA7C ^ depth as u64);
    let r: Key = rng.r#gen();
    let iv: IV = rng.r#gen();
    let leaf: u64 = rng.gen_range(0..(1u64 << depth));
    // num_rec reads bits little-endian, LSB first, so little-endian bytes are a valid challenge.
    let chall = leaf.to_le_bytes().to_vec();
    (r, iv, chall)
}

fn bench_commit(c: &mut Criterion) {
    let mut g = c.benchmark_group("bavc/commit");
    for &depth in DEPTHS {
        let (r, iv, _) = inputs(depth);
        g.throughput(Throughput::Elements(1 << depth)); // leaves per second
        g.bench_with_input(BenchmarkId::from_parameter(depth), &depth, |b, &d| {
            b.iter(|| bench_api::commit(black_box(r), black_box(iv), d))
        });
    }
    g.finish();
}

fn bench_open(c: &mut Criterion) {
    let mut g = c.benchmark_group("bavc/open");
    for &depth in DEPTHS {
        let (r, iv, chall) = inputs(depth);
        let committed = bench_api::commit(r, iv, depth); // setup, not timed
        g.bench_with_input(BenchmarkId::from_parameter(depth), &depth, |b, &d| {
            b.iter_batched(
                || chall.clone(),
                |ch| bench_api::open(black_box(&committed), ch, d),
                BatchSize::SmallInput,
            )
        });
    }
    g.finish();
}

fn bench_reconstruct(c: &mut Criterion) {
    let mut g = c.benchmark_group("bavc/reconstruct");
    for &depth in DEPTHS {
        let (r, iv, chall) = inputs(depth);
        let committed = bench_api::commit(r, iv, depth);
        let opened = bench_api::open(&committed, chall.clone(), depth); // setup, not timed
        g.throughput(Throughput::Elements(1 << depth));
        g.bench_with_input(BenchmarkId::from_parameter(depth), &depth, |b, &d| {
            b.iter_batched(
                || (opened.clone(), chall.clone()),
                |(p, ch)| bench_api::reconstruct(p, ch, black_box(iv), d),
                BatchSize::SmallInput,
            )
        });
    }
    g.finish();
}

criterion_group!(benches, bench_commit, bench_open, bench_reconstruct);
criterion_main!(benches);
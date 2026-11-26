use std::fmt::Debug;
use std::hint::black_box;

use criterion::{
    criterion_group, criterion_main, measurement::WallTime, BatchSize, BenchmarkGroup,
    BenchmarkId, Criterion,
};
use rand::{rngs::StdRng, Rng, SeedableRng};
use schmivitz::bench_api::{self, Key, IV};
use schmivitz::parameters::TAU;
use swanky_field::PrimeFiniteField;
use swanky_field_ff_primes::{F128p, F256p, F64p};
use swanky_field_fft::FieldForFFT;

/// Witness lengths ℓ for `vole_commit` (ℓ̂ = ℓ + 3). Open and verify don't depend on ℓ.
const ELLS: &[usize] = &[1, 1024];

/// Deterministic key, IV and one challenge per tree (same range as the unit test).
fn inputs<Fp>() -> (Key, IV, Vec<Fp>)
where
    Fp: PrimeFiniteField,
    <Fp as TryFrom<u128>>::Error: Debug,
{
    let mut rng = StdRng::seed_from_u64(0x701E);
    let r: Key = rng.r#gen();
    let iv: IV = rng.r#gen();
    let chall = (0..TAU)
        .map(|_| Fp::try_from(rng.gen_range(0..1u128 << 31)).expect("encode failed"))
        .collect();
    (r, iv, chall)
}

fn commit_case<Fp>(g: &mut BenchmarkGroup<'_, WallTime>, field: &str)
where
    Fp: PrimeFiniteField + FieldForFFT<2>,
    <Fp as TryFrom<u128>>::Error: Debug,
{
    let (r, iv, _) = inputs::<Fp>();
    for &ell in ELLS {
        let ell_hat = bench_api::prime_ell_hat_len(ell);
        g.bench_with_input(BenchmarkId::new(field, ell), &ell_hat, |b, &eh| {
            b.iter(|| bench_api::vole_commit::<Fp>(black_box(r), black_box(iv), eh))
        });
    }
}

fn open_case<Fp>(g: &mut BenchmarkGroup<'_, WallTime>, field: &str)
where
    Fp: PrimeFiniteField + FieldForFFT<2>,
    <Fp as TryFrom<u128>>::Error: Debug,
{
    let (r, iv, chall) = inputs::<Fp>();
    let committed = bench_api::vole_commit::<Fp>(r, iv, bench_api::prime_ell_hat_len(1));
    g.bench_function(field, |b| {
        b.iter_batched(
            || (committed.clone(), chall.clone()), // vole_open consumes the decommitment
            |(c, ch)| bench_api::vole_open(c, ch),
            BatchSize::LargeInput,
        )
    });
}

fn verify_case<Fp>(g: &mut BenchmarkGroup<'_, WallTime>, field: &str)
where
    Fp: PrimeFiniteField + FieldForFFT<2>,
    <Fp as TryFrom<u128>>::Error: Debug,
{
    let (r, iv, chall) = inputs::<Fp>();
    let ell_hat = bench_api::prime_ell_hat_len(1);
    assert!(
        bench_api::vole_roundtrip_ok::<Fp>(r, iv, ell_hat, chall.clone()),
        "{field}: commit/open/verify round trip failed"
    );

    let committed = bench_api::vole_commit::<Fp>(r, iv, ell_hat);
    let opened = bench_api::vole_open(committed, chall.clone());
    // Times the verifier's full workload: vole_verify on all τ trees.
    g.bench_function(field, |b| {
        b.iter_batched(
            || opened.clone().into_trees(),
            |trees| {
                for (i, t) in trees.into_iter().enumerate() {
                    black_box(bench_api::vole_verify(t, chall.clone(), iv, i));
                }
            },
            BatchSize::SmallInput,
        )
    });
}

fn bench_vole_commit(c: &mut Criterion) {
    let mut g = c.benchmark_group("vole_prime/vole_commit");
    g.sample_size(20); // each iteration spawns τ threads and is comparatively slow
    commit_case::<F64p>(&mut g, "F64p");
    commit_case::<F128p>(&mut g, "F128p");
    commit_case::<F256p>(&mut g, "F256p");
    g.finish();
}

fn bench_vole_open(c: &mut Criterion) {
    let mut g = c.benchmark_group("vole_prime/vole_open");
    open_case::<F64p>(&mut g, "F64p");
    open_case::<F128p>(&mut g, "F128p");
    open_case::<F256p>(&mut g, "F256p");
    g.finish();
}

fn bench_vole_verify(c: &mut Criterion) {
    let mut g = c.benchmark_group("vole_prime/vole_verify_all_trees");
    verify_case::<F64p>(&mut g, "F64p");
    verify_case::<F128p>(&mut g, "F128p");
    verify_case::<F256p>(&mut g, "F256p");
    g.finish();
}

criterion_group!(benches, bench_vole_commit, bench_vole_open, bench_vole_verify);
criterion_main!(benches);
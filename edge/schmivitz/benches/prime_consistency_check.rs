use std::fmt::Debug;
use std::hint::black_box;

use criterion::{
    criterion_group, criterion_main, measurement::WallTime, BatchSize, BenchmarkGroup,
    BenchmarkId, Criterion,
};
use rand::{rngs::StdRng, Rng, SeedableRng};
use schmivitz::bench_api::{self, HashBytes};
use schmivitz::parameters::{D0, KC, NC};
use swanky_field::PrimeFiniteField;
use swanky_field_ff_primes::{F128p, F256p, F64p};

/// Witness lengths ℓ (ℓ̂ = ℓ + 3). `compute_Delta_Chall` doesn't depend on ℓ.
const ELLS: &[usize] = &[1, 1024];

/// `n` deterministic field elements (same value range as the unit tests).
fn elems<Fp>(rng: &mut StdRng, n: usize) -> Vec<Fp>
where
    Fp: PrimeFiniteField,
    <Fp as TryFrom<u128>>::Error: Debug,
{
    (0..n)
        .map(|_| Fp::try_from(rng.gen_range(0..1u128 << 31)).expect("encode failed"))
        .collect()
}

/// vole_hash as used in the protocol: dim = KC (for U1) and dim = NC (for V and Q).
fn vole_hash_case<Fp>(g: &mut BenchmarkGroup<'_, WallTime>, field: &str)
where
    Fp: PrimeFiniteField,
    <Fp as TryFrom<u128>>::Error: Debug,
{
    let mut rng = StdRng::seed_from_u64(0xC0C0);
    for &dim in &[KC, NC] {
        for &ell in ELLS {
            let ell_hat = bench_api::prime_ell_hat_len(ell);
            let h: Vec<Fp> = elems(&mut rng, 2 * ell_hat);
            let inp: Vec<Vec<Fp>> = (0..dim).map(|_| elems(&mut rng, ell_hat)).collect();
            g.bench_with_input(
                BenchmarkId::new(format!("{field}/dim={dim}"), ell),
                &ell_hat,
                |b, &eh| {
                    b.iter_batched(
                        || (h.clone(), inp.clone()), // vole_hash consumes its inputs
                        |(h, inp)| bench_api::vole_hash(h, inp, eh, dim),
                        BatchSize::SmallInput,
                    )
                },
            );
        }
    }
}

/// compute_Hv_Chall as used in the protocol: C has ℓ̂ · (NC − KC) elements.
fn hv_chall_case<Fp>(g: &mut BenchmarkGroup<'_, WallTime>, field: &str)
where
    Fp: PrimeFiniteField,
    <Fp as TryFrom<u128>>::Error: Debug,
{
    let mut rng = StdRng::seed_from_u64(0x4B1D);
    let hcom: HashBytes = rng.r#gen();
    for &ell in ELLS {
        let ell_hat = bench_api::prime_ell_hat_len(ell);
        let c: Vec<Fp> = elems(&mut rng, ell_hat * (NC - KC));
        g.bench_with_input(BenchmarkId::new(field, ell), &ell_hat, |b, &eh| {
            b.iter_batched(
                || c.clone(),
                |c| bench_api::compute_hv_chall(black_box(hcom), c, eh),
                BatchSize::SmallInput,
            )
        });
    }
}

/// compute_Delta_Chall as used in the protocol: Ũ has 2·KC elements, NC deltas, depth D0.
fn delta_chall_case<Fp>(g: &mut BenchmarkGroup<'_, WallTime>, field: &str)
where
    Fp: PrimeFiniteField,
    <Fp as TryFrom<u128>>::Error: Debug,
{
    let mut rng = StdRng::seed_from_u64(0xDE17A);
    let h_small: HashBytes = rng.r#gen();
    let u_tilde: Vec<Fp> = elems(&mut rng, 2 * KC);
    g.bench_function(field, |b| {
        b.iter_batched(
            || u_tilde.clone(),
            |u| bench_api::compute_delta_chall(u, black_box(h_small), NC, D0),
            BatchSize::SmallInput,
        )
    });
}

fn bench_vole_hash(c: &mut Criterion) {
    let mut g = c.benchmark_group("vole_prime/vole_hash");
    vole_hash_case::<F64p>(&mut g, "F64p");
    vole_hash_case::<F128p>(&mut g, "F128p");
    vole_hash_case::<F256p>(&mut g, "F256p");
    g.finish();
}

fn bench_hv_chall(c: &mut Criterion) {
    let mut g = c.benchmark_group("vole_prime/compute_Hv_Chall");
    hv_chall_case::<F64p>(&mut g, "F64p");
    hv_chall_case::<F128p>(&mut g, "F128p");
    hv_chall_case::<F256p>(&mut g, "F256p");
    g.finish();
}

fn bench_delta_chall(c: &mut Criterion) {
    let mut g = c.benchmark_group("vole_prime/compute_Delta_Chall");
    delta_chall_case::<F64p>(&mut g, "F64p");
    delta_chall_case::<F128p>(&mut g, "F128p");
    delta_chall_case::<F256p>(&mut g, "F256p");
    g.finish();
}

criterion_group!(benches, bench_vole_hash, bench_hv_chall, bench_delta_chall);
criterion_main!(benches);
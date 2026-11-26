use criterion::{
    criterion_group, criterion_main, measurement::WallTime, BatchSize, BenchmarkGroup,
    BenchmarkId, Criterion,
};
use rand::{rngs::StdRng, Rng, SeedableRng};
use schmivitz::bench_api::{self, Key, IV};
use schmivitz::parameters::D0;
use swanky_field::PrimeFiniteField;
use swanky_field_ff_primes::{F128p, F256p, F64p};

/// Witness lengths ℓ (ℓ̂ = ℓ + 3).
const ELLS: &[usize] = &[1, 1024];

/// One tree of depth D0 (2^D0 leaf seeds), as in vole_commit.
fn convert_case<Fp: PrimeFiniteField>(g: &mut BenchmarkGroup<'_, WallTime>, field: &str) {
    let mut rng = StdRng::seed_from_u64(0xC07E);
    let iv: IV = rng.r#gen();
    let seeds: Vec<Key> = (0..1usize << D0).map(|_| rng.r#gen()).collect();
    for &ell in ELLS {
        let ell_hat = bench_api::prime_ell_hat_len(ell);
        g.bench_with_input(BenchmarkId::new(field, ell), &ell_hat, |b, &eh| {
            b.iter_batched(
                || seeds.clone(), // convert_to_vole consumes the seeds
                |s| bench_api::convert_to_vole::<Fp>(s, iv, eh, D0),
                BatchSize::SmallInput,
            )
        });
    }
}

fn bench_convert_to_vole(c: &mut Criterion) {
    let mut g = c.benchmark_group("vole_prime/convert_to_vole");
    convert_case::<F64p>(&mut g, "F64p");
    convert_case::<F128p>(&mut g, "F128p");
    convert_case::<F256p>(&mut g, "F256p");
    g.finish();
}

criterion_group!(benches, bench_convert_to_vole);
criterion_main!(benches);
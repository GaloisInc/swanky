use std::hint::black_box;

use criterion::{
    criterion_group, criterion_main, measurement::WallTime, BatchSize, BenchmarkGroup,
    BenchmarkId, Criterion,
};
use schmivitz::bench_api::{self, Key, IV};
use swanky_field::PrimeFiniteField;
use swanky_field_ff_primes::{F128p, F256p, F64p};
use swanky_field_fft::FieldForFFT;

/// Witness lengths ℓ (ℓ̂ = ℓ + 3).
const ELLS: &[usize] = &[1, 1024];

/// Same key/IV as the unit tests in functionality.rs.
const R_STD: Key = [0xee; 16];
const IV_STD: IV = [0xee; 16];
/// Same key/IV as the unit tests in functionality_LF.rs (its TODO notes 0xff overflows).
const R_LF: Key = [0x01; 16];
const IV_LF: IV = [0x01; 16];

trait BenchField: PrimeFiniteField + FieldForFFT<2> {}
impl<T: PrimeFiniteField + FieldForFFT<2>> BenchField for T {}

/// Runs `$case::<Fp>(&mut g, "name")` for every benchmarked field.
macro_rules! for_fields {
    ($case:ident, $g:expr) => {
        $case::<F64p>($g, "F64p");
        $case::<F128p>($g, "F128p");
        $case::<F256p>($g, "F256p");
    };
}

type Group<'a> = BenchmarkGroup<'a, WallTime>;

// ---------------------------------------------------------------------------
// functionality.rs: VOLE.P1 / P2 / P3, full prover and verifier
// ---------------------------------------------------------------------------

fn p1_case<Fp: BenchField>(g: &mut Group<'_>, field: &str) {
    for &ell in ELLS {
        let ell_hat = bench_api::prime_ell_hat_len(ell);
        g.bench_with_input(BenchmarkId::new(field, ell), &ell_hat, |b, &eh| {
            b.iter(|| bench_api::prover_p1::<Fp>(black_box(R_STD), black_box(IV_STD), eh))
        });
    }
}

fn p2_case<Fp: BenchField>(g: &mut Group<'_>, field: &str) {
    for &ell in ELLS {
        let ell_hat = bench_api::prime_ell_hat_len(ell);
        let p1 = bench_api::prover_p1::<Fp>(R_STD, IV_STD, ell_hat);
        let chall = p1.hv_chall(ell_hat);
        g.bench_with_input(BenchmarkId::new(field, ell), &ell_hat, |b, &eh| {
            b.iter_batched(
                || p1.p2_input(chall.clone()),
                |inp| bench_api::prover_p2(inp, eh),
                BatchSize::LargeInput,
            )
        });
    }
}

/// VOLE.P3 only opens the trees, so it does not depend on ℓ.
fn p3_case<Fp: BenchField>(g: &mut Group<'_>, field: &str) {
    let ell_hat = bench_api::prime_ell_hat_len(1);
    let p1 = bench_api::prover_p1::<Fp>(R_STD, IV_STD, ell_hat);
    let p2 = bench_api::prover_p2(p1.p2_input(p1.hv_chall(ell_hat)), ell_hat);
    let delta = p2.delta_chall();
    g.bench_function(field, |b| {
        b.iter_batched(
            || p1.p3_input(delta.clone()),
            |inp| bench_api::prover_p3(inp),
            BatchSize::LargeInput,
        )
    });
}

fn prover_case<Fp: BenchField>(g: &mut Group<'_>, field: &str) {
    for &ell in ELLS {
        let ell_hat = bench_api::prime_ell_hat_len(ell);
        g.bench_with_input(BenchmarkId::new(field, ell), &ell_hat, |b, &eh| {
            b.iter(|| {
                bench_api::create_vole_prover::<Fp>(black_box(R_STD), black_box(IV_STD), eh)
            })
        });
    }
}

fn verifier_case<Fp: BenchField>(g: &mut Group<'_>, field: &str) {
    for &ell in ELLS {
        let ell_hat = bench_api::prime_ell_hat_len(ell);
        let proof = bench_api::create_vole_prover::<Fp>(R_STD, IV_STD, ell_hat);
        assert!(
            bench_api::create_vole_verifier(proof.clone(), IV_STD, ell_hat),
            "{field}/{ell}: VOLE verifier rejected an honest proof"
        );
        g.bench_with_input(BenchmarkId::new(field, ell), &ell_hat, |b, &eh| {
            b.iter_batched(
                || proof.clone(),
                |p| bench_api::create_vole_verifier(p, IV_STD, eh),
                BatchSize::LargeInput,
            )
        });
    }
}

// ---------------------------------------------------------------------------
// functionality_LF.rs: LF phases, full prover and verifier
// ---------------------------------------------------------------------------

fn lf_p1_case<Fp: BenchField>(g: &mut Group<'_>, field: &str) {
    for &ell in ELLS {
        let ell_hat = bench_api::prime_ell_hat_len(ell);
        g.bench_with_input(BenchmarkId::new(field, ell), &ell_hat, |b, &eh| {
            b.iter(|| bench_api::prover_lf_p1::<Fp>(black_box(R_LF), black_box(IV_LF), eh))
        });
    }
}

fn lf_p2_case<Fp: BenchField>(g: &mut Group<'_>, field: &str) {
    for &ell in ELLS {
        let ell_hat = bench_api::prime_ell_hat_len(ell);
        let p1 = bench_api::prover_lf_p1::<Fp>(R_LF, IV_LF, ell_hat);
        let delta_prime = p1.delta_prime_chall();
        g.bench_with_input(BenchmarkId::new(field, ell), &ell_hat, |b, &eh| {
            b.iter_batched(
                || p1.p2_input(delta_prime.clone()),
                |inp| bench_api::prover_lf_p2(inp, eh),
                BatchSize::LargeInput,
            )
        });
    }
}

fn lf_prover_case<Fp: BenchField>(g: &mut Group<'_>, field: &str) {
    for &ell in ELLS {
        let ell_hat = bench_api::prime_ell_hat_len(ell);
        g.bench_with_input(BenchmarkId::new(field, ell), &ell_hat, |b, &eh| {
            b.iter(|| {
                bench_api::create_vole_lf_prover::<Fp>(black_box(R_LF), black_box(IV_LF), eh)
            })
        });
    }
}

fn lf_verifier_case<Fp: BenchField>(g: &mut Group<'_>, field: &str) {
    for &ell in ELLS {
        let ell_hat = bench_api::prime_ell_hat_len(ell);
        let proof = bench_api::create_vole_lf_prover::<Fp>(R_LF, IV_LF, ell_hat);
        // verifier_LF panics on a hash mismatch, so this doubles as a sanity check.
        bench_api::create_vole_lf_verifier(proof.clone(), IV_LF, ell_hat);
        g.bench_with_input(BenchmarkId::new(field, ell), &ell_hat, |b, &eh| {
            b.iter_batched(
                || proof.clone(),
                |p| bench_api::create_vole_lf_verifier(p, IV_LF, eh),
                BatchSize::LargeInput,
            )
        });
    }
}

// ---------------------------------------------------------------------------
// Groups
// ---------------------------------------------------------------------------

/// Opens a group; slow groups get Criterion's minimum sample count.
fn group<'a>(c: &'a mut Criterion, name: &str, slow: bool) -> Group<'a> {
    let mut g = c.benchmark_group(name);
    if slow {
        g.sample_size(10);
    }
    g
}

fn bench_standard(c: &mut Criterion) {
    let mut g = group(c, "vole_prime/prover_p1", true);
    for_fields!(p1_case, &mut g);
    g.finish();

    let mut g = group(c, "vole_prime/prover_p2", false);
    for_fields!(p2_case, &mut g);
    g.finish();

    let mut g = group(c, "vole_prime/prover_p3", false);
    for_fields!(p3_case, &mut g);
    g.finish();

    let mut g = group(c, "vole_prime/create_vole_prover", true);
    for_fields!(prover_case, &mut g);
    g.finish();

    let mut g = group(c, "vole_prime/create_vole_verifier", true);
    for_fields!(verifier_case, &mut g);
    g.finish();
}

fn bench_lf(c: &mut Criterion) {
    let mut g = group(c, "vole_prime_LF/prover_LF_p1", true);
    for_fields!(lf_p1_case, &mut g);
    g.finish();

    let mut g = group(c, "vole_prime_LF/prover_LF_p2", false);
    for_fields!(lf_p2_case, &mut g);
    g.finish();

    let mut g = group(c, "vole_prime_LF/create_vole_LF_prover", true);
    for_fields!(lf_prover_case, &mut g);
    g.finish();

    let mut g = group(c, "vole_prime_LF/create_vole_LF_verifier", true);
    for_fields!(lf_verifier_case, &mut g);
    g.finish();
}

criterion_group!(benches, bench_standard, bench_lf);
criterion_main!(benches);
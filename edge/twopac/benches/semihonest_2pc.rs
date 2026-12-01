//! Benchmarks for semi-honest 2PC using `fancy-garbling`.

use core::time::Duration;
use criterion::{Criterion, criterion_group, criterion_main};
use fancy_circuits::crypto::{aes::Aes128, sha::Sha256CompressionFunction};
use fancy_garbling::WireMod2;
use fancy_traits::{CircuitInputMapper, FancyEncode, FancyReceive};
use swanky_field::FiniteRing;
use swanky_field_binary::F2;
use swanky_ot_iknp::IKNP;
use swanky_ot_traits::{Receiver, Sender};
use swanky_rng::SwankyRng;
use swanky_twopac::{Evaluator, Garbler};

fn bench_circuit<
    C: CircuitInputMapper<Garbler<WireMod2, IKNP<Sender>, SwankyRng>>
        + CircuitInputMapper<Evaluator<WireMod2, IKNP<Receiver>, SwankyRng>>
        + Sync
        + Send,
>(
    circ: &C,
    gb_inputs: Vec<F2>,
    ev_inputs: Vec<F2>,
) {
    let n_gb_inputs = gb_inputs.len();
    let n_ev_inputs = ev_inputs.len();
    swanky_channel::local::local_channel_pair(
        |channel| {
            let rng = SwankyRng::new();
            let mut gb = Garbler::<_, IKNP<Sender>, _>::new(channel, rng).unwrap();
            let mut xs = gb.encode_many(&gb_inputs, channel).unwrap();
            let ys = gb.receive_many(n_ev_inputs, channel).unwrap();
            xs.extend(ys);
            circ.execute(
                &mut gb,
                <C as CircuitInputMapper<Garbler<_, IKNP<Sender>, _>>>::map(circ, xs),
                channel,
            )
            .unwrap();
            Ok(())
        },
        |channel| {
            let rng = SwankyRng::new();
            let mut ev = Evaluator::<WireMod2, IKNP<Receiver>, _>::new(channel, rng).unwrap();
            let mut xs = ev.receive_many(n_gb_inputs, channel).unwrap();
            let ys = ev.encode_many(&ev_inputs, channel).unwrap();
            xs.extend(ys);
            circ.execute(
                &mut ev,
                <C as CircuitInputMapper<Evaluator<_, IKNP<Receiver>, _>>>::map(circ, xs),
                channel,
            )
            .unwrap();
            Ok(())
        },
    )
    .unwrap();
}

fn bench_aes_binary(c: &mut Criterion) {
    let circ = Aes128::new();
    c.bench_function("twopac::semi-honest (AES-binary)", move |bench| {
        bench.iter(|| bench_circuit(&circ, vec![F2::ZERO; 128], vec![F2::ZERO; 128]))
    });
}

fn bench_sha_256_binary(c: &mut Criterion) {
    let circ = Sha256CompressionFunction::new();
    c.bench_function("twopac::semi-honest (SHA-256-binary)", move |bench| {
        bench.iter(|| bench_circuit(&circ, vec![F2::ZERO; 512], vec![F2::ZERO; 256]))
    });
}

criterion_group! {
    name = semihonest;
    config = Criterion::default().warm_up_time(Duration::from_millis(100)).sample_size(10);
    targets = bench_aes_binary, bench_sha_256_binary
}

criterion_main!(semihonest);

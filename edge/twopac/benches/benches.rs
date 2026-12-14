//! Benchmarks for semi-honest 2PC using `fancy-garbling`.

use core::time::Duration;
use criterion::{Criterion, criterion_group, criterion_main};
use fancy_circuits::crypto::{aes::Aes128, sha::Sha256CompressionFunction};
use fancy_garbling::wire::WireMod2;
use fancy_traits::{CircuitInputMapper, FancyEncode, FancyReceive};
use swanky_field_binary::F2;
use swanky_field_traits::FiniteRing;
use swanky_ot_iknp::IKNP;
use swanky_ot_traits::{Receiver, Sender};
use swanky_rng::SwankyRng;
use swanky_twopac::{Evaluator, Garbler};

fn bench_circuit_inputs(gb_inputs: &[F2], ev_inputs: &[F2]) {
    let n_gb_inputs = gb_inputs.len();
    let n_ev_inputs = ev_inputs.len();
    swanky_channel::local::local_channel_pair(
        |channel| {
            let rng = SwankyRng::new();
            let mut gb = Garbler::<WireMod2, IKNP<Sender>, _>::new(channel, rng)?;
            let mut xs = gb.encode_many(gb_inputs, channel)?;
            let ys = gb.receive_many(n_ev_inputs, channel)?;
            xs.extend(ys);
            Ok(())
        },
        |channel| {
            let rng = SwankyRng::new();
            let mut ev = Evaluator::<WireMod2, IKNP<Receiver>, _>::new(channel, rng)?;
            let mut xs = ev.receive_many(n_gb_inputs, channel)?;
            let ys = ev.encode_many(ev_inputs, channel)?;
            xs.extend(ys);
            Ok(())
        },
    )
    .unwrap();
}

fn bench_circuit<
    C: CircuitInputMapper<Garbler<WireMod2, IKNP<Sender>, SwankyRng>>
        + CircuitInputMapper<Evaluator<WireMod2, IKNP<Receiver>, SwankyRng>>
        + Sync
        + Send,
>(
    circ: &C,
    gb_inputs: &[F2],
    ev_inputs: &[F2],
) {
    let n_gb_inputs = gb_inputs.len();
    let n_ev_inputs = ev_inputs.len();
    swanky_channel::local::local_channel_pair(
        |channel| {
            let rng = SwankyRng::new();
            let mut gb = Garbler::new(channel, rng)?;
            let mut xs = gb.encode_many(gb_inputs, channel)?;
            let ys = gb.receive_many(n_ev_inputs, channel)?;
            xs.extend(ys);
            circ.execute(
                &mut gb,
                <C as CircuitInputMapper<Garbler<_, _, _>>>::map(circ, xs),
                channel,
            )?;
            Ok(())
        },
        |channel| {
            let rng = SwankyRng::new();
            let mut ev = Evaluator::new(channel, rng)?;
            let mut xs = ev.receive_many(n_gb_inputs, channel)?;
            let ys = ev.encode_many(ev_inputs, channel)?;
            xs.extend(ys);
            circ.execute(
                &mut ev,
                <C as CircuitInputMapper<Evaluator<_, _, _>>>::map(circ, xs),
                channel,
            )?;
            Ok(())
        },
    )
    .unwrap();
}

fn bench_aes(c: &mut Criterion) {
    c.bench_function("twopac (AES128, Inputs Only)", move |bench| {
        bench.iter(|| bench_circuit_inputs(&[F2::ZERO; 128], &[F2::ZERO; 128]))
    });

    let circ = Aes128::new();
    c.bench_function("twopac (AES128)", move |bench| {
        bench.iter(|| bench_circuit(&circ, &[F2::ZERO; 128], &[F2::ZERO; 128]))
    });
}

fn bench_sha_256(c: &mut Criterion) {
    c.bench_function(
        "twopac (SHA256 Compression Function, Inputs Only)",
        move |bench| bench.iter(|| bench_circuit_inputs(&[F2::ZERO; 512], &[F2::ZERO; 256])),
    );

    let circ = Sha256CompressionFunction::new();
    c.bench_function("twopac (SHA256 Compression Function)", move |bench| {
        bench.iter(|| bench_circuit(&circ, &[F2::ZERO; 512], &[F2::ZERO; 256]))
    });
}

criterion_group! {
    name = benches;
    config = Criterion::default().warm_up_time(Duration::from_millis(100)).sample_size(10);
    targets = bench_aes, bench_sha_256
}

criterion_main!(benches);

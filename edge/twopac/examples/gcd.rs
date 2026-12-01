//! An example that computes the GCD of two secret numbers in a binary circuit
//! using `fancy-garbling`.

use clap::Parser;
use core::cmp::{Ordering, max};
use fancy_analyzer::CircuitAnalyzer;
use fancy_circuits::Gcd;
use fancy_garbling::WireMod2;
use fancy_traits::{BinaryEncode, BinaryOutput, BinaryReceive, Circuit};
use std::time::Instant;
use swanky_channel::Channel;
use swanky_error::{ErrorKind, Result, WrapErr};
use swanky_ot_iknp::IKNP;
use swanky_ot_traits::{Receiver, Sender};
use swanky_rng::SwankyRng;
use swanky_twopac::{Evaluator, Garbler};

const N: usize = 128;

/// The garbler's main method:
/// Given an `input` and public `upper_bound` (which must be pre-shared with the evaluator)
/// securely compute and return the GCD of `input` and the evaluator's input
///
/// In more detail:
///
/// (1) The garbler is first created using the passed rng and value.
/// (2) The garbler then exchanges their wires obliviously with the evaluator.
/// (3) The garbler and the evaluator then run the garbled circuit.
/// (4) The garbler and the evaluator open the result of the computation.
fn gb_gcd(input: u128, upper_bound: usize, channel: &mut Channel) -> Result<()> {
    let rng = SwankyRng::new();
    let mut gb = Garbler::<WireMod2, IKNP<Sender>, _>::new(channel, rng)
        .wrap_err(ErrorKind::OtherError, "Failed to initialize `Garbler`")?;
    let x = gb
        .bin_encode::<N>(input, channel)
        .wrap_err(ErrorKind::OtherError, "Failed to encode input")?;
    let y = gb
        .bin_receive(channel)
        .wrap_err(ErrorKind::OtherError, "Failed to receive evaluator's input")?;
    let gcd = Gcd::new(upper_bound)
        .execute(&mut gb, (&x, &y), channel)
        .wrap_err(ErrorKind::OtherError, "Failed to garble circuit")?;
    gb.bin_output(&gcd, channel)
        .wrap_err(ErrorKind::OtherError, "Failed to send output to evaluator")?;
    Ok(())
}

/// The evaluator's main method:
/// Given an `input` and public `upper_bound` (which must be pre-shared with the garbler)
/// securely compute and return the GCD of `input` and the garbler's input
///
/// In more detail:
///
/// (1) The evaluator is first created using the passed rng and value.
/// (2) The evaluator then exchanges their wires obliviously with the garbler.
/// (3) The evaluator and the garbler then run the garbled circuit.
/// (4) The evaluator and the garbler open the result of the computation.
/// (5) The evaluator translates the binary output of the circuit into its decimal
///     representation.
fn ev_gcd(input: u128, upper_bound: usize, channel: &mut Channel) -> Result<u128> {
    let rng = SwankyRng::new();
    let mut ev = Evaluator::<WireMod2, IKNP<Receiver>, _>::new(channel, rng)
        .wrap_err(ErrorKind::OtherError, "Failed to initialize `Evaluator`")?;
    let x = ev
        .bin_receive::<N>(channel)
        .wrap_err(ErrorKind::OtherError, "Failed to receive garbler's input")?;
    let y = ev
        .bin_encode(input, channel)
        .wrap_err(ErrorKind::OtherError, "Failed to encode input")?;
    let gcd = Gcd::new(upper_bound)
        .execute(&mut ev, (&x, &y), channel)
        .wrap_err(ErrorKind::OtherError, "Failed to evaluate circuit")?;
    let output = ev
        .bin_output(&gcd, channel)
        .wrap_err(ErrorKind::OtherError, "Failed to output result")?
        .expect("evaluator should produce outputs");
    Ok(output)
}

fn gcd_in_clear(a: u128, b: u128, upper_bound: u128) -> u128 {
    let mut r_1: u128 = a;
    let mut r_2 = b;
    for _ in 0..upper_bound {
        match r_1.cmp(&r_2) {
            Ordering::Greater => r_1 -= r_2,
            Ordering::Less => r_2 -= r_1,
            Ordering::Equal => return r_1,
        }
    }
    r_1
}

#[derive(Parser)]
/// Compute the GCD of two numbers using `twopac`.
///
/// Example usage:
///
/// > cargo run --example gcd 2 3
///
/// This computes GCD(2,3) where 2 is the garbler's input and 3 is the
/// evaluator's input.
struct Cli {
    /// The garbler's value.
    gb_value: u128,
    /// The evaluator's value.
    ev_value: u128,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let gb_value = cli.gb_value;
    let ev_value = cli.ev_value;

    let upper_bound = max(gb_value, ev_value);

    let mut analyzer = CircuitAnalyzer::new();
    analyzer.eval(&Gcd::<N>::new(upper_bound as usize))?;
    println!("{analyzer}");

    let start = Instant::now();
    let (_, result) = swanky_channel::local::local_channel_pair(
        |channel| gb_gcd(gb_value, upper_bound as usize, channel),
        |channel| ev_gcd(ev_value, upper_bound as usize, channel),
    )?;

    println!("Elapsed: {:.2?}", start.elapsed());
    println!("GCD({gb_value}, {ev_value}) = {result}");

    let expected = gcd_in_clear(gb_value, ev_value, upper_bound);

    println!("GCD (in the clear) = {expected}");

    assert_eq!(result, expected);

    Ok(())
}

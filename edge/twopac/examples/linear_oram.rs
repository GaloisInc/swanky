//! An example that secretly retrieves an element from an ORAM in a binary garbled circuit
//! using fancy-garbling.

use std::time::Instant;

use fancy_analyzer::CircuitAnalyzer;
use fancy_circuits::LinearOram;
use fancy_garbling::WireMod2;
use fancy_traits::{BinaryEncode, BinaryOutput, BinaryReceive, Circuit};
use swanky_channel::Channel;
use swanky_error::Result;
use swanky_ot_iknp::IKNP;
use swanky_ot_traits::{Receiver, Sender};
use swanky_rng::SwankyRng;
use swanky_twopac::{Evaluator, Garbler};

/// Bit length of items in RAM.
const N: usize = 128;

/// The expected RAM computation.
fn ram_in_clear(ram: &[u128], index: usize) -> u128 {
    if index >= ram.len() { 0 } else { ram[index] }
}

fn gb_linear_oram(inputs: &[u128], channel: &mut Channel) -> Result<()> {
    let rng = SwankyRng::new();

    // The size of the RAM is assumed to be public. The garbler sends the RAM
    // size to the evaluator.
    channel.write(&inputs.len())?;
    let circuit = LinearOram::<N>::new(inputs.len());

    let mut gb = Garbler::<WireMod2, IKNP<Sender>, _>::new(channel, rng)?;

    let ram = gb.bin_encode_many::<N>(inputs, channel)?;
    let query = gb.bin_receive::<N>(channel)?;

    let query = circuit.execute(&mut gb, (ram, query), channel)?;
    gb.bin_output(&query, channel)?;
    Ok(())
}

fn ev_linear_oram(input: u128, channel: &mut Channel) -> Result<u128> {
    let rng = SwankyRng::new();

    // The size of the RAM is assumed to be public. The evaluator receives this
    // size from the garbler.
    let size = channel.read::<usize>()?;
    let circuit = LinearOram::<N>::new(size);

    let mut ev = Evaluator::<WireMod2, IKNP<Receiver>, _>::new(channel, rng)?;

    let ram = ev.bin_receive_many::<N>(size, channel)?;
    let query = ev.bin_encode::<N>(input, channel)?;

    let output = circuit.execute(&mut ev, (ram, query), channel)?;
    let result = ev
        .bin_output(&output, channel)?
        .expect("evaluator should produce outputs");
    Ok(result)
}

use clap::Parser;
#[derive(Parser)]
/// Compute an Oblivious RAM lookup using `twopac`.
///
/// Example usage:
///
/// > cargo run --example linear_oram 5 1 2 3 7 7 25
///
/// This looks up index 5 of RAM [1,2,3,7,7,25].
struct Cli {
    /// The index to look up.
    query: u128,
    /// The RAM values.
    ram: Vec<u128>,
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    let index = cli.query;
    let ram = cli.ram;

    let mut analyzer = CircuitAnalyzer::new();
    analyzer.eval(&LinearOram::<N>::new(ram.len()))?;
    println!("{analyzer}");

    let start = Instant::now();
    let (_, result) = swanky_channel::local::local_channel_pair(
        |channel| gb_linear_oram(&ram, channel),
        |channel| ev_linear_oram(index, channel),
    )?;
    println!("Elapsed: {:.2?}", start.elapsed());
    println!("RAM[{ram:?}], at index {index} = {result}");

    let expected = ram_in_clear(&ram, index as usize);
    assert_eq!(result, expected);

    Ok(())
}

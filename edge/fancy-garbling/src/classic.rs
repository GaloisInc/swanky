//! Types for static garbling.
//!
//! By "static garbling", we mean the ability to garble a circuit and output it
//! as a flat vector of garbled gates. Given this, inputs can then be "encoded"
//! into their wirelabel representation and the (static) garbled circuit can
//! be evaluated to produce the associated output values.
//!
//! # Example
//!
//! The below code statically garbles and evaluates the `Aes128` circuit.
//! ```
//! use fancy_garbling::classic::GarbledCircuit;
//! use fancy_garbling::wire::WireMod2;
//! use swanky_field_binary::F2;
//! use swanky_field_traits::FiniteRing;
//! use swanky_rng::SwankyRng;
//!
//! let circuit = fancy_circuits::crypto::aes::Aes128::new();
//! let (encoder, gc) = GarbledCircuit::<WireMod2>::garble(&circuit, &mut SwankyRng::new())?;
//! let inputs = encoder.encode_inputs(&[F2::ZERO; 256]);
//! let key = inputs[..128].try_into().expect("First 128 wirelabels are the key");
//! let block = inputs[128..].try_into().expect("Second 128 wirelabels are the block to encrypt");
//! let outputs = gc.eval(&circuit, (key, block))?;
//! assert_eq!(
//!     outputs
//!         .into_iter()
//!         .map(|i| u8::from(i).to_string())
//!         .collect::<String>(),
//!     "01100110111010010100101111010100111011111000101000101100001110111000100001001100111110100101100111001010001101000010101100101110"
//! );
//! # Ok::<(), swanky_error::Error>(())
//! ```

use crate::wire::WireLabel;
use crate::{Evaluator, Garbler};
use fancy_traits::{CircuitInputMapper, CircuitOutputMapper, FancyOutput};
use hybrid_array::typenum::Unsigned;
use rand::{CryptoRng, SeedableRng};
use swanky_channel::Channel;
use swanky_error::Result;
use swanky_field_binary::F2;
use swanky_serialization::CanonicalSerialize;
use vectoreyes::U8x16;

/// A static garbled circuit.
///
/// See the module-level documentation for details. A static garbled circuit is
/// represented as a vector of garbled gates.
#[derive(Debug)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct GarbledCircuit<W: WireLabel<F2>>(Vec<W::Repr>);

impl<W: WireLabel<F2, Repr = U8x16>> GarbledCircuit<W> {
    /// Garble a circuit.
    ///
    /// This outputs an [`Encoder`] for encoding inputs into their associated
    /// wirelabels alongside the [`GarbledCircuit`] itself.
    pub fn garble<
        C: CircuitInputMapper<Garbler<W, RNG>> + CircuitOutputMapper<Garbler<W, RNG>>,
        RNG: CryptoRng + SeedableRng,
    >(
        circuit: &C,
        rng: &mut RNG,
    ) -> Result<(Encoder<W>, Self)> {
        let mut garbler = Garbler::new(rng.fork());

        // Produce zero wirelabels for the inputs.
        let zeros = garbler.zeros(circuit.ninputs());

        let mut channel = GarbledChannel::<W>::new_writer();
        Channel::with(&mut channel, |channel| {
            // First, garble the circuit.
            let outputs = circuit.execute(&mut garbler, circuit.map(zeros.clone()), channel)?;
            // Next, output the circuit outputs.
            garbler.outputs(&C::flatten(outputs), channel)?;
            Ok(())
        })?;
        let en = Encoder::new(zeros, garbler.delta());
        let gc = Self(channel.finish_writing());
        Ok((en, gc))
    }

    /// Evaluate the garbled circuit on the provided inputs, mapping the output
    /// wirelabels to their associated values.
    pub fn eval<C: CircuitOutputMapper<Evaluator<W>>>(
        &self,
        circuit: &C,
        inputs: C::Input,
    ) -> Result<Vec<F2>> {
        let mut evaluator = Evaluator::new();
        Channel::with(
            GarbledChannel::<W>::new_reader(self.0.as_slice()),
            |channel| {
                let outputs = circuit.execute(&mut evaluator, inputs, channel)?;
                evaluator
                    .outputs(&C::flatten(outputs), channel)
                    .transpose()
                    .expect("`Evaluator` should never output `None`")
            },
        )
    }
}

/// Encoder for mapping values to their corresponding input wirelabels.
#[derive(Debug)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Encoder<W> {
    zeros: Vec<W>,
    delta: W,
}

impl<W: WireLabel<F2>> Encoder<W> {
    /// Make a new [`Encoder`] from a vector of zero wirelabels and a $`\Delta`$
    /// wirelabel.
    fn new(zeros: Vec<W>, delta: W) -> Self {
        Encoder { zeros, delta }
    }

    /// Encode input values into their associated wirelabels.
    ///
    /// # Panics
    /// This panics if `inputs.len()` does not equal the expected number of
    /// garbler inputs.
    pub fn encode_inputs(&self, inputs: &[F2]) -> Vec<W> {
        assert_eq!(inputs.len(), self.zeros.len());
        self.zeros
            .iter()
            .zip(inputs)
            .map(|(&zero, &x)| zero + self.delta * x)
            .collect()
    }
}

/// Type for writing and reading a garbled circuit from memory.
///
/// A [`GarbledChannel`] provides a way to use the [`Channel`] interface to
/// write a garbled circuit to memory, alongside the ability to read it from
/// memory for evaluation.
///
/// A [`GarbledChannel`] can be instantiated in one of two ways: either by
/// calling [`GarbledChannel::new_writer`] to store the garbled circuit in
/// memory, or [`GarbledChannel::from`] on an existing [`GarbledCircuit`] to
/// evaluate the garbled circuit.
///
/// Note that a [`GarbledChannel`] cannot be both a writer and a reader. For
/// example, calling [`GarbledChannel::finish_writing`] on a [`GarbledChannel`]
/// reader results in a panic.
struct GarbledChannel<W: WireLabel<F2>> {
    reader: Option<GarbledReader<W>>,
    writer: Option<GarbledWriter<W>>,
}

impl<W: WireLabel<F2>> GarbledChannel<W> {
    /// Construct a new [`GarbledChannel`] for writing a garbled circuit.
    fn new_writer() -> Self {
        Self {
            reader: None,
            writer: Some(GarbledWriter::new()),
        }
    }

    fn new_reader(blocks: &[W::Repr]) -> Self {
        Self {
            reader: Some(GarbledReader::new(blocks)),
            writer: None,
        }
    }

    /// Consume the [`GarbledChannel`], outputting the resulting garbled circuit.
    ///
    /// # Panics
    /// Panics if there is no valid writer for the [`GarbledChannel`].
    fn finish_writing(self) -> Vec<W::Repr> {
        self.writer.unwrap().finish()
    }
}

impl<W: WireLabel<F2>> std::io::Read for GarbledChannel<W> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let reader = self
            .reader
            .as_mut()
            .expect("`GarbledChannel` reader should exist");
        reader.read(buf)
    }
}

impl<W: WireLabel<F2>> std::io::Write for GarbledChannel<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let writer = self
            .writer
            .as_mut()
            .expect("`GarbledChannel` writer should exist");
        writer.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        let writer = self
            .writer
            .as_mut()
            .expect("`GarbledChannel` writer should exist");
        writer.flush()
    }
}

/// Implementation of the `Read` trait for use by [`GarbledChannel`].
struct GarbledReader<W: WireLabel<F2>> {
    blocks: Vec<W::Repr>,
    index: usize,
}

impl<W: WireLabel<F2>> GarbledReader<W> {
    fn new(blocks: &[W::Repr]) -> Self {
        Self {
            blocks: blocks.to_vec(),
            index: 0,
        }
    }
}

impl<W: WireLabel<F2>> std::io::Read for GarbledReader<W> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        assert_eq!(
            buf.len() % <W::Repr as CanonicalSerialize>::ByteReprLen::USIZE,
            0
        );
        let start = self.index;
        let chunks = buf.chunks_exact_mut(<W::Repr as CanonicalSerialize>::ByteReprLen::USIZE);
        for data in chunks {
            let block = self.blocks[self.index].to_bytes();
            for (a, b) in data.iter_mut().zip(block.iter()) {
                *a = *b;
            }
            self.index += 1;
            if self.index == self.blocks.len() {
                // We've read all that we can from the vector of `Block`s, so
                // return the length of bytes that we've read to satisfy the
                // `read` API.
                return Ok(
                    <W::Repr as CanonicalSerialize>::ByteReprLen::USIZE * (self.index - start)
                );
            }
        }
        Ok(buf.len())
    }
}

/// Implementation of the `Write` trait for use by [`GarbledChannel`].
struct GarbledWriter<W: WireLabel<F2>>(Vec<W::Repr>);

impl<W: WireLabel<F2>> GarbledWriter<W> {
    /// Make a new [`GarbledWriter`].
    fn new() -> Self {
        Self(Vec::new())
    }

    /// Consume the [`GarbledWriter`], outputting the resulting garbled circuit.
    fn finish(self) -> Vec<W::Repr> {
        self.0
    }
}

impl<W: WireLabel<F2>> std::io::Write for GarbledWriter<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let chunks = buf.chunks_exact(<W::Repr as CanonicalSerialize>::ByteReprLen::USIZE);
        for bytes in chunks {
            self.0.push(
                W::Repr::from_bytes(
                    bytes
                        .try_into()
                        .expect("Chunks should be of the right size"),
                )
                .expect("Array should be of the right size"),
            );
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

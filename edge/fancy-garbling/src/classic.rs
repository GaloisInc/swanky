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
//! let block = inputs[128..].try_into().unwrap("Second 128 wirelabels are the block to encrypt");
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
use rand::{CryptoRng, SeedableRng};
use swanky_channel::Channel;
use swanky_error::Result;
use swanky_field_binary::F2;
use vectoreyes::U8x16;

/// A static garbled circuit.
///
/// See the module-level documentation for details. A static garbled circuit is
/// represented as a vector of garbled gates.
#[derive(Debug)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct GarbledCircuit<W> {
    blocks: Vec<U8x16>,
    phantom: PhantomData<W>,
}

impl<W: WireLabel<F2, Repr = U8x16>> GarbledCircuit<W> {
    /// Create a [`GarbledCircuit`] from a vector of garbled rows and constant
    /// wirelabels.
    pub fn new(blocks: Vec<U8x16>) -> Self {
        GarbledCircuit {
            blocks,
            phantom: PhantomData,
        }
    }

    /// The number of garbled rows and constant wires in the garbled circuit.
    pub fn size(&self) -> usize {
        self.blocks.len()
    }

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

        let mut channel = GarbledChannel::new_writer(None);
        Channel::with(&mut channel, |channel| {
            // First, garble the circuit.
            let outputs = circuit.execute(&mut garbler, circuit.map(zeros.clone()), channel)?;
            // Next, output the circuit outputs.
            garbler.outputs(&C::flatten(outputs), channel)?;
            Ok(())
        })?;
        let en = Encoder::new(zeros, garbler.delta());
        let gc = GarbledCircuit::new(channel.finish_writing());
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
        Channel::with(GarbledChannel::from(self.blocks.as_slice()), |channel| {
            let outputs = circuit.execute(&mut evaluator, inputs, channel)?;
            evaluator
                .outputs(&C::flatten(outputs), channel)
                .transpose()
                .expect("`Evaluator` should never output `None`")
        })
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
struct GarbledChannel {
    reader: Option<GarbledReader>,
    writer: Option<GarbledWriter>,
}

impl GarbledChannel {
    /// Construct a new [`GarbledChannel`] for writing a garbled circuit.
    fn new_writer(ngates: Option<usize>) -> Self {
        Self {
            reader: None,
            writer: Some(GarbledWriter::new(ngates)),
        }
    }

    /// Consume the [`GarbledChannel`], outputting the resulting garbled circuit.
    ///
    /// # Panics
    /// Panics if there is no valid writer for the [`GarbledChannel`].
    fn finish_writing(self) -> Vec<U8x16> {
        self.writer.unwrap().finish()
    }
}

impl std::io::Read for GarbledChannel {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let reader = self.reader.as_mut().unwrap();
        reader.read(buf)
    }
}

impl std::io::Write for GarbledChannel {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let writer = self.writer.as_mut().unwrap();
        writer.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        let writer = self.writer.as_mut().unwrap();
        writer.flush()
    }
}

impl From<&[U8x16]> for GarbledChannel {
    fn from(value: &[U8x16]) -> Self {
        Self {
            reader: Some(GarbledReader::new(value)),
            writer: None,
        }
    }
}

/// Implementation of the `Read` trait for use by the `Evaluator`.
#[derive(Debug)]
struct GarbledReader {
    blocks: Vec<U8x16>,
    index: usize,
}

impl GarbledReader {
    fn new(blocks: &[U8x16]) -> Self {
        Self {
            blocks: blocks.to_vec(),
            index: 0,
        }
    }
}

impl std::io::Read for GarbledReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        assert_eq!(buf.len() % 16, 0);
        let start = self.index;
        for data in buf.chunks_mut(16) {
            let block: [u8; 16] = self.blocks[self.index].into();
            for (a, b) in data.iter_mut().zip(block.iter()) {
                *a = *b;
            }
            self.index += 1;
            if self.index == self.blocks.len() {
                // We've read all that we can from the vector of `Block`s, so
                // return the length of bytes that we've read to satisfy the
                // `read` API.
                return Ok(16 * (self.index - start));
            }
        }
        Ok(buf.len())
    }
}

/// Implementation of the `Write` trait for use by `Garbler`.
#[derive(Debug)]
struct GarbledWriter {
    blocks: Vec<U8x16>,
}

impl GarbledWriter {
    /// Make a new [`GarbledWriter`].
    fn new(ngates: Option<usize>) -> Self {
        let blocks = if let Some(n) = ngates {
            Vec::with_capacity(2 * n)
        } else {
            Vec::new()
        };
        Self { blocks }
    }

    /// Consume the [`GarbledWriter`], outputting the resulting garbled circuit.
    fn finish(self) -> Vec<U8x16> {
        self.blocks
    }
}

impl std::io::Write for GarbledWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        for item in buf.chunks(16) {
            let bytes: [u8; 16] = match item.try_into() {
                Ok(bytes) => bytes,
                Err(_) => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "unable to map bytes to block",
                    ));
                }
            };
            self.blocks.push(bytes.into());
        }
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

//! Implementation of the core garbling component of two-party garbled circuits.
//!
//! The core types are [`Garbler`] and [`Evaluator`], which implement the
//! circuit garbler and garbled circuit evaluator, respectively. These work in a
//! streaming fashion, with [`Garbler`] sending the garbled gates over the wire
//! as it garbles them, and [`Evaluator`] evaluating the garbled gates as it
//! receives them. For _static_ garbling, see [`classic::GarbledCircuit`].
//!
//! This crate only implements the _core_ garbled circuit functionality; in
//! particular, it does not include oblivious transfer. For a complete
//! implementation of semi-honest garbled circuits see the `twopac` crate, and
//! for malicious garbled circuits see the `authenticated-garbling` crate.
//!
//! # Example
//! The following example garbles and evaluates a 64-bit multiplication circuit.
//! ```
//!  use fancy_garbling::{Evaluator, Garbler, WireMod2};
//!  use fancy_traits::{BinaryEncode, BinaryOutput, BinaryReceive, Circuit};
//!  use swanky_rng::SwankyRng;
//!  use rand::{rng, RngExt};
//!
//! let circuit = fancy_circuits::binary::Mul::<64, 128>::default();
//! let x = rng().random::<u128>() % (1 << 64);
//! let y = rng().random::<u128>() % (1 << 64);
//!
//! let (_, result) = swanky_channel::local::local_channel_pair(
//!     |channel| {
//!         let mut gb = Garbler::<WireMod2, _>::new(SwankyRng::new());
//!         let x = gb.bin_encode::<64>(x, channel)?;
//!         let y = gb.bin_encode::<64>(y, channel)?;
//!         let output = circuit.execute(&mut gb, (&x, &y), channel)?;
//!         gb.bin_output(&output, channel)?;
//!         Ok(())
//!     },
//!     |channel| {
//!         let mut ev = Evaluator::<WireMod2>::new();
//!         let x = ev.bin_receive::<64>(channel)?;
//!         let y = ev.bin_receive::<64>(channel)?;
//!         let output = circuit.execute(&mut ev, (&x, &y), channel)?;
//!         let result = ev.bin_output(&output, channel)?.expect("`Evaluator` always returns an output");
//!         Ok(result)
//!     }
//! )?;
//! assert_eq!(result, x * y);
//! # Ok::<(), swanky_error::Error>(())
//! ```
#![deny(missing_docs)]

pub mod classic;
mod garble;
mod wire;

pub use crate::garble::{Evaluator, Garbler};
pub use crate::wire::mod2::WireMod2;
pub use crate::wire::{BinaryWireLabel, WireLabel};

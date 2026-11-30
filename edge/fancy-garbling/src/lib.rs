//! Implementation of two-party garbled circuits.
//!
//! The core types are [`Garbler`] and [`Evaluator`], which implement the
//! circuit garbler and garbled circuit evaluator, respectively. These work in a
//! _streaming_ fashion, with [`Garbler`] sending the garbled gates over the
//! wire as it garbles them, and [`Evaluator`] evaluating the garbled gates as
//! it receives them. For _static_ garbling, see [`classic::GarbledCircuit`].
#![deny(missing_docs)]

pub mod classic;
mod garble;
mod wire;

pub use crate::garble::{Evaluator, Garbler};
pub use crate::wire::WireMod2;
pub use crate::wire::{BinaryWireLabel, WireLabel};

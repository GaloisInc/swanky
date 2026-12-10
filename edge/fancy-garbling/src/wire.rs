//! Wirelabels for use in garbled circuits.
//!
//! This module contains a [`WireLabel`] trait, alongside various instantiations
//! of this trait. The [`WireLabel`] trait is the core underlying primitive used
//! in garbled circuits, and represents an encoding of the value on any given
//! wire of the circuit.

use rand::CryptoRng;
use subtle::ConditionallySelectable;
use swanky_cr_hash::TweakableCircularCorrelationRobustHash;
use swanky_field_binary::F2;
use swanky_field_traits::FiniteField;
use swanky_serialization::CanonicalSerialize;
use vectoreyes::U8x16;

pub(crate) mod mod2;
pub use mod2::WireMod2;

/// The [`BinaryWireLabel`] provides the subroutines to implement AND gates
/// for the garbler and evaluator in [`fancy_traits::FancyBinary`].
pub trait BinaryWireLabel: WireLabel<F2> + ConditionallySelectable {
    /// The garbled truth table for this [`BinaryWireLabel`].
    type GarbledTable: CanonicalSerialize;

    /// Garbles an AND gate given two input wirelabels and the delta wirelabel.
    ///
    /// This output is a tuple consisting of the garbled table (that should be
    /// transfered to the evaluator) and the next zero wirelabel for the
    /// garbler.
    fn garble_and_gate(
        gate_num: usize,
        a: Self,
        b: Self,
        delta: Self,
    ) -> (Self::GarbledTable, Self);

    /// Evaluates an AND gate given two inputs wires and a garbled table.
    fn evaluate_and_gate(gate_num: usize, a: Self, b: Self, table: Self::GarbledTable) -> Self;
}

/// A trait that defines a wirelabel as used in garbled circuits.
///
/// At its core, a [`WireLabel`] is a way of encoding values, and operating on
/// those encoded values.
pub trait WireLabel<FF: FiniteField>:
    Copy
    + core::fmt::Debug
    + core::default::Default
    + core::ops::Add<Output = Self>
    + core::ops::AddAssign
    + core::ops::Sub<Output = Self>
    + core::ops::SubAssign
    + core::ops::Neg<Output = Self>
    + core::ops::Mul<u16, Output = Self>
    + core::ops::MulAssign<u16>
{
    /// Converts a [`WireLabel`] into its [`U8x16`] representation.
    fn to_repr(&self) -> U8x16;

    /// The color digit of the wire.
    fn color(&self) -> u16;

    /// Converts a [`U8x16`] into its [`WireLabel`] representation.
    fn from_repr(inp: U8x16) -> Self;

    /// A random `Δ` [`WireLabel`].
    fn rand_delta<R: CryptoRng>(rng: &mut R) -> Self;

    /// A random [`WireLabel`].
    fn rand<R: CryptoRng>(rng: &mut R) -> Self;

    /// Computes the hash of the [`WireLabel`].
    fn hash(&self, tweak: u128) -> U8x16 {
        TweakableCircularCorrelationRobustHash::fixed_key().hash(self.to_repr(), tweak)
    }

    /// Computes a [`WireLabel`] for `x`, returning both the zero
    /// [`WireLabel`] as well as the [`WireLabel`] for `x`.
    fn constant<RNG: CryptoRng>(x: FF, delta: Self, rng: &mut RNG) -> (Self, Self);
}

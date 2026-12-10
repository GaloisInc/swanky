//! Wirelabels for use in garbled circuits.
//!
//! This module contains a [`WireLabel`] trait, alongside various instantiations
//! of this trait. The [`WireLabel`] trait is the core underlying primitive used
//! in garbled circuits, and represents an encoding of the value on any given
//! wire of the circuit.

use rand::CryptoRng;
use subtle::ConditionallySelectable;
use swanky_field_binary::F2;
use swanky_field_traits::FiniteField;
use swanky_serialization::CanonicalSerialize;

pub(crate) mod mod2;
pub use mod2::WireMod2;
use vectoreyes::array_utils::{ArrayUnrolledOps, UnrollableArraySize};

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
/// A wirelabel can be thought of as an "opaque" representation of some
/// underlying [`FiniteField`] value (which can be accessed through
/// [`WireLabel::color`]). Wirelabels can be added, subtracted, and multiplied
/// by a constant while retaining consistency of the underlying value. They also
/// have a serializable representation, [`WireLabel::Repr`], that can be used
/// when transfering a wirelabel over the wire.
pub trait WireLabel<FF: FiniteField>:
    Copy
    + core::fmt::Debug
    + core::default::Default
    + core::ops::Add<Output = Self>
    + core::ops::AddAssign
    + core::ops::Sub<Output = Self>
    + core::ops::SubAssign
    + core::ops::Mul<FF, Output = Self>
    + core::ops::MulAssign<FF>
    + Into<Self::Repr>
    + From<Self::Repr>
{
    /// The serializable representation of a [`WireLabel`].
    type Repr: CanonicalSerialize;

    /// The color of the [`WireLabel`].
    ///
    /// The color represents the underlying (possibly masked) value that the
    /// wirelabel represents.
    fn color(&self) -> FF;

    /// A random `Δ` [`WireLabel`].
    fn rand_delta(rng: &mut impl CryptoRng) -> Self;

    /// A random [`WireLabel`].
    fn rand(rng: &mut impl CryptoRng) -> Self;

    /// Hash a batch of [`WireLabel`]s, using the same tweak for each wire.
    fn hash<const N: usize>(inputs: [Self; N], tweak: u128) -> [Self::Repr; N]
    where
        ArrayUnrolledOps: UnrollableArraySize<N>;

    /// A [`WireLabel`] for `x`, returning both the zero [`WireLabel`] and the
    /// [`WireLabel`] for `x`.
    fn constant(x: FF, delta: Self, rng: &mut impl CryptoRng) -> (Self, Self);
}

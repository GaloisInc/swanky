//! Wirelabels for use in garbled circuits.
//!
//! This module contains a [`WireLabel`] trait, alongside various instantiations
//! of this trait. The [`WireLabel`] trait is the core underlying primitive used
//! in garbled circuits, and represents an encoding of a wire value during a
//! circuit computation.

use rand::CryptoRng;
use swanky_field_binary::F2;
use swanky_field_traits::FiniteField;
use swanky_serialization::CanonicalSerialize;
use vectoreyes::array_utils::{ArrayUnrolledOps, UnrollableArraySize};

mod mod2;
mod mod2privacyfree;

pub use mod2::WireMod2;
pub use mod2privacyfree::WireMod2PrivacyFree;

/// Methods for garbling and evaluating AND gates.
///
/// A [`WireLabel`] that implements `BinaryWireLabel` has dedicated methods for
/// garbling and evaluating AND gates, which can be used by some higher-level
/// garbler and evaluator when implementing a garbled circuit protocol.
pub trait BinaryWireLabel: WireLabel<F2> {
    /// The garbled truth table.
    ///
    /// This contains a garbled version of the truth table for an AND gate, and
    /// is used by the evaluator when evaluating an AND gate.
    type GarbledTable: CanonicalSerialize;

    /// Garbles an AND gate given two input wirelabels and the $\`Delta`$
    /// wirelabel.
    ///
    /// This outputs a tuple consisting of the garbled table and the next zero
    /// wirelabel for the garbler.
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
///
/// This trait assumes a structure on the wirelabels where there's a fixed
/// $`\Delta`$ wirelabel known to the garbler and used to construct non-zero
/// wirelabels.
pub trait WireLabel<FF: FiniteField>:
    Copy
    + core::fmt::Debug
    + core::default::Default
    + PartialEq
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

    /// A random $`\Delta`$ [`WireLabel`].
    fn rand_delta(rng: &mut impl CryptoRng) -> Self;

    /// A random zero [`WireLabel`].
    fn rand_zero(rng: &mut impl CryptoRng) -> Self;

    /// Hash a batch of [`WireLabel`]s, using the same tweak for each wire.
    fn hash<const N: usize>(inputs: [Self; N], tweak: u128) -> [Self::Repr; N]
    where
        ArrayUnrolledOps: UnrollableArraySize<N>;
}

#[cfg(test)]
mod tests {
    use crate::wire::{BinaryWireLabel, WireMod2, WireMod2PrivacyFree};
    use swanky_rng::SwankyRng;

    fn test_binary_wire_label<W: BinaryWireLabel>() {
        let mut rng = SwankyRng::new();
        let a = W::rand_zero(&mut rng);
        let b = W::rand_zero(&mut rng);
        let delta = W::rand_delta(&mut rng);

        let (table, c) = W::garble_and_gate(0, a, b, delta);

        let c_ = W::evaluate_and_gate(0, a, b, table);
        assert_eq!(c, c_);

        let c_ = W::evaluate_and_gate(0, a + delta, b, table);
        assert_eq!(c, c_);

        let c_ = W::evaluate_and_gate(0, a, b + delta, table);
        assert_eq!(c, c_);

        let c_ = W::evaluate_and_gate(0, a + delta, b + delta, table);
        assert_eq!(c + delta, c_);
    }

    #[test]
    fn wire_mod_2_garbling_works() {
        test_binary_wire_label::<WireMod2>();
    }

    #[test]
    fn wire_mod_2_privacy_free_garbling_works() {
        test_binary_wire_label::<WireMod2PrivacyFree>();
    }
}

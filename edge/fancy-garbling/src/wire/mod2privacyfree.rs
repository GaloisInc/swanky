use crate::wire::{BinaryWireLabel, WireLabel};
use rand::{CryptoRng, RngExt};
use subtle::ConditionallySelectable;
use swanky_cr_hash::TweakableCircularCorrelationRobustHash;
use swanky_field_binary::F2;
use vectoreyes::{
    SimdBase, U8x16,
    array_utils::{ArrayUnrolledExt, ArrayUnrolledOps, UnrollableArraySize},
};

/// A privacy-free version of [`WireMod2`](crate::wire::WireMod2).
///
/// This implements the privacy-free version of Half-Gates[^1], which requires
/// one garbled row per AND gate (XOR gates are free).
///
/// [^1]: "Two halves make a whole: Reducing data transfer in garbled circuits
/// using half gates." S. Zahur, M. Rosulek, D. Evans. Eurocrypt 2015.
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[derive(Clone, Copy, Default, Debug, PartialEq)]
pub struct WireMod2PrivacyFree(U8x16);

impl core::ops::Add for WireMod2PrivacyFree {
    type Output = Self;

    #[allow(clippy::suspicious_arithmetic_impl)]
    fn add(self, rhs: Self) -> Self::Output {
        Self(self.0 ^ rhs.0)
    }
}

impl core::ops::AddAssign for WireMod2PrivacyFree {
    #[allow(clippy::suspicious_op_assign_impl)]
    fn add_assign(&mut self, rhs: Self) {
        self.0 ^= rhs.0;
    }
}

impl core::ops::Sub for WireMod2PrivacyFree {
    type Output = Self;

    #[allow(clippy::suspicious_arithmetic_impl)]
    fn sub(self, rhs: Self) -> Self::Output {
        Self(self.0 ^ rhs.0)
    }
}

impl core::ops::SubAssign for WireMod2PrivacyFree {
    #[allow(clippy::suspicious_op_assign_impl)]
    fn sub_assign(&mut self, rhs: Self) {
        self.0 ^= rhs.0;
    }
}

impl core::ops::Mul<F2> for WireMod2PrivacyFree {
    type Output = Self;

    fn mul(self, rhs: F2) -> Self::Output {
        Self::conditional_select(&Default::default(), &self, (u8::from(rhs)).into())
    }
}

impl core::ops::MulAssign<F2> for WireMod2PrivacyFree {
    fn mul_assign(&mut self, rhs: F2) {
        *self = Self::conditional_select(&Default::default(), self, (u8::from(rhs)).into());
    }
}

impl ConditionallySelectable for WireMod2PrivacyFree {
    fn conditional_select(a: &Self, b: &Self, choice: subtle::Choice) -> Self {
        U8x16::conditional_select(&(*a).into(), &(*b).into(), choice).into()
    }
}

impl From<U8x16> for WireMod2PrivacyFree {
    fn from(value: U8x16) -> Self {
        Self(value)
    }
}

impl From<WireMod2PrivacyFree> for U8x16 {
    fn from(value: WireMod2PrivacyFree) -> Self {
        value.0
    }
}

impl WireLabel<F2> for WireMod2PrivacyFree {
    type Repr = U8x16;

    fn rand_delta(rng: &mut impl CryptoRng) -> Self {
        let rand = rng.random::<U8x16>();
        let one = U8x16::from(1u128);
        Self(rand | one)
    }

    fn color(&self) -> F2 {
        F2::from(self.0.extract::<0>() & 1 == 1)
    }

    fn rand_zero(rng: &mut impl CryptoRng) -> Self {
        let rand = rng.random::<U8x16>();
        let all_but_one = U8x16::from(!1u128);
        Self(rand & all_but_one)
    }

    fn hash<const N: usize>(inputs: [Self; N], tweak: u128) -> [Self::Repr; N]
    where
        ArrayUnrolledOps: UnrollableArraySize<N>,
    {
        let batch = inputs.array_map(|x| x.into());
        TweakableCircularCorrelationRobustHash::fixed_key().hash_many(batch, tweak)
    }
}

impl BinaryWireLabel for WireMod2PrivacyFree {
    type GarbledTable = U8x16;

    fn garble_and_gate(
        gate_num: usize,
        a: Self,
        b: Self,
        delta: Self,
    ) -> (Self::GarbledTable, Self) {
        let j = gate_num as u128;

        let [b_hash, b_plus_one_hash] = Self::hash([b, b + delta], j);
        let gate = b_hash ^ b_plus_one_hash ^ a.into();

        // Because we need to maintain the invariant that the zero wirelabel
        // always has LSB of zero, we set that here.
        let zero = b_hash & U8x16::from(!1u128);
        (gate, zero.into())
    }

    fn evaluate_and_gate(gate_num: usize, a: Self, b: Self, table: Self::GarbledTable) -> Self {
        let b_color = (u8::from(b.color())).into();
        let c_color = (u8::from(a.color() * b.color())).into();
        let j = gate_num as u128;

        let [b_hash] = Self::hash([b], j);
        let c = U8x16::conditional_select(&b_hash, &(b_hash ^ table ^ a.into()), b_color);

        // Because there's no privacy, we can set the wirelabel's LSB based on
        // the computed result of the AND computation.
        U8x16::conditional_select(
            &(c & U8x16::from(!1u128)),
            &(c | U8x16::from(1u128)),
            c_color,
        )
        .into()
    }
}

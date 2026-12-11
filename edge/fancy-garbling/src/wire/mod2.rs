use crate::wire::{BinaryWireLabel, WireLabel};
use rand::{CryptoRng, RngExt};
use subtle::ConditionallySelectable;
use swanky_cr_hash::TweakableCircularCorrelationRobustHash;
use swanky_field_binary::F2;
use vectoreyes::{
    SimdBase, U8x16,
    array_utils::{ArrayUnrolledExt, ArrayUnrolledOps, UnrollableArraySize},
};

/// A binary wirelabel for standard semi-honest garbled circuits.
///
/// This implements the Half-Gates approach[^1], which requires two garbled rows
/// per AND gate (XOR gates are free).
///
/// [^1]: "Two halves make a whole: Reducing data transfer in garbled circuits
/// using half gates." S. Zahur, M. Rosulek, D. Evans. Eurocrypt 2015.
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[derive(Clone, Copy, Default, Debug, PartialEq)]
pub struct WireMod2(U8x16);

impl core::ops::Add for WireMod2 {
    type Output = Self;

    #[allow(clippy::suspicious_arithmetic_impl)]
    fn add(self, rhs: Self) -> Self::Output {
        Self(self.0 ^ rhs.0)
    }
}

impl core::ops::AddAssign for WireMod2 {
    #[allow(clippy::suspicious_op_assign_impl)]
    fn add_assign(&mut self, rhs: Self) {
        self.0 ^= rhs.0;
    }
}

impl core::ops::Sub for WireMod2 {
    type Output = Self;

    #[allow(clippy::suspicious_arithmetic_impl)]
    fn sub(self, rhs: Self) -> Self::Output {
        Self(self.0 ^ rhs.0)
    }
}

impl core::ops::SubAssign for WireMod2 {
    #[allow(clippy::suspicious_op_assign_impl)]
    fn sub_assign(&mut self, rhs: Self) {
        self.0 ^= rhs.0;
    }
}

impl core::ops::Mul<F2> for WireMod2 {
    type Output = Self;

    fn mul(self, rhs: F2) -> Self::Output {
        Self::conditional_select(&Default::default(), &self, (u8::from(rhs)).into())
    }
}

impl core::ops::MulAssign<F2> for WireMod2 {
    fn mul_assign(&mut self, rhs: F2) {
        *self = Self::conditional_select(&Default::default(), self, (u8::from(rhs)).into());
    }
}

impl ConditionallySelectable for WireMod2 {
    fn conditional_select(a: &Self, b: &Self, choice: subtle::Choice) -> Self {
        U8x16::conditional_select(&(*a).into(), &(*b).into(), choice).into()
    }
}

impl From<U8x16> for WireMod2 {
    fn from(value: U8x16) -> Self {
        Self(value)
    }
}

impl From<WireMod2> for U8x16 {
    fn from(value: WireMod2) -> Self {
        value.0
    }
}

impl WireLabel<F2> for WireMod2 {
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
        Self(rng.random())
    }

    fn hash<const N: usize>(inputs: [Self; N], tweak: u128) -> [Self::Repr; N]
    where
        ArrayUnrolledOps: UnrollableArraySize<N>,
    {
        let batch = inputs.array_map(|x| x.into());
        TweakableCircularCorrelationRobustHash::fixed_key().hash_many(batch, tweak)
    }
}

impl BinaryWireLabel for WireMod2 {
    type GarbledTable = [U8x16; 2];

    fn garble_and_gate(
        gate_num: usize,
        a: Self,
        b: Self,
        delta: Self,
    ) -> (Self::GarbledTable, Self) {
        let a_color = (u8::from(a.color())).into();
        let b_color = (u8::from(b.color())).into();
        let j = gate_num as u128;

        let [a_hash, b_hash, a_plus_one_hash, b_plus_one_hash] =
            Self::hash([a, b, a + delta, b + delta], j);

        let gate0 = U8x16::conditional_select(
            &(a_hash ^ a_plus_one_hash),
            &(a_hash ^ a_plus_one_hash ^ delta.into()),
            b_color,
        );
        let gate1 = b_hash ^ b_plus_one_hash ^ a.into();

        let zero = U8x16::conditional_select(&a_hash, &(a_hash ^ gate0), a_color)
            ^ U8x16::conditional_select(&b_hash, &(b_hash ^ gate1 ^ a.into()), b_color);

        ([gate0, gate1], zero.into())
    }

    fn evaluate_and_gate(gate_num: usize, a: Self, b: Self, table: Self::GarbledTable) -> Self {
        let a_color = (u8::from(a.color())).into();
        let b_color = (u8::from(b.color())).into();
        let j = gate_num as u128;

        let [a_hash, b_hash] = Self::hash([a, b], j);

        let left = U8x16::conditional_select(&a_hash, &(a_hash ^ table[0]), a_color);
        let right = U8x16::conditional_select(&b_hash, &(b_hash ^ table[1] ^ a.into()), b_color);
        (left ^ right).into()
    }
}

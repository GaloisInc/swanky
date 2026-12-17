use crate::wire::{BinaryWireLabel, WireLabel};
use rand::{CryptoRng, RngExt};
use subtle::ConditionallySelectable;
use swanky_cr_hash::TweakableCircularCorrelationRobustHash;
use swanky_field_binary::F2;
use vectoreyes::{
    SimdBase, U8x16,
    array_utils::{ArrayUnrolledExt, ArrayUnrolledOps, UnrollableArraySize},
};

/// Macro for creating the base functionality of a binary "mod-2" wire.
///
/// This is useful because [`WireMod2`] and [`WireMod2PrivacyFree`] share almost
/// all the same functionality, _except_ the implementation of
/// [`BinaryWireLabel`]. So this macro lets us avoid duplicating a bunch of code
/// shared between those implementations.
macro_rules! make_wire_mod_2 {
    ($name: ident) => {
        impl core::ops::Add for $name {
            type Output = Self;

            #[allow(clippy::suspicious_arithmetic_impl)]
            fn add(self, rhs: Self) -> Self::Output {
                Self(self.0 ^ rhs.0)
            }
        }

        impl core::ops::AddAssign for $name {
            #[allow(clippy::suspicious_op_assign_impl)]
            fn add_assign(&mut self, rhs: Self) {
                self.0 ^= rhs.0;
            }
        }

        impl core::ops::Sub for $name {
            type Output = Self;

            #[allow(clippy::suspicious_arithmetic_impl)]
            fn sub(self, rhs: Self) -> Self::Output {
                Self(self.0 ^ rhs.0)
            }
        }

        impl core::ops::SubAssign for $name {
            #[allow(clippy::suspicious_op_assign_impl)]
            fn sub_assign(&mut self, rhs: Self) {
                self.0 ^= rhs.0;
            }
        }

        impl core::ops::Mul<F2> for $name {
            type Output = Self;

            fn mul(self, rhs: F2) -> Self::Output {
                Self::conditional_select(&Default::default(), &self, (u8::from(rhs)).into())
            }
        }

        impl core::ops::MulAssign<F2> for $name {
            fn mul_assign(&mut self, rhs: F2) {
                *self = Self::conditional_select(&Default::default(), self, (u8::from(rhs)).into());
            }
        }

        impl ConditionallySelectable for $name {
            fn conditional_select(a: &Self, b: &Self, choice: subtle::Choice) -> Self {
                U8x16::conditional_select(&(*a).into(), &(*b).into(), choice).into()
            }
        }

        impl From<U8x16> for $name {
            fn from(value: U8x16) -> Self {
                Self(value)
            }
        }

        impl From<$name> for U8x16 {
            fn from(value: $name) -> Self {
                value.0
            }
        }
    };
}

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

make_wire_mod_2!(WireMod2);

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
        mut tweak: impl FnMut() -> u128,
        a: Self,
        b: Self,
        delta: Self,
    ) -> (Self::GarbledTable, Self) {
        let a_color = (u8::from(a.color())).into();
        let b_color = (u8::from(b.color())).into();

        let i = tweak();
        let j = tweak();
        assert_ne!(
            i, j,
            "Tweaks are equal, this is a potential security vulnerability"
        );

        let [a_hash, a_plus_one_hash] = Self::hash([a, a + delta], i);
        let [b_hash, b_plus_one_hash] = Self::hash([b, b + delta], j);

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

    fn evaluate_and_gate(
        mut tweak: impl FnMut() -> u128,
        a: Self,
        b: Self,
        table: Self::GarbledTable,
    ) -> Self {
        let a_color = (u8::from(a.color())).into();
        let b_color = (u8::from(b.color())).into();

        let [a_hash] = Self::hash([a], tweak());
        let [b_hash] = Self::hash([b], tweak());

        let left = U8x16::conditional_select(&a_hash, &(a_hash ^ table[0]), a_color);
        let right = U8x16::conditional_select(&b_hash, &(b_hash ^ table[1] ^ a.into()), b_color);
        (left ^ right).into()
    }
}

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

make_wire_mod_2!(WireMod2PrivacyFree);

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
        let zero_mask = U8x16::from(!1u128);
        Self(rand & zero_mask)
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
        mut tweak: impl FnMut() -> u128,
        a: Self,
        b: Self,
        delta: Self,
    ) -> (Self::GarbledTable, Self) {
        let [b_hash, b_plus_one_hash] = Self::hash([b, b + delta], tweak());
        let gate = b_hash ^ b_plus_one_hash ^ a.into();

        // Because we need to maintain the invariant that the zero wirelabel
        // always has LSB of zero, we set that here.
        let zero = b_hash & U8x16::from(!1u128);
        (gate, zero.into())
    }

    fn evaluate_and_gate(
        mut tweak: impl FnMut() -> u128,
        a: Self,
        b: Self,
        table: Self::GarbledTable,
    ) -> Self {
        let b_color = (u8::from(b.color())).into();
        let c_color = (u8::from(a.color() * b.color())).into();

        let [b_hash] = Self::hash([b], tweak());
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

#[cfg(test)]
mod tests {
    use crate::wire::{BinaryWireLabel, WireLabel, WireMod2};
    use swanky_rng::SwankyRng;

    #[test]
    #[should_panic]
    fn using_same_tweak_fails() {
        let mut rng = SwankyRng::new();
        let a = WireMod2::rand_zero(&mut rng);
        let delta = WireMod2::rand_delta(&mut rng);
        let _ = WireMod2::garble_and_gate(|| 0, a, a, delta);
    }
}

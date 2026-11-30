use crate::{BinaryWireLabel, WireLabel};
use rand::{CryptoRng, RngExt};
use subtle::ConditionallySelectable;
use swanky_cr_hash::TweakableCircularCorrelationRobustHash;
use swanky_field_binary::F2;
use vectoreyes::{
    SimdBase, U8x16,
    array_utils::{ArrayUnrolledExt, ArrayUnrolledOps, UnrollableArraySize},
};

/// Representation of a `mod-2` wire.
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct WireMod2 {
    /// A 128-bit value.
    pub(crate) val: U8x16,
}

impl core::ops::Add for WireMod2 {
    type Output = Self;

    #[allow(clippy::suspicious_arithmetic_impl)]
    fn add(self, rhs: Self) -> Self::Output {
        Self {
            val: self.val ^ rhs.val,
        }
    }
}

impl core::ops::AddAssign for WireMod2 {
    #[allow(clippy::suspicious_op_assign_impl)]
    fn add_assign(&mut self, rhs: Self) {
        self.val ^= rhs.val;
    }
}

impl core::ops::Sub for WireMod2 {
    type Output = Self;

    fn sub(self, rhs: Self) -> Self::Output {
        self + -rhs
    }
}

impl core::ops::SubAssign for WireMod2 {
    fn sub_assign(&mut self, rhs: Self) {
        *self = *self - rhs;
    }
}

impl core::ops::Neg for WireMod2 {
    type Output = Self;

    fn neg(self) -> Self::Output {
        // Do nothing. Additive inverse is a no-op for mod 2.
        self
    }
}

impl core::ops::Mul<u16> for WireMod2 {
    type Output = Self;

    fn mul(self, rhs: u16) -> Self::Output {
        if rhs & 1 == 0 {
            Self {
                val: Default::default(),
            }
        } else {
            self
        }
    }
}

impl core::ops::MulAssign<u16> for WireMod2 {
    fn mul_assign(&mut self, rhs: u16) {
        if rhs & 1 == 0 {
            self.val = Default::default();
        }
    }
}

impl ConditionallySelectable for WireMod2 {
    fn conditional_select(a: &Self, b: &Self, choice: subtle::Choice) -> Self {
        WireMod2::from_repr(U8x16::conditional_select(
            &a.to_repr(),
            &b.to_repr(),
            choice,
        ))
    }
}

impl WireLabel<F2> for WireMod2 {
    fn rand_delta<R: CryptoRng>(rng: &mut R) -> Self {
        let mut w = Self::rand(rng);
        w.val |= U8x16::set_lo(1);
        w
    }

    fn to_repr(&self) -> U8x16 {
        self.val
    }

    fn color(&self) -> u16 {
        (self.val.extract::<0>() & 1) as u16
    }

    fn from_repr(inp: U8x16) -> Self {
        Self { val: inp }
    }

    fn rand<R: CryptoRng>(rng: &mut R) -> Self {
        Self { val: rng.random() }
    }

    fn hash_to_mod(hash: U8x16) -> Self {
        Self::from_repr(hash)
    }

    fn constant<RNG: CryptoRng>(x: F2, delta: &Self, rng: &mut RNG) -> (Self, Self) {
        let zero = Self::rand(rng);
        let wire = zero + *delta * x.into();
        (zero, wire)
    }
}

impl BinaryWireLabel for WireMod2 {
    fn garble_and_gate(gate_num: usize, a: &Self, b: &Self, delta: &Self) -> (U8x16, U8x16, Self) {
        let a_color = (a.color() as u8).into();
        let b_color = (b.color() as u8).into();
        let j = tweak(gate_num as u64, 0);

        let [a_hash, b_hash, a_plus_one_hash, b_plus_one_hash] =
            hash_wires([a, b, &(*a + *delta), &(*b + *delta)], j);

        let gate0 = U8x16::conditional_select(
            &(a_hash ^ a_plus_one_hash),
            &(a_hash ^ a_plus_one_hash ^ delta.to_repr()),
            b_color,
        );
        let gate1 = b_hash ^ b_plus_one_hash ^ a.to_repr();

        let zero = U8x16::conditional_select(&a_hash, &(a_hash ^ gate0), a_color)
            ^ U8x16::conditional_select(&b_hash, &(b_hash ^ gate1 ^ a.to_repr()), b_color);

        (gate0, gate1, Self::from_repr(zero))
    }

    fn evaluate_and_gate(
        gate_num: usize,
        a: &Self,
        b: &Self,
        gate0: &U8x16,
        gate1: &U8x16,
    ) -> Self {
        let a_color = (a.color() as u8).into();
        let b_color = (b.color() as u8).into();
        let j = tweak(gate_num as u64, 0);

        let [a_hash, b_hash] = hash_wires([a, b], j);

        let left = U8x16::conditional_select(&a_hash, &(a_hash ^ *gate0), a_color);
        let right = U8x16::conditional_select(&b_hash, &(b_hash ^ *gate1 ^ a.to_repr()), b_color);
        Self::from_repr(left ^ right)
    }
}

/// Tweak function for two items.
pub(crate) fn tweak(i: u64, j: u64) -> u128 {
    (j as u128) << 64 | (i as u128)
}

/// Hash a batch of wires, using the same tweak for each wire.
fn hash_wires<W: WireLabel<F2>, const N: usize>(wires: [&W; N], tweak: u128) -> [U8x16; N]
where
    ArrayUnrolledOps: UnrollableArraySize<N>,
{
    let batch = wires.array_map(|x| x.to_repr());
    TweakableCircularCorrelationRobustHash::fixed_key().hash_many(batch, tweak)
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "serde")]
    #[test]
    fn test_serialize_mod2() {
        use crate::{WireLabel, WireMod2};
        use rand::rng;

        let mut rng = rng();
        let w = WireMod2::rand(&mut rng);
        let serialized = serde_json::to_string(&w).unwrap();

        let deserialized: WireMod2 = serde_json::from_str(&serialized).unwrap();

        assert_eq!(w, deserialized);
    }
}

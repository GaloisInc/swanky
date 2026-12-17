use crate::wire::{BinaryWireLabel, WireLabel};
use fancy_traits::{Fancy, FancyBinary, FancyConstant, FancyOutput, FancyReceive};
use subtle::{ConstantTimeEq, CtOption};
use swanky_channel::Channel;
use swanky_error::ErrorKind;
use swanky_error::Result;
use swanky_field_binary::F2;
use swanky_field_traits::FiniteRing;
use vectoreyes::U8x16;

/// The garbled circuit evaluator.
///
/// This is the party that consumes the garbled circuit produced by a
/// [`crate::Garbler`].
pub struct Evaluator<W> {
    one: W,
    // Tweak to use when evaluating an AND gate and outputting a wire. This
    // supports circuits containing up to `2^64` gates.
    tweak: u64,
}

impl<W: WireLabel<F2, Repr = U8x16>> Evaluator<W> {
    /// Create a new [`Evaluator`].
    pub fn new() -> Self {
        // We set the constant `1` wirelabel to simply be `1`.
        let one = W::from(U8x16::from(1u128));
        Self { one, tweak: 0 }
    }
}

impl<W: WireLabel<F2>> Evaluator<W> {
    /// Generate a unique tweak value.
    fn tweak(&mut self) -> u128 {
        let current = self.tweak;
        self.tweak += 1;
        current as u128
    }
}

impl<W: WireLabel<F2, Repr = U8x16>> Default for Evaluator<W> {
    fn default() -> Self {
        Self::new()
    }
}

impl<W: WireLabel<F2>> Fancy for Evaluator<W> {
    type Item = W;
}

impl<W: BinaryWireLabel> FancyBinary for Evaluator<W> {
    fn and(&mut self, x: &Self::Item, y: &Self::Item, channel: &mut Channel) -> Result<Self::Item> {
        let tweak = || self.tweak();
        let table = channel.read()?;
        Ok(W::evaluate_and_gate(tweak, *x, *y, table))
    }

    fn xor(&mut self, x: &Self::Item, y: &Self::Item) -> Self::Item {
        *x + *y
    }

    fn negate(&mut self, x: &Self::Item) -> Self::Item {
        *x + self.one
    }
}

impl<W: WireLabel<F2>> FancyConstant<F2> for Evaluator<W> {
    fn constant(&mut self, x: F2) -> Self::Item {
        if x.into() {
            self.one
        } else {
            // We use the "null" wirelabel to represent zero.
            Default::default()
        }
    }
}

impl<W: WireLabel<F2>> FancyReceive<F2> for Evaluator<W> {
    fn receive_many(&mut self, n: usize, channel: &mut Channel) -> Result<Vec<Self::Item>> {
        (0..n)
            .map(|_| {
                let block = channel.read()?;
                Ok(W::from(block))
            })
            .collect()
    }
}

impl<W: WireLabel<F2, Repr = U8x16>> FancyOutput<F2> for Evaluator<W> {
    fn output(&mut self, x: &W, channel: &mut Channel) -> Result<Option<F2>> {
        let i = self.tweak();

        let [hashed] = W::hash([*x], i);

        let zero = channel.read::<U8x16>()?;
        let one = channel.read::<U8x16>()?;

        let is_zero = zero.ct_eq(&hashed);
        let is_one = one.ct_eq(&hashed);

        let result = CtOption::new(F2::ZERO, is_zero)
            .or_else(|| CtOption::new(F2::ONE, is_one))
            .into_option();
        swanky_error::ensure!(result.is_some(), ErrorKind::OtherError, "Decoding failed");
        Ok(result)
    }
}

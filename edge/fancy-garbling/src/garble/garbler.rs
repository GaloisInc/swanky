use crate::wire::{BinaryWireLabel, WireLabel};
use fancy_traits::{Fancy, FancyBinary, FancyConstant, FancyEncode, FancyOutput};
use rand::CryptoRng;
use swanky_channel::Channel;
use swanky_error::Result;
use swanky_field_binary::F2;
use vectoreyes::U8x16;

/// The garbled circuit garbler.
///
/// This is the party that produces the garbled circuit to be evaluated by an
/// [`crate::Evaluator`].
pub struct Garbler<W, RNG> {
    // Zero wirelabel used for binary negation.
    zero: W,
    delta: W,
    // Tweak to use when garbling an AND gate and outputting a wire. This
    // supports circuits containing up to `2^64` gates.
    tweak: u64,
    rng: RNG,
}

impl<W: WireLabel<F2, Repr = U8x16>, RNG: CryptoRng> Garbler<W, RNG> {
    /// Create a new [`Garbler`].
    pub fn new(mut rng: RNG) -> Self {
        let delta = W::rand_delta(&mut rng);
        // We fix the constant `1` value to `1`, and derive the zero wirelabel
        // as that value XORed with `Δ`.
        let one = W::from(U8x16::from(1u128));
        let zero = delta + one;
        Garbler {
            zero,
            delta,
            tweak: 0,
            rng,
        }
    }
}

impl<W: WireLabel<F2>, RNG: CryptoRng> Garbler<W, RNG> {
    /// Generate a unique tweak value.
    fn tweak(&mut self) -> u128 {
        let current = self.tweak;
        self.tweak += 1;
        current as u128
    }

    /// The $`\Delta`$ wirelabel.
    pub(crate) fn delta(&self) -> W {
        self.delta
    }

    /// Create `n` random zero wirelabels.
    pub fn zeros(&mut self, n: usize) -> Vec<W> {
        (0..n).map(|_| W::rand_zero(&mut self.rng)).collect()
    }

    /// Create a wirelabel encoding the value one, given a wirelabel encoding
    /// the value zero.
    pub fn one(&self, zero: W) -> W {
        zero + self.delta
    }
}

impl<W: WireLabel<F2>, RNG> Fancy for Garbler<W, RNG> {
    type Item = W;
}

impl<W: BinaryWireLabel, RNG: CryptoRng> FancyBinary for Garbler<W, RNG> {
    fn and(&mut self, x: &Self::Item, y: &Self::Item, channel: &mut Channel) -> Result<Self::Item> {
        let delta = self.delta;
        let (table, z) = W::garble_and_gate(|| self.tweak(), *x, *y, delta);
        channel.write(&table)?;
        Ok(z)
    }

    fn xor(&mut self, x: &Self::Item, y: &Self::Item) -> Self::Item {
        *x + *y
    }

    fn negate(&mut self, x: &Self::Item) -> Self::Item {
        self.zero + *x
    }
}

impl<W: WireLabel<F2>, RNG> FancyConstant<F2> for Garbler<W, RNG> {
    fn constant(&mut self, x: F2) -> Self::Item {
        if x.into() {
            // `self.zero` corresponds to the zero wirelabel associated with the
            // "one" wirelabel set to `F128b::ONE`.
            self.zero
        } else {
            // Otherwise, the garbler uses the "null" wirelabel to represent zero.
            Default::default()
        }
    }
}

impl<W: WireLabel<F2>, RNG: CryptoRng> FancyEncode<F2> for Garbler<W, RNG> {
    fn encode_many(&mut self, values: &[F2], channel: &mut Channel) -> Result<Vec<Self::Item>> {
        let zeros = self.zeros(values.len());
        for (&x, &zero) in values.iter().zip(zeros.iter()) {
            let encoded: W = zero + self.delta * x;
            channel.write(&encoded.into())?;
        }
        Ok(zeros)
    }
}

impl<W: WireLabel<F2>, RNG: CryptoRng> FancyOutput<F2> for Garbler<W, RNG> {
    fn output(&mut self, x: &W, channel: &mut Channel) -> Result<Option<F2>> {
        let i = self.tweak();
        let [zero] = W::hash([*x], i);
        let [one] = W::hash([*x + self.delta()], i);
        channel.write(&zero)?;
        channel.write(&one)?;
        Ok(None)
    }
}

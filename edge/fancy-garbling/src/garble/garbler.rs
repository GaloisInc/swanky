use crate::{BinaryWireLabel, WireLabel, wire::mod2::tweak};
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
    current_gate: usize,
    rng: RNG,
}

impl<W: WireLabel<F2, Repr = U8x16>, RNG: CryptoRng> Garbler<W, RNG> {
    /// Create a new [`Garbler`].
    pub fn new(mut rng: RNG) -> Self {
        let delta = W::rand_delta(&mut rng);
        // We fix the constant `1` value to `1`, and derive the zero wirelabel
        // as that value XORed with `Δ`.
        let one = W::from_repr(U8x16::from(1u128));
        let zero = delta + one;
        Garbler {
            zero,
            delta,
            current_gate: 0,
            rng,
        }
    }
}

impl<W: WireLabel<F2>, RNG: CryptoRng> Garbler<W, RNG> {
    /// The current non-free gate index of the garbling computation.
    fn current_gate(&mut self) -> usize {
        let current = self.current_gate;
        self.current_gate += 1;
        current
    }

    /// The `Δ` wirelabel.
    pub fn delta(&self) -> W {
        self.delta
    }

    /// A fresh random zero wirelabel.
    pub(crate) fn encode_zero(&mut self) -> W {
        W::rand(&mut self.rng)
    }
}

impl<W: WireLabel<F2>, RNG> Fancy for Garbler<W, RNG> {
    type Item = W;
}

impl<W: BinaryWireLabel, RNG: CryptoRng> FancyBinary for Garbler<W, RNG> {
    fn and(&mut self, x: &Self::Item, y: &Self::Item, channel: &mut Channel) -> Result<Self::Item> {
        let gate_num = self.current_gate();
        let (table, z) = W::garble_and_gate(gate_num, *x, *y, self.delta);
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
        let mut zeros = Vec::with_capacity(values.len());
        for x in values.iter() {
            let zero = self.encode_zero();
            let encoded = zero + self.delta * (*x).into();
            channel.write(&encoded.to_repr())?;
            zeros.push(zero);
        }
        Ok(zeros)
    }
}

impl<W: WireLabel<F2>, RNG: CryptoRng> FancyOutput<F2> for Garbler<W, RNG> {
    fn output(&mut self, x: &W, channel: &mut Channel) -> Result<Option<F2>> {
        let i = self.current_gate() as u64;
        let zero = (*x).hash(tweak(i, 0));
        let one = (*x + self.delta()).hash(tweak(i, 1));
        channel.write(&zero)?;
        channel.write(&one)?;
        Ok(None)
    }
}

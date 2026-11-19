use crate::{
    BinaryWireLabel,
    wire::{WireLabel, mod2::tweak},
};
use fancy_traits::{Fancy, FancyBinary, FancyConstant, FancyOutput, FancyReceive};
use swanky_channel::Channel;
use swanky_error::ErrorKind;
use swanky_error::Result;
use swanky_field_binary::F2;
use vectoreyes::U8x16;

/// The garbled circuit evaluator.
///
/// This is the party that consumes the garbled circuit produced by a
/// [`crate::Garbler`].
pub struct Evaluator<W> {
    one: W,
    current_gate: usize,
}

impl<W: WireLabel<F2>> Evaluator<W> {
    /// Create a new [`Evaluator`].
    pub fn new() -> Self {
        // We set the constant `1` wirelabel to simply be `1`.
        let one = W::from_repr(U8x16::from(1u128));
        Self {
            one,
            current_gate: 0,
        }
    }

    /// The current non-free gate index of the garbling computation.
    fn current_gate(&mut self) -> usize {
        let current = self.current_gate;
        self.current_gate += 1;
        current
    }
}

impl<W: WireLabel<F2>> Default for Evaluator<W> {
    fn default() -> Self {
        Self::new()
    }
}

impl<W: WireLabel<F2>> Fancy for Evaluator<W> {
    type Item = W;
}

impl<W: BinaryWireLabel> FancyBinary for Evaluator<W> {
    fn and(&mut self, x: &Self::Item, y: &Self::Item, channel: &mut Channel) -> Result<Self::Item> {
        let gate_num = self.current_gate();
        let gate0 = channel.read()?;
        let gate1 = channel.read()?;
        Ok(W::evaluate_and_gate(gate_num, x, y, &gate0, &gate1))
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
                Ok(W::from_repr(block))
            })
            .collect()
    }
}

impl<W: WireLabel<F2>> FancyOutput<F2> for Evaluator<W> {
    fn output(&mut self, x: &W, channel: &mut Channel) -> Result<Option<F2>> {
        let i = self.current_gate();

        // Receive the output ciphertext from the garbler
        let mut ct = Vec::with_capacity(2);
        for _ in 0..2 {
            let block = channel.read()?;
            ct.push(block);
        }

        // Attempt to brute force x using the output ciphertext
        let mut decoded = None;
        for k in 0..2 {
            let hashed_wire = x.hash(tweak(i as u64, k as u64));
            if hashed_wire == ct[k as usize] {
                decoded = Some(k);
                break;
            }
        }

        if let Some(output) = decoded {
            Ok(Some(F2::from(output != 0)))
        } else {
            swanky_error::bail!(ErrorKind::OtherError, "Decoding failed");
        }
    }
}

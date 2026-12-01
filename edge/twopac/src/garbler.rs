use fancy_garbling::{BinaryWireLabel, Garbler as Gb, WireLabel};
use fancy_traits::{Fancy, FancyBinary, FancyConstant, FancyEncode, FancyOutput, FancyReceive};
use rand::{CryptoRng, SeedableRng};
use swanky_adversary::SemiHonest;
use swanky_channel::Channel;
use swanky_error::{ErrorKind, WrapErr};
use swanky_field::FiniteRing;
use swanky_field_binary::F2;
use swanky_ot_traits::{ObliviousTransfer, Sender};
use swanky_party::{either::PartyEither, private::PartyPrivate, ty_eq::Witness};
use vectoreyes::U8x16;

/// Semi-honest garbler.
pub struct Garbler<W, OT, RNG> {
    garbler: Gb<W, RNG>,
    ot: OT,
    rng: RNG,
}

impl<W, OT, RNG> std::ops::Deref for Garbler<W, OT, RNG> {
    type Target = Gb<W, RNG>;
    fn deref(&self) -> &Self::Target {
        &self.garbler
    }
}

impl<W, OT, RNG> std::ops::DerefMut for Garbler<W, OT, RNG> {
    fn deref_mut(&mut self) -> &mut Gb<W, RNG> {
        &mut self.garbler
    }
}

impl<W: WireLabel<F2>, OT: ObliviousTransfer<Sender> + SemiHonest, RNG: CryptoRng + SeedableRng>
    Garbler<W, OT, RNG>
{
    /// Make a new `Garbler`.
    pub fn new(channel: &mut Channel, mut rng: RNG) -> swanky_error::Result<Self> {
        let ot = OT::init(channel, &mut rng)
            .wrap_err(ErrorKind::InitializationError, "Failed to initialize OT.")?;

        let garbler = Gb::new(rng.fork());
        Ok(Garbler { garbler, ot, rng })
    }
}

impl<W: BinaryWireLabel, OT: ObliviousTransfer<Sender> + SemiHonest, RNG: CryptoRng + SeedableRng>
    FancyBinary for Garbler<W, OT, RNG>
{
    fn negate(&mut self, x: &Self::Item) -> Self::Item {
        self.garbler.negate(x)
    }

    fn xor(&mut self, x: &Self::Item, y: &Self::Item) -> Self::Item {
        self.garbler.xor(x, y)
    }

    fn and(
        &mut self,
        x: &Self::Item,
        y: &Self::Item,
        channel: &mut Channel,
    ) -> swanky_error::Result<Self::Item> {
        self.garbler.and(x, y, channel)
    }
}

impl<W: WireLabel<F2>, OT: ObliviousTransfer<Sender> + SemiHonest, RNG: CryptoRng + SeedableRng>
    Fancy for Garbler<W, OT, RNG>
{
    type Item = W;
}

impl<W: WireLabel<F2>, OT: ObliviousTransfer<Sender> + SemiHonest, RNG: CryptoRng + SeedableRng>
    FancyConstant<F2> for Garbler<W, OT, RNG>
{
    fn constant(&mut self, x: F2) -> Self::Item {
        self.garbler.constant(x)
    }
}

impl<W: WireLabel<F2>, OT: ObliviousTransfer<Sender> + SemiHonest, RNG: CryptoRng + SeedableRng>
    FancyEncode<F2> for Garbler<W, OT, RNG>
{
    fn encode_many(&mut self, vals: &[F2], channel: &mut Channel) -> swanky_error::Result<Vec<W>> {
        self.garbler.encode_many(vals, channel)
    }
}

impl<W: WireLabel<F2>, OT: ObliviousTransfer<Sender> + SemiHonest, RNG: CryptoRng + SeedableRng>
    FancyReceive<F2> for Garbler<W, OT, RNG>
{
    fn receive_many(&mut self, n: usize, channel: &mut Channel) -> swanky_error::Result<Vec<W>> {
        let mut wires = Vec::with_capacity(n);
        let mut inputs = Vec::with_capacity(n);

        for _ in 0..n {
            let delta = self.garbler.delta();
            let (zero, one) = W::constant(F2::ONE, delta, &mut self.rng);
            wires.push(zero);
            inputs.push([zero.to_repr(), one.to_repr()]);
        }

        self.ot.ot::<Vec<_>>(
            PartyEither::new(Witness::EQUAL_TYPES, inputs.len()),
            PartyPrivate::new(&inputs[..]),
            PartyPrivate::empty(Witness::EQUAL_TYPES),
            channel,
            &mut self.rng,
        )?;
        Ok(wires)
    }
}

impl<
    W: WireLabel<F2>,
    OT: ObliviousTransfer<Sender> + SemiHonest,
    RNG: CryptoRng + SeedableRng<Seed = U8x16>,
> FancyOutput<F2> for Garbler<W, OT, RNG>
{
    fn output(
        &mut self,
        x: &Self::Item,
        channel: &mut Channel,
    ) -> swanky_error::Result<Option<F2>> {
        self.garbler.output(x, channel)
    }
}

impl<W, OT: SemiHonest, RNG> SemiHonest for Garbler<W, OT, RNG> {}

use fancy_garbling::{Evaluator as Ev, WireLabel, WireMod2};
use fancy_traits::{Fancy, FancyBinary, FancyConstant, FancyEncode, FancyOutput, FancyReceive};
use rand::CryptoRng;
use swanky_adversary::SemiHonest;
use swanky_channel::Channel;
use swanky_error::{ErrorKind, WrapErr};
use swanky_field_binary::F2;
use swanky_ot_traits::{ObliviousTransfer, Receiver};
use swanky_party::{either::PartyEither, private::PartyPrivate, ty_eq::Witness};
use vectoreyes::U8x16;

/// Semi-honest evaluator.
pub struct Evaluator<RNG, OT, W> {
    evaluator: Ev<W>,
    ot: OT,
    rng: RNG,
}

impl<RNG, OT, W> Evaluator<RNG, OT, W> {}

impl<RNG: CryptoRng, OT: ObliviousTransfer<Receiver> + SemiHonest, W: WireLabel<F2>>
    Evaluator<RNG, OT, W>
{
    /// Make a new `Evaluator`.
    pub fn new(channel: &mut Channel, mut rng: RNG) -> swanky_error::Result<Self> {
        let ot = OT::init(channel, &mut rng)
            .wrap_err(ErrorKind::InitializationError, "Failed to initialize OT.")?;
        let evaluator = Ev::new();
        Ok(Self { evaluator, ot, rng })
    }

    fn run_ot(&mut self, inputs: &[F2], channel: &mut Channel) -> swanky_error::Result<Vec<U8x16>> {
        let mut outputs = PartyPrivate::new(Vec::with_capacity(inputs.len()));

        self.ot.ot(
            PartyEither::new(Witness::EQUAL_TYPES, inputs),
            PartyPrivate::empty(Witness::EQUAL_TYPES),
            outputs.as_mut(),
            channel,
            &mut self.rng,
        )?;

        Ok(outputs.into_inner(Witness::EQUAL_TYPES))
    }
}

impl<RNG: CryptoRng, OT: ObliviousTransfer<Receiver> + SemiHonest> FancyBinary
    for Evaluator<RNG, OT, WireMod2>
{
    fn and(
        &mut self,
        x: &Self::Item,
        y: &Self::Item,
        channel: &mut Channel,
    ) -> swanky_error::Result<Self::Item> {
        self.evaluator.and(x, y, channel)
    }

    fn xor(&mut self, x: &Self::Item, y: &Self::Item) -> Self::Item {
        self.evaluator.xor(x, y)
    }

    fn negate(&mut self, x: &Self::Item) -> Self::Item {
        self.evaluator.negate(x)
    }
}

impl<RNG: CryptoRng, OT: ObliviousTransfer<Receiver> + SemiHonest, W: WireLabel<F2>> Fancy
    for Evaluator<RNG, OT, W>
{
    type Item = W;
}

impl<RNG: CryptoRng, OT: ObliviousTransfer<Receiver> + SemiHonest, W: WireLabel<F2>>
    FancyConstant<F2> for Evaluator<RNG, OT, W>
{
    fn constant(&mut self, x: F2) -> Self::Item {
        self.evaluator.constant(x)
    }
}

impl<RNG: CryptoRng, OT: ObliviousTransfer<Receiver> + SemiHonest, W: WireLabel<F2>>
    FancyReceive<F2> for Evaluator<RNG, OT, W>
{
    /// Receive garbler input wires.
    fn receive_many(&mut self, n: usize, channel: &mut Channel) -> swanky_error::Result<Vec<W>> {
        self.evaluator.receive_many(n, channel)
    }
}

impl<RNG: CryptoRng, OT: ObliviousTransfer<Receiver> + SemiHonest, W: WireLabel<F2>> FancyEncode<F2>
    for Evaluator<RNG, OT, W>
{
    /// Perform OT and obtain wires for the evaluator's inputs.
    fn encode_many(
        &mut self,
        inputs: &[F2],
        channel: &mut Channel,
    ) -> swanky_error::Result<Vec<W>> {
        let wires = self
            .run_ot(inputs, channel)
            .wrap_err(ErrorKind::OtherError, "Failed to run oblivious transfer.")?;
        Ok(wires.into_iter().map(W::from_repr).collect::<Vec<W>>())
    }
}

impl<RNG: CryptoRng, OT: ObliviousTransfer<Receiver> + SemiHonest, W: WireLabel<F2>> FancyOutput<F2>
    for Evaluator<RNG, OT, W>
{
    fn output(&mut self, x: &W, channel: &mut Channel) -> swanky_error::Result<Option<F2>> {
        self.evaluator.output(x, channel)
    }
}

impl<RNG, OT, W> SemiHonest for Evaluator<RNG, OT, W> {}

//! The base PSI processes the parties' inputs prior to calling the circuit.

use crate::circuit_psi::{CircuitInputs, Payload, PrimaryKey};
use fancy_traits::{FancyEncode, FancyReceive};
use rand::CryptoRng;
use swanky_channel::Channel;
use swanky_error::Result;
use swanky_field_binary::F2;

/// The number of hash functions used to place any item in a cuckoo bin.
const NHASHES: usize = 3;

pub mod receiver;
pub mod sender;

/// A trait which describes the party's behavior prior to calling the actual
/// garbled circuit. `BasePsi` could be thought of as a pre-processing stage for
/// efficiency purposes.
///
/// The `BasePsi`'s primary function is to manipulate each party's input in
/// order to make the eventual computation in the garbled circuit, and
/// specifically the garbled intersection, more efficient. For example,
/// `BasePsi` allows the parties to only perform a linear number of secure
/// comparisons to find the intersection instead of quadratically many (i.e. the
/// number of comparisons needed if everything was performed in the garbled
/// circuit with no a-priori pre-processing computation).
pub trait BasePsi {
    /// Initialize the base PSI.
    ///
    /// The boolean value `has_payload` denotes whether payloads are being used
    /// or not.
    fn init<RNG: CryptoRng>(
        has_payload: bool,
        channel: &mut Channel,
        rng: &mut RNG,
    ) -> Result<Self>
    where
        Self: Sized;

    /// Locally hash a party's inputs.
    ///
    /// This allows the parties to agree on an ordering of their inputs.
    fn hash_data<RNG: CryptoRng>(
        &mut self,
        primary_keys: &[PrimaryKey],
        payloads: Option<&[Payload]>,
        channel: &mut Channel,
        rng: &mut RNG,
    ) -> Result<()>;

    /// Call an OPPRF on each party's inputs.
    ///
    /// This allows the parties to agree on a hidden representation of their
    /// shared inputs that they can only reveal and operate on in a garbled
    /// circuit. This additionally allows them to mask their payloads so that
    /// only payloads associated with intersection are kept in the garbled
    /// circuit.
    fn opprf_exchange<RNG: CryptoRng>(
        &mut self,
        channel: &mut Channel,
        rng: &mut RNG,
    ) -> Result<()>;

    /// Turn a party's inputs into `Fancy`-compatible wire values.
    fn encode_circuit_inputs<F: FancyEncode<F2> + FancyReceive<F2>>(
        &mut self,
        backend: &mut F,
        channel: &mut Channel,
    ) -> Result<CircuitInputs<F::Item>>;

    /// A wrapper that calls the different pieces of [`BasePsi`].
    fn base_psi<F: FancyEncode<F2> + FancyReceive<F2>>(
        backend: &mut F,
        primary_keys: &[PrimaryKey],
        payloads: Option<&[Payload]>,
        channel: &mut Channel,
        rng: &mut impl CryptoRng,
    ) -> Result<CircuitInputs<F::Item>>
    where
        Self: Sized,
    {
        let has_payloads = payloads.is_some();

        let mut party = Self::init(has_payloads, channel, rng)?;
        party.hash_data(primary_keys, payloads, channel, rng)?;
        party.opprf_exchange(channel, rng)?;
        party.encode_circuit_inputs(backend, channel)
    }
}

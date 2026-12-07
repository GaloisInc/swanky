//! The OPPRF receiver.

use rand::{CryptoRng, RngExt};

use crate::{
    circuit_psi::{
        CircuitInputs, PAYLOAD_SIZE, PRIMARY_KEY_SIZE, Payload, PrimaryKey,
        base_psi::{BasePsi, NHASHES},
        utils::{bin_encode_many_block512, cuckoo_place_ids, cuckoo_place_payloads},
    },
    cuckoo::CuckooHash,
    utils::compress_and_hash_inputs,
};

use fancy_traits::{FancyEncode, FancyReceive};
use swanky_channel::Channel;
use swanky_error::{ErrorKind, Result, WrapErr};
use swanky_field_binary::F2;
use swanky_oprf_kkrt::Block512;
use swanky_oprf_kmprt::Receiver as KmprtReceiver;
use vectoreyes::U8x16;

/// The receiver in a base PSI computation.
///
/// The receiver queries the OPPRF in this computation.
pub struct OpprfReceiver {
    /// The hashing key.
    key: U8x16,
    /// The OPPRF for the primary keys.
    opprf_primary_keys: KmprtReceiver,
    /// The OPPRF for the payloads (if any).
    opprf_payload: Option<KmprtReceiver>,
    /// The OPPRF queries and output.
    pub(crate) state: ReceiverState,
}

/// The [`OpprfReceiver`]'s internal state.
///
/// This describes how the OPPRF is queried by the [`OpprfReceiver`] and what
/// output they receive:
/// - `opprf_primary_keys_in` and `opprf_payloads_in` are the input queries to
///   the OPPRF.
/// - `opprf_primary_keys_out` and `opprf_payloads_out` are the results of the
///   OPPRF on those respective queries.
///
/// When the OPPRF is called on a programmed input, it returns a programmed
/// output. When the OPPRF is called on any other value, it returns a value that
/// is sampled uniformly random. The OPPRF guarantees that all its outputs,
/// programmed or random, are indistinguishable from one another.
#[derive(Default)]
pub struct ReceiverState {
    /// The OPPRF query for primary keys.
    pub(crate) opprf_primary_keys_in: Vec<U8x16>,
    /// The OPPRF output for primary keys.
    pub(crate) opprf_primary_keys_out: Vec<Block512>,
    /// The OPPRF query for payloads.
    pub(crate) opprf_payloads_in: Vec<Block512>,
    /// The OPPRF output for payloads.
    pub(crate) opprf_payloads_out: Vec<Block512>,
}

impl BasePsi for OpprfReceiver {
    fn init<RNG: CryptoRng>(
        has_payload: bool,
        channel: &mut Channel,
        rng: &mut RNG,
    ) -> Result<Self> {
        // The key used during hashing is known to both parties and allows them
        // to hash the same inputs to the same outputs.
        let key = rng.random();
        channel.write(&key)?;

        let opprf_primary_keys = KmprtReceiver::init(channel, rng).wrap_err(
            ErrorKind::InitializationError,
            "Failed to initialize KMPRT receiver for primary keys.",
        )?;

        let opprf_payload = has_payload
            .then(|| {
                KmprtReceiver::init(channel, rng).wrap_err(
                    ErrorKind::InitializationError,
                    "Failed to initialize KMPRT receiver for payload.",
                )
            })
            .transpose()?;

        Ok(Self {
            key,
            opprf_primary_keys,
            opprf_payload,
            state: Default::default(),
        })
    }

    fn hash_data<RNG: CryptoRng>(
        &mut self,
        primary_keys: &[PrimaryKey],
        payloads: Option<&[Payload]>,
        channel: &mut Channel,
        rng: &mut RNG,
    ) -> Result<()> {
        // The receiver uses cuckoo hashing on its primary keys.

        let mut hashed_inputs = compress_and_hash_inputs(primary_keys, self.key);

        // Refresh the key until the cuckoo hash is not full.
        let cuckoo = loop {
            match CuckooHash::new(&hashed_inputs, NHASHES) {
                Ok(res) => break res,
                Err(_e) => {
                    self.key = rng.random();
                    hashed_inputs = compress_and_hash_inputs(primary_keys, self.key);
                }
            }
        };

        channel.write(&self.key)?;
        // The number of bins is sent to the sender.
        channel.write(&cuckoo.nbins)?;

        let opprf_primary_keys_in = cuckoo_place_ids(&cuckoo.items, rng);

        let mut opprf_payloads_in = vec![];
        if let Some(payloads) = payloads {
            opprf_payloads_in = cuckoo_place_payloads(&cuckoo.items, payloads, rng);
        }
        self.state = ReceiverState {
            opprf_primary_keys_in,
            opprf_primary_keys_out: vec![],
            opprf_payloads_in,
            opprf_payloads_out: vec![],
        };
        Ok(())
    }

    fn opprf_exchange<RNG: CryptoRng>(
        &mut self,
        channel: &mut Channel,
        rng: &mut RNG,
    ) -> Result<()> {
        // The receiver queries the OPPRF with their inputs. If the receiver and
        // sender's inputs match, the receiver gets the same programmed output
        // as the sender, otherwise, they receive a random value.
        self.state.opprf_primary_keys_out = self
            .opprf_primary_keys
            .receive(channel, &self.state.opprf_primary_keys_in, rng)
            .wrap_err(
                ErrorKind::OtherError,
                "Failed to receive primary keys during exchange.",
            )?;
        if let Some(ref mut opprf_payload) = self.opprf_payload {
            self.state.opprf_payloads_out = opprf_payload
                .receive(channel, &self.state.opprf_primary_keys_in, rng)
                .wrap_err(
                    ErrorKind::OtherError,
                    "Failed to receive payload during exchange.",
                )?;
        }
        Ok(())
    }

    fn encode_circuit_inputs<F: FancyEncode<F2> + FancyReceive<F2>>(
        &mut self,
        backend: &mut F,
        channel: &mut Channel,
    ) -> Result<CircuitInputs<F::Item>> {
        // We compute the number of wires that the receivers should expect from
        // the sender by taking the size of an element in bytes, turning it into
        // bits, and then multiplying it by the number of primary keys the
        // parties are intersecting. Note that PSTY expects parties to have the
        // same set sizes.
        let primary_keys_binary_len = PRIMARY_KEY_SIZE * 8 * self.state.opprf_primary_keys_in.len();

        let sender_primary_keys = backend.receive_many(primary_keys_binary_len, channel)?;
        let receiver_primary_keys = bin_encode_many_block512(
            backend,
            &self.state.opprf_primary_keys_out,
            PRIMARY_KEY_SIZE,
            channel,
        )?;

        let mut result = CircuitInputs {
            sender_primary_keys,
            receiver_primary_keys,
            sender_payloads_masked: vec![],
            receiver_payloads: vec![],
            masks: vec![],
        };
        // If payloads exist, then encode them.
        if !self.state.opprf_payloads_in.is_empty() {
            // We compute the number of wires that the receivers should expect
            // from the sender by taking the size of a payload in bytes, turning
            // it into bits, and then multiplying it by the number of primary
            // keys the parties are intersecting. Note that PSTY expects parties
            // to have the same set sizes.
            let payloads_binary_len = PAYLOAD_SIZE * 8 * self.state.opprf_payloads_in.len();

            let sender_payloads = backend.receive_many(payloads_binary_len, channel)?;
            let receiver_payloads = bin_encode_many_block512(
                backend,
                &self.state.opprf_payloads_in,
                PAYLOAD_SIZE,
                channel,
            )?;
            let masks = bin_encode_many_block512(
                backend,
                &self.state.opprf_payloads_out,
                PAYLOAD_SIZE,
                channel,
            )?;

            result.sender_payloads_masked = sender_payloads;
            result.receiver_payloads = receiver_payloads;
            result.masks = masks;
        }

        Ok(result)
    }
}

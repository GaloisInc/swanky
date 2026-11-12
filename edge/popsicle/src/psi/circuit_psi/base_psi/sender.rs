//! The OPPRF sender.

use rand::{CryptoRng, RngExt};

use crate::{
    circuit_psi::{
        CircuitInputs, PAYLOAD_SIZE, PRIMARY_KEY_SIZE, Payload, PrimaryKey,
        base_psi::{BasePsi, NHASHES},
        utils::{bin_encode_many_block512, flatten_bin_tags, flatten_bins_payloads},
    },
    cuckoo::CuckooHash,
    utils,
};

use fancy_traits::{FancyEncode, FancyReceive};
use swanky_channel::Channel;
use swanky_error::{ErrorKind, Result, WrapErr};
use swanky_field_binary::F2;
use swanky_oprf_kkrt::Block512;
use swanky_oprf_kmprt::Sender as KmprtSender;
use vectoreyes::U8x16;

/// The sender in a base PSI computation.
///
/// The sender programs the OPPRF in this computation.
pub struct OpprfSender {
    /// The hashing key.
    key: U8x16,
    /// The number of hashing bins.
    nbins: Option<usize>,
    /// The OPPRF for the primary keys.
    opprf_primary_keys: KmprtSender,
    /// The OPPRF for the payloads (if any).
    opprf_payload: Option<KmprtSender>,
    /// The OPPRF programming.
    pub(crate) state: SenderState,
}

/// The [`OpprfSender`]'s internal state.
///
/// This describes how the OPPRF is programmed by [`OpprfSender`]:
/// - `opprf_primary_keys_in` and `opprf_payloads_in` are the programmed inputs
///   of the OPPRF.
/// - `opprf_primary_keys_out` and `opprf_payloads_out` are their respective
///   programmed outputs.
///
/// When the OPPRF is called on a programmed input, it returns a programmed
/// output. When the OPPRF is called on any other value, it returns a value that
/// is sampled uniformly random.
#[derive(Default)]
pub struct SenderState {
    /// The OPPRF programmed inputs for the primary keys.
    pub(crate) opprf_primary_keys_in: Vec<Vec<U8x16>>,
    /// The OPPRF programmed outputs for the primary keys.
    pub(crate) opprf_primary_keys_out: Vec<Block512>,
    /// The OPPRF programmed inputs for the payloads.
    pub(crate) opprf_payloads_in: Vec<Vec<Block512>>,
    /// The OPPRF programmed outputs for the payloads.
    pub(crate) opprf_payloads_out: Vec<Block512>,
}

impl BasePsi for OpprfSender {
    fn init<RNG: CryptoRng>(
        has_payload: bool,
        channel: &mut Channel,
        rng: &mut RNG,
    ) -> Result<Self> {
        // The key used during hashing is known to both parties and allows them
        // to hash the same inputs to the same outputs.
        let key = channel.read()?;

        let opprf_primary_keys = KmprtSender::init(channel, rng).wrap_err(
            ErrorKind::InitializationError,
            "Failed to initialize KMPRT sender for primary keys.",
        )?;

        let opprf_payload = has_payload
            .then(|| {
                KmprtSender::init(channel, rng).wrap_err(
                    ErrorKind::InitializationError,
                    "Failed to initialize KMPRT sender for payload.",
                )
            })
            .transpose()?;

        Ok(Self {
            key,
            nbins: None,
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
        // The sender uses standard hashing on its primary keys.

        // Refresh key if cuckoo hash is full.
        self.key = channel.read::<U8x16>()?;

        // The receiver determines the number of bins to be used by the sender.
        let nbins = channel.read::<usize>()?;
        self.nbins = Some(nbins);

        let hashes = utils::compress_and_hash_inputs(primary_keys, self.key);

        let mut opprf_primary_keys_in = vec![Vec::new(); nbins];
        let opprf_primary_keys_out = (0..nbins).map(|_| rng.random::<Block512>()).collect();

        let mut opprf_payloads_in = vec![];
        let mut opprf_payloads_out = vec![];
        if payloads.is_some() {
            opprf_payloads_in = vec![Vec::new(); nbins];
            opprf_payloads_out = (0..nbins).map(|_| rng.random::<Block512>()).collect();
        }

        for (i, hash) in hashes.iter().enumerate() {
            let mut bins = Vec::with_capacity(NHASHES);
            for h in 0..NHASHES {
                // First find the bin where the item will be placed.
                let bin = CuckooHash::bin(*hash, h, nbins);
                // Then place the item in that bin while keeping track
                // of the index of the hash function used in the process.
                opprf_primary_keys_in[bin].push(*hash ^ U8x16::from(h as u128));
                if let Some(payloads) = payloads {
                    // The payload values are masked before being sent out
                    // and placed in the same bin index as the primary key they
                    // are associated with.
                    opprf_payloads_in[bin].push(payloads[i] ^ opprf_payloads_out[bin]);
                }
                bins.push(bin);
            }
            // if j = H1(y) = H2(y) for some y, then P2 adds a uniformly random primary key to
            // table2[j] & payload[j]. This avoid possible leakage
            if bins.iter().skip(1).all(|&x| x == bins[0]) {
                opprf_primary_keys_in[bins[0]].push(rng.random());
                if payloads.is_some() {
                    opprf_payloads_in[bins[0]].push(rng.random());
                }
            }
        }

        self.state = SenderState {
            opprf_primary_keys_in,
            opprf_primary_keys_out,
            opprf_payloads_in,
            opprf_payloads_out,
        };

        Ok(())
    }

    fn opprf_exchange<RNG: CryptoRng>(
        &mut self,
        channel: &mut Channel,
        rng: &mut RNG,
    ) -> Result<()> {
        // The OPPRF expects the programmed input and outputs to be passed as
        // pairs.
        let opprf_program = flatten_bin_tags(
            &self.state.opprf_primary_keys_in,
            &self.state.opprf_primary_keys_out,
        );
        self.opprf_primary_keys
            .send(channel, &opprf_program, self.nbins.unwrap(), rng)
            .wrap_err(
                ErrorKind::OtherError,
                "Failed to send primary keys during exchange.",
            )?;
        if let Some(ref mut opprf_payload) = self.opprf_payload {
            let points_data = flatten_bins_payloads(
                &self.state.opprf_primary_keys_in,
                &self.state.opprf_payloads_in,
            );
            opprf_payload
                .send(channel, &points_data, self.nbins.unwrap(), rng)
                .wrap_err(
                    ErrorKind::OtherError,
                    "Failed to send payload during exchange.",
                )?;
        }
        Ok(())
    }

    fn encode_circuit_inputs<F: FancyEncode<F2> + FancyReceive<F2>>(
        &mut self,
        backend: &mut F,
        channel: &mut Channel,
    ) -> Result<CircuitInputs<F::Item>> {
        let sender_primary_keys = bin_encode_many_block512(
            backend,
            &self.state.opprf_primary_keys_out,
            PRIMARY_KEY_SIZE,
            channel,
        )?;

        let receiver_primary_keys = backend.receive_many(sender_primary_keys.len(), channel)?;

        let mut result = CircuitInputs {
            sender_primary_keys,
            receiver_primary_keys,
            sender_payloads_masked: vec![],
            receiver_payloads: vec![],
            masks: vec![],
        };

        // If payloads exist, then encode them.
        if !self.state.opprf_payloads_out.is_empty() {
            let sender_payloads_masked = bin_encode_many_block512(
                backend,
                &self.state.opprf_payloads_out,
                PAYLOAD_SIZE,
                channel,
            )?;
            let receiver_payloads = backend.receive_many(sender_payloads_masked.len(), channel)?;

            let masks = backend.receive_many(sender_payloads_masked.len(), channel)?;

            result.sender_payloads_masked = sender_payloads_masked;
            result.receiver_payloads = receiver_payloads;
            result.masks = masks;
        }

        Ok(result)
    }
}

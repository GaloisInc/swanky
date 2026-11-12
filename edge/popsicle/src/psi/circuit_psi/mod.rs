//! Implementation of the Pinkas-Schneider-Tkachenko-Yanai "extended" private
//! set intersection protocol (cf. <https://eprint.iacr.org/2019/241>).
use fancy_traits::{BinaryBundle, Circuit, FancyBinary, FancyEncode, FancyReceive};
use rand::{CryptoRng, SeedableRng};
use swanky_channel::Channel;
use swanky_error::ErrorKind;
use swanky_field_binary::F2;
use swanky_oprf_kkrt::Block512;

pub mod base_psi;
use base_psi::BasePsi;
pub mod circuits;
use circuits::{BundlePayloads, IntersectionBitVector, wires_to_bundle};
pub mod utils;

#[cfg(test)]
mod tests;

/// The type of the primary keys.
type PrimaryKey = Vec<u8>;

/// The type of the payloads.
type Payload = Block512;
/// The number of bytes representing a primary key.
const PRIMARY_KEY_SIZE: usize = 8;
/// The number of bytes representing a payload value.
pub const PAYLOAD_SIZE: usize = 8;

/// The inputs required to run the circuit portion of the protocol.
pub struct CircuitInputs<T> {
    /// The sender's primary keys.
    pub sender_primary_keys: Vec<T>,
    /// The receiver's primary keys.
    pub receiver_primary_keys: Vec<T>,
    /// The sender's masked payloads.
    pub sender_payloads_masked: Vec<T>,
    /// The receiver's payloads.
    pub receiver_payloads: Vec<T>,
    /// The sender's payload masks.
    pub masks: Vec<T>,
}

/// The sender and receiver's payloads.
#[derive(Default)]
pub struct PrivateIntersectionPayloads<T> {
    /// The sender's unmasked payloads.
    pub sender_payloads: Vec<BinaryBundle<T, { PAYLOAD_SIZE * 8 }>>,
    /// The receiver payloads.
    pub receiver_payloads: Vec<BinaryBundle<T, { PAYLOAD_SIZE * 8 }>>,
}

/// The intersection result.
#[derive(Default)]
pub struct PrivateIntersection<T> {
    /// A bit vector indicating whether a primary key is in the intersection or
    /// not.
    pub existence_bit_vector: Vec<T>,
    /// The sender's primary keys.
    pub primary_keys: Vec<BinaryBundle<T, { PRIMARY_KEY_SIZE * 8 }>>,
}

/// The intersection result, containing the (unmasked) payloads.
pub struct Intersection<T> {
    /// The intersection result.
    pub intersection: PrivateIntersection<T>,
    /// The (unmasked) payloads.
    pub payloads: PrivateIntersectionPayloads<T>,
}

/// Computes the Circuit PSI on the parties' inputs (with payloads).
///
/// `primary_keys`: The parties' primary keys that we perform the intersection
///               operation on (see example below).
///
/// `payloads`: The payloads associated with primary keys of the intersection
///             (e.g. incomes associated with id's that we are intersecting on).
///             Payloads are optional, and this function allows computing on
///             primary keys alone (see example below).
///
/// # Example
/// | primary key (`primary_keys`) | data (`payloads`) |
/// |------------------------------|-------------------|
/// | 0                            | ("ABCD", $22)     |
/// | 1                            | ("EFGH", $47)     |
/// | 2                            | ("IJKL", $92)     |
/// ...
///
/// # Protocol Internals
/// The protocol works as follows:
/// 0. Check that the set of primary keys has the same size as the set of
///    payloads if the latter is not empty.
/// 1. Call the Base PSI to create the circuit's input. The Base PSI effectively
///    constructs the intersection in a hidden form that only the garbled
///    circuit can read and operate on.
/// 2. Turn the circuit inputs into bundles that are easier to operate on.
/// 3. Take the output of the Base PSI and turns it into an intersection bit
///    vector which indicates the presence or abscence of a primary key.
/// 4. Computes the user defined circuit on the parties' inputs.
pub fn intersect_with_payloads<
    F: FancyBinary + FancyEncode<F2> + FancyReceive<F2>,
    B: BasePsi,
    RNG: CryptoRng + SeedableRng,
>(
    backend: &mut F,
    primary_keys: &[PrimaryKey],
    payloads: Option<&[Payload]>,
    channel: &mut Channel,
    rng: &mut RNG,
) -> swanky_error::Result<Intersection<F::Item>> {
    // (0)
    if let Some(payloads) = payloads
        && primary_keys.len() != payloads.len()
    {
        swanky_error::bail!(
            ErrorKind::OtherError,
            "Failed to intersect due to incomplete payload set: (#payloads := {}) != (#primary keys := {})",
            payloads.len(),
            primary_keys.len(),
        );
    }
    // (1)
    let circuit_inputs = B::base_psi(backend, primary_keys, payloads, channel, rng)?;
    // (2)
    let primary_keys =
        wires_to_bundle::<F, { PRIMARY_KEY_SIZE * 8 }>(&circuit_inputs.sender_primary_keys);
    let (sender_payloads, receiver_payloads) = BundlePayloads::default().execute(
        backend,
        (
            &circuit_inputs.sender_payloads_masked,
            &circuit_inputs.masks,
            &circuit_inputs.receiver_payloads,
        ),
        channel,
    )?;

    // (3)
    let existence_bit_vector = IntersectionBitVector::default().execute(
        backend,
        (
            &circuit_inputs.sender_primary_keys,
            &circuit_inputs.receiver_primary_keys,
        ),
        channel,
    )?;
    let intersection_results = Intersection {
        intersection: PrivateIntersection {
            existence_bit_vector,
            primary_keys,
        },
        payloads: PrivateIntersectionPayloads {
            sender_payloads,
            receiver_payloads,
        },
    };
    Ok(intersection_results)
}

/// Computes the Circuit PSI on the parties' inputs with no payloads.
pub fn intersect<
    F: FancyBinary + FancyEncode<F2> + FancyReceive<F2>,
    B: BasePsi,
    RNG: CryptoRng + SeedableRng,
>(
    backend: &mut F,
    keys: &[PrimaryKey],
    channel: &mut Channel,
    rng: &mut RNG,
) -> swanky_error::Result<Intersection<F::Item>> {
    intersect_with_payloads::<F, B, RNG>(backend, keys, None, channel, rng)
}

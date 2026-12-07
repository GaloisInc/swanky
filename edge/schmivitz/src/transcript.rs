//! Protocol transcript operations shared by the proof and VOLE implementations.

use rand::{CryptoRng, Rng};
use swanky_field_binary::F2;
use swanky_field_traits::FiniteRing;
use swanky_serialization::CanonicalSerialize;

use crate::parameters::{
    FLambda, FieldSize, Params, RepetitionParam, SecurityParam, SecurityParamBytes, SmallVoleSize,
};
use crate::vole::AsSecretBytes;
use crate::vole::commit_reconstruct::Corrections;
use crate::vole::consistency_check::HashConsistency;
use crate::vole::crypto_primitives::{Chall1, Com, H1, IV, Seed};
use hybrid_array::Array;
use hybrid_array::typenum::Unsigned;

/// The shared transcript for a Schmivitz proof and its VOLE operations.
///
/// Proof generation, verification, and VOLE operations manage this transcript
/// internally. Its underlying transcript is not exposed.
pub(crate) struct Transcript(swanky_merlin::Transcript);

const DOM_NAME: &[u8] = b"SCHMIVITZ";
const CONFIGURATION_LABEL: &[u8] = b"CONFIGURATION";
const SECURITY_PARAMETER_LABEL: &[u8] = b"lambda: security parameter";
const FIELD_SIZE_LABEL: &[u8] = b"p: field size";
const VOLE_SIZE_LABEL: &[u8] = b"r: VOLE size parameter";
const REPETITION_PARAMETER_LABEL: &[u8] = b"tau: repetition parameter";
const STATEMENT_SIGNATURE_LABEL: &[u8] = b"statement signature";
const VOLE_WITNESS_LABEL: &[u8] = b"vole witness";
const STATEMENT_HASH_LABEL: &[u8] = b"mu0";
const VOLE_COMMITMENT_LABEL: &[u8] = b"hcom";
const VOLE_CORRECTIONS_LABEL: &[u8] = b"corrections";
const VOLE_IV_LABEL: &[u8] = b"iv";
const VOLE_CHALLENGE_1_LABEL: &[u8] = b"chall1";
const VOLE_U_CONSISTENCY_LABEL: &[u8] = b"u_tilda";
const VOLE_V_CONSISTENCY_LABEL: &[u8] = b"h_V";
const WITNESS_COMMITMENT_LABEL: &[u8] = b"d: commitment to witness";
const WITNESS_CHALLENGE_LABEL: &[u8] = b"chi_i: witness challenge";
const DEGREE_0_COMMITMENT_LABEL: &[u8] = b"b~: degree 0 commitment";
const DEGREE_1_COMMITMENT_LABEL: &[u8] = b"a~: degree 1 commitment";
const HIGHER_DEGREE_COMMITMENT_LABEL: &[u8] = b"pi: higher degree commitment";
const ASSERT_ZERO_COMMITMENT_LABEL: &[u8] = b"assert_zero commitment";
const DECOMMITMENT_CHALLENGE_LABEL: &[u8] = b"decommitment challenge";

impl Transcript {
    pub(crate) fn new() -> Self {
        Transcript(swanky_merlin::Transcript::new(DOM_NAME))
    }

    /// Put all the known public values into the transcript!
    ///
    /// This doesn't incorporate any representation of the circuit itself.
    pub(crate) fn append_public_values<P: Params>(&mut self) {
        self.0
            .append_message(CONFIGURATION_LABEL, P::CONFIGURATION.as_bytes());
        self.0.append_message(
            SECURITY_PARAMETER_LABEL,
            &SecurityParam::<P>::USIZE.to_le_bytes(),
        );
        self.0
            .append_message(FIELD_SIZE_LABEL, &FieldSize::USIZE.to_le_bytes());
        self.0
            .append_message(VOLE_SIZE_LABEL, &SmallVoleSize::USIZE.to_le_bytes());
        self.0.append_message(
            REPETITION_PARAMETER_LABEL,
            &RepetitionParam::<P>::USIZE.to_le_bytes(),
        );
    }

    /// Derive the statement signature used to initialize the VOLE protocol.
    pub(crate) fn statement_signature<P: Params>(&mut self) -> Array<u8, SecurityParam<P>> {
        // FIXME(hamlinb): This uses SECURITY_PARAM bytes rather than bits.
        // Clarify the intended statement signature length.
        let mut signature = Array::default();
        self.0
            .challenge_bytes(STATEMENT_SIGNATURE_LABEL, &mut signature);
        signature
    }

    /// Derive private VOLE randomness from the current transcript, witness, and
    /// external RNG. Rekeying operates on a private fork, leaving the public
    /// transcript unchanged so the verifier can replay it without the witness.
    pub(crate) fn vole_seed_and_iv<P: Params>(
        &self,
        secret: &impl AsSecretBytes,
        external_rng: &mut impl CryptoRng,
    ) -> (Seed<P>, IV) {
        let mut rng = self
            .0
            .build_rng()
            .rekey_with_witness_bytes(VOLE_WITNESS_LABEL, &secret.as_bytes())
            .finalize(external_rng);
        let mut seed = Array::default();
        let mut iv = IV::default();
        rng.fill_bytes(&mut seed);
        rng.fill_bytes(&mut iv);
        (seed, iv)
    }

    /// Commit to the VOLE setup and derive the first FAEST challenge.
    pub(crate) fn vole_challenge_1<P: Params>(
        &mut self,
        statement_hash: &H1<P>,
        commitment: &Com<P>,
        corrections: &Corrections<P>,
        iv: &IV,
    ) -> Chall1<P> {
        self.0
            .append_message(STATEMENT_HASH_LABEL, statement_hash.as_ref());
        self.0.append_message(VOLE_COMMITMENT_LABEL, commitment);
        self.0
            .append_message(VOLE_CORRECTIONS_LABEL, &corrections.to_bytes());
        self.0.append_message(VOLE_IV_LABEL, iv);

        let mut challenge = Array::default();
        self.0
            .challenge_bytes(VOLE_CHALLENGE_1_LABEL, &mut challenge);
        challenge
    }

    /// Append the consistency values shared by VOLE creation and reconstruction.
    pub(crate) fn append_vole_consistency<P: Params>(
        &mut self,
        u_tilda: &HashConsistency<P>,
        h_v: &H1<P>,
    ) {
        self.0
            .append_message(VOLE_U_CONSISTENCY_LABEL, &u_tilda.as_bytes());
        self.0
            .append_message(VOLE_V_CONSISTENCY_LABEL, h_v.as_ref());
    }

    /// Adds the commitment to the witness to the transcript.
    pub(crate) fn append_witness_commitment(&mut self, witness_commitment: &[F2]) {
        let bytes = witness_commitment
            .iter()
            .flat_map(|f2| f2.to_bytes())
            .collect::<Vec<_>>();
        self.0
            .append_message(WITNESS_COMMITMENT_LABEL, bytes.as_slice());
    }

    /// Extracts a challenge for each polynomial and assert zero from the transcript.
    ///
    /// Use the transcript to extract a seed challenge and use exponentiation to
    /// derive a vector of random values.
    pub(crate) fn extract_challenge<P: Params>(&mut self) -> ChiGenerator<P> {
        // NOTE: We use a 16 byte challenge here regardless of the security parameter. This is
        // because [`FiniteField::from_random_bytes`] always takes 16 bytes of entropy. In the
        // 256-bit case, this is internally passed through a PRNG to get a full field element.
        let mut bytes = [0u8; 16];
        self.0.challenge_bytes(WITNESS_CHALLENGE_LABEL, &mut bytes);
        let seed = FLambda::<P>::from_uniform_bytes(&bytes);
        ChiGenerator::new(seed)
    }

    /// Adds the commitment to the aggregated polynomial coefficients to the transcript.
    pub(crate) fn append_polynomial_commitments<P: Params>(
        &mut self,
        degree_0_commitment: &FLambda<P>,
        degree_1_commitment: &FLambda<P>,
        assert_zero_commitment: &FLambda<P>,
    ) {
        self.0
            .append_message(DEGREE_0_COMMITMENT_LABEL, &degree_0_commitment.to_bytes());
        self.0
            .append_message(DEGREE_1_COMMITMENT_LABEL, &degree_1_commitment.to_bytes());
        self.0.append_message(
            ASSERT_ZERO_COMMITMENT_LABEL,
            &assert_zero_commitment.to_bytes(),
        );
    }

    /// Adds the masked higher-degree batch commitment to the transcript.
    pub(crate) fn append_higher_degree_commitment<P: Params>(
        &mut self,
        coefficients: &[FLambda<P>],
    ) {
        let bytes = coefficients
            .iter()
            .flat_map(|coefficient| coefficient.to_bytes())
            .collect::<Vec<_>>();
        self.0
            .append_message(HIGHER_DEGREE_COMMITMENT_LABEL, bytes.as_slice());
    }

    pub(crate) fn extract_decommitment_challenge<P: Params>(
        &mut self,
    ) -> Array<u8, SecurityParamBytes<P>> {
        let mut challenge = Array::default();
        self.0
            .challenge_bytes(DECOMMITMENT_CHALLENGE_LABEL, &mut challenge);
        challenge
    }
}

/// Derives successive powers of one Fiat–Shamir challenge, shared across constraint checks.
/// These weights are correlated; the independent-weight batching bound does not apply unchanged.
pub(crate) struct ChiGenerator<P: Params> {
    chi: FLambda<P>,
    power_of_chi: FLambda<P>,
}

impl<P: Params> ChiGenerator<P> {
    pub(crate) fn new(chi: FLambda<P>) -> Self {
        ChiGenerator {
            chi,
            power_of_chi: FLambda::<P>::ONE,
        }
    }

    pub(crate) fn next(&mut self) -> FLambda<P> {
        self.power_of_chi *= self.chi;
        self.power_of_chi
    }
}

#[cfg(test)]
mod tests {
    use super::Transcript;
    use crate::parameters::{Binary128Bit, Params};
    use hybrid_array::Array;
    use swanky_field_binary::F2;
    use swanky_field_traits::FiniteRing;

    #[test]
    fn vole_rng_binds_witness_and_transcript() {
        // Prove/verify tests can still pass if randomness derivation ignores the
        // witness or transcript, so check that this wrapper incorporates both.
        let mut transcript = Transcript::new();
        transcript.append_public_values::<Binary128Bit>();
        let secret = vec![F2::ONE, F2::ZERO];
        let derive_vole_seed_and_iv = |transcript: &Transcript, secret: &Vec<F2>| {
            let rng = &mut Binary128Bit::new_prng(&Array::from_fn(|_| 42));
            transcript.vole_seed_and_iv::<Binary128Bit>(secret, rng)
        };

        let baseline = derive_vole_seed_and_iv(&transcript, &secret);
        assert_ne!(
            baseline,
            derive_vole_seed_and_iv(&transcript, &vec![F2::ZERO, F2::ONE])
        );

        transcript.append_witness_commitment(&[F2::ONE]);
        assert_ne!(baseline, derive_vole_seed_and_iv(&transcript, &secret));
    }
}

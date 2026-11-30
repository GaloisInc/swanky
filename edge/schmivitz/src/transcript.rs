//! Protocol transcript operations shared by the proof and VOLE implementations.

use swanky_field::FiniteRing;
use swanky_field_binary::F2;
use swanky_serialization::CanonicalSerialize;
use swanky_sieve_ir_parser::WireId;

use crate::parameters::{
    FLambda, FieldSize, Params, RepetitionParam, SecurityParam, SecurityParamBytes, SmallVoleSize,
};
use crate::vole::commit_reconstruct::Corrections;
use crate::vole::consistency_check::HashConsistency;
use crate::vole::crypto_primitives::{Chall1, Chall2, Chall3, Com, H1, IV};
use hybrid_array::Array;
use hybrid_array::typenum::Unsigned;

/// The shared transcript for a Schmivitz proof and its VOLE operations.
///
/// Proof generation and verification manage this transcript internally. VOLE
/// implementations receive it through [`crate::vole::RandomVoleP`] and
/// [`crate::vole::RandomVoleV`]. Its underlying transcript is not exposed.
pub struct Transcript(merlin::Transcript);

const DOM_NAME: &[u8] = b"SCHMIVITZ";

impl Transcript {
    pub(crate) fn new() -> Self {
        Transcript(merlin::Transcript::new(DOM_NAME))
    }

    /// Put all the known public values into the transcript!
    ///
    /// This doesn't incorporate any representation of the circuit itself.
    pub(crate) fn append_public_values<P: Params>(&mut self) {
        self.0
            .append_message(b"CONFIGURATION", P::CONFIGURATION.as_bytes());
        self.0.append_message(
            b"lambda: security parameter",
            &SecurityParam::<P>::USIZE.to_le_bytes(),
        );
        self.0
            .append_message(b"p: field size", &FieldSize::USIZE.to_le_bytes());
        self.0.append_message(
            b"r: VOLE size parameter",
            &SmallVoleSize::USIZE.to_le_bytes(),
        );
        self.0.append_message(
            b"tau: repetition parameter",
            &RepetitionParam::<P>::USIZE.to_le_bytes(),
        );
    }

    /// Derive the statement signature used to initialize the VOLE protocol.
    pub(crate) fn statement_signature<P: Params>(&mut self) -> Array<u8, SecurityParam<P>> {
        // FIXME(hamlinb): This uses SECURITY_PARAM bytes rather than bits.
        // Clarify the intended statement signature length.
        let mut signature = Array::default();
        self.0
            .challenge_bytes(b"statement signature", &mut signature);
        signature
    }

    /// Commit to the VOLE setup and derive the first FAEST challenge.
    pub(crate) fn vole_challenge_1<P: Params>(
        &mut self,
        statement_hash: &H1<P>,
        commitment: &Com<P>,
        corrections: &Corrections<P>,
        iv: &IV,
    ) -> Chall1<P> {
        self.0.append_message(b"mu0", statement_hash.as_ref());
        self.0.append_message(b"hcom", commitment);
        self.0
            .append_message(b"corrections", &corrections.to_bytes());
        self.0.append_message(b"iv", iv);

        let mut challenge = Chall1::<P>::default();
        self.0.challenge_bytes(b"chall1", &mut challenge);
        challenge
    }

    /// Append the consistency values shared by VOLE creation and reconstruction.
    pub(crate) fn append_vole_consistency<P: Params>(
        &mut self,
        u_tilda: &HashConsistency<P>,
        h_v: &H1<P>,
    ) {
        self.0.append_message(b"u_tilda", &u_tilda.as_bytes());
        self.0.append_message(b"h_V", h_v.as_ref());
    }

    /// Derive the second FAEST challenge for the standalone VOLE tests.
    #[cfg(test)]
    pub(crate) fn vole_challenge_2<P: Params>(
        &mut self,
        chall1: &Chall1<P>,
        u_tilda: &HashConsistency<P>,
        h_v: &H1<P>,
        masked_witnesses: &[F2],
    ) -> Chall2<P> {
        self.0.append_message(b"chall1", chall1);
        self.0.append_message(b"u_tilda", &u_tilda.pack_to_bytes());
        self.0.append_message(b"h_v", h_v.as_ref());

        for chunk in masked_witnesses.chunks(8) {
            let mut byte = 0u8;
            for (i, &bit) in chunk.iter().enumerate() {
                if bit == F2::ONE {
                    byte |= 1 << i;
                }
            }
            self.0.append_message(b"bytes", &[byte]);
        }
        self.0.append_message(b"unknown", &[2u8]);

        let mut challenge = Chall2::<P>::default();
        self.0.challenge_bytes(b"chall2", &mut challenge);
        challenge
    }

    /// Derive the third FAEST challenge.
    #[allow(dead_code)]
    pub(crate) fn vole_challenge_3<P: Params>(
        &mut self,
        chall2: &Chall2<P>,
        a_tilde: &FLambda<P>,
        b_tilde: &FLambda<P>,
    ) -> Chall3<P> {
        self.0.append_message(b"chall2", chall2);
        self.0.append_message(b"atilde", &a_tilde.to_bytes());
        self.0.append_message(b"btilde", &b_tilde.to_bytes());

        let mut challenge = Chall3::<P>::default();
        self.0.challenge_bytes(b"chall3", &mut challenge);
        challenge
    }

    /// Bind the development-only VOLE implementation and derive its challenge.
    pub(crate) fn insecure_vole_challenge(&mut self, extended_witness_length: usize) -> [u8; 16] {
        self.0.append_message(
            b"VOLE type",
            format!("Creating {extended_witness_length} totally local & insecure VOLEs!!")
                .as_bytes(),
        );
        let mut challenge = [0; 16];
        self.0
            .challenge_bytes(b"insecure VOLE creation challenge", &mut challenge);
        challenge
    }

    /// Adds a public input from the public input stream to the transcript.
    ///
    /// At time of defining, we don't actually support public inputs. If we do add support, we
    /// should call this method for every public input as we traverse the circuit.
    /// This may require a new preprocessing pass for the verifier, in order to incorporate these
    /// before the initial witness commitment is generated.
    #[allow(unused)]
    pub(crate) fn append_public_input(&mut self, wid: WireId, public_input: &F2) {
        self.0
            .append_message(b"public input on wire id: wid", &wid.to_le_bytes());
        self.0
            .append_message(b"public input on wire id: value", &public_input.to_bytes());
    }

    /// Adds the commitment to the witness to the transcript.
    pub(crate) fn append_witness_commitment(&mut self, witness_commitment: &[F2]) {
        let bytes = witness_commitment
            .iter()
            .flat_map(|f2| f2.to_bytes())
            .collect::<Vec<_>>();
        self.0
            .append_message(b"d: commitment to witness", bytes.as_slice());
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
        self.0
            .challenge_bytes(b"chi_i: witness challenge", &mut bytes);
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
            .append_message(b"b~: degree 0 commitment", &degree_0_commitment.to_bytes());
        self.0
            .append_message(b"a~: degree 1 commitment", &degree_1_commitment.to_bytes());
        self.0.append_message(
            b"assert_zero commitment",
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
            .append_message(b"pi: higher degree commitment", bytes.as_slice());
    }

    pub(crate) fn extract_decommitment_challenge<P: Params>(
        &mut self,
    ) -> Array<u8, SecurityParamBytes<P>> {
        let mut challenge = Array::default();
        self.0
            .challenge_bytes(b"decommitment challenge", &mut challenge);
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

use super::crypto_primitives::Chall1;
use super::{AsSecretBytes, Chall3, RandomVoleP, RandomVoleV};
use crate::Transcript;
use crate::parameters::{FLambda, Params, RepetitionParam, SecurityParam};
use crate::vole::functionality::{PartialDecommitment, VoleProver, VoleVerifier};
use crate::vole::{MaskLength, SecurityParamBytes};
use hybrid_array::Array;
use hybrid_array::typenum::Unsigned;
use rand::CryptoRng;
use swanky_error::{ErrorKind, Result, bail};
use swanky_field_binary::{F2, F8b};

// This is a first attempt to connect the VOLE part to the circuit traverser.

impl<P: Params> RandomVoleP for VoleProver<P> {
    type Params = P;

    type Decommitment = PartialDecommitment<P>;

    type VoleChallenge = Chall1<P>;

    fn create<Secret: AsSecretBytes>(
        extended_witness_length: usize,
        transcript: &mut Transcript,
        secret: &Secret,
        _rng: &mut impl CryptoRng, // TODO: remove `rng` parameter from this interface since its unused.
    ) -> (Self, Self::VoleChallenge) {
        log::info!("NB VOLES {:?}", extended_witness_length);
        let statement_sig = transcript.statement_signature::<P>();

        let vole = VoleProver::create(&statement_sig, secret, extended_witness_length, transcript);
        let chall = vole.chall1.clone();

        // Part of line 13.
        transcript.append_vole_consistency(&vole.u_tilda, &vole.h_v);

        (vole, chall)
    }

    fn count(&self) -> usize {
        self.u.len()
    }

    fn extended_witness_length(&self) -> usize {
        self.count() - MaskLength::<P>::USIZE
    }

    fn witness_mask(&self) -> &[F2] {
        &self.u[0..self.extended_witness_length()]
    }

    fn aggregate_commitment_values(&self) -> Array<FLambda<P>, MaskLength<P>> {
        let ell = self.extended_witness_length();
        self.u[ell..ell + MaskLength::<P>::USIZE]
            .iter()
            .map(|f2| P::f2_embed(*f2))
            .collect::<Vec<_>>()
            .try_into()
            .unwrap()
    }

    fn aggregate_commitment_masks(&self) -> Array<FLambda<P>, MaskLength<P>> {
        let ell = self.extended_witness_length();
        self.v[ell..ell + MaskLength::<P>::USIZE]
            .to_vec()
            .try_into()
            .unwrap()
    }

    fn vole_mask(&self, i: usize) -> Result<FLambda<P>> {
        if i < self.extended_witness_length() {
            Ok(self.v[i])
        } else {
            bail!(
                ErrorKind::OtherError,
                "vole mask index out of range: should be in [0, {}), but got {}",
                self.extended_witness_length(),
                i
            );
        }
    }

    fn decommit(self, challenge: &Array<u8, SecurityParamBytes<P>>) -> Self::Decommitment {
        self.decommit(challenge)
    }
}

impl<P: Params> RandomVoleV for VoleVerifier<P> {
    type Params = P;

    type Decommitment = PartialDecommitment<P>;

    fn reconstruct(
        decom: &Self::Decommitment,
        chall3: &Chall3<P>,
        transcript: &mut Transcript,
    ) -> Self {
        let statement_sig = transcript.statement_signature::<P>();

        let verifier = VoleVerifier::create(&statement_sig, decom, chall3, transcript);
        assert_eq!(verifier.q.len(), verifier.l + SecurityParam::<P>::USIZE);

        transcript.append_vole_consistency(verifier.u_tilda(), verifier.h_v());

        verifier
    }

    fn extended_witness_length(&self) -> usize {
        // by definition, this should be the same as self.q.len() - COMMITMENT_COUNT
        self.l
    }

    fn verifier_key_array(&self) -> &Array<F8b, RepetitionParam<P>> {
        &self.delta
    }

    fn verifier_key(&self) -> FLambda<P> {
        P::f8_linear_bijection(&self.delta)
    }

    fn witness_voles(&self) -> &[Array<F8b, RepetitionParam<P>>] {
        let count = self.q.len();
        &self.q[0..count - SecurityParam::<P>::USIZE]
    }

    fn mask_voles(&self) -> Array<FLambda<P>, MaskLength<P>> {
        let count = self.q.len();
        self.q[count - SecurityParam::<P>::USIZE..]
            .iter()
            .map(P::f8_linear_bijection)
            .collect::<Vec<_>>()
            .try_into()
            .unwrap()
    }
}

#[cfg(test)]
mod tests {
    use crate::parameters::{Binary128Bit, Binary256Bit, Params};

    use crate::Transcript;
    use rand::rng;
    use swanky_field_binary::F2;

    use super::{VoleProver, VoleVerifier};
    use crate::vole::{MaskLength, RandomVoleP, RandomVoleV};
    use hybrid_array::typenum::Unsigned;

    fn everything_is_the_expected_size<P: Params>() {
        let rng = &mut rng();
        let transcript = &mut Transcript::new();
        let secret: Vec<F2> = Vec::new();

        let witness = 100;
        let (voles, _challenge) =
            <VoleProver<P> as RandomVoleP>::create(witness, transcript, &secret, rng);

        assert_eq!(voles.count(), witness + MaskLength::<P>::USIZE);
        assert_eq!(voles.witness_mask().len(), witness);
        // These will panic if there's a length problem:
        voles.aggregate_commitment_masks();
        voles.aggregate_commitment_values();

        for i in 0..voles.count() {
            if i < witness {
                assert!(voles.vole_mask(i).is_ok());
            } else {
                assert!(voles.vole_mask(i).is_err());
            }
        }

        let challenge = transcript.extract_decommitment_challenge::<P>();
        let decom = voles.decommit(&challenge);
        let verifier_transcript = &mut Transcript::new();
        let verifier = VoleVerifier::<P>::reconstruct(&decom, &challenge, verifier_transcript);

        assert_eq!(verifier.extended_witness_length(), witness);
        assert_eq!(verifier.witness_voles().len(), witness);
        // This will panic if there's a length problem:
        verifier.mask_voles();
        assert_eq!(
            challenge,
            verifier_transcript.extract_decommitment_challenge::<P>()
        );
    }

    macro_rules! make_tests {
        (mod $name:ident { params = $params:ty $(,)? }) => {
            mod $name {
                use super::*;
                #[test]
                fn everything_is_the_expected_size() {
                    super::everything_is_the_expected_size::<$params>();
                }
            }
        };
    }

    make_tests! { mod binary_128_bit { params = Binary128Bit } }
    make_tests! { mod binary_256_bit { params = Binary256Bit } }
}

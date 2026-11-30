use super::AsSecretBytes;
use super::crypto_primitives::Chall3;
use crate::Transcript;
use crate::parameters::{FLambda, MaskLength, Params, RepetitionParam, SecurityParam};
use crate::vole::functionality::{PartialDecommitment, VoleProver, VoleVerifier};
use hybrid_array::Array;
use hybrid_array::typenum::Unsigned;
use rand::CryptoRng;
use swanky_error::{ErrorKind, Result, bail};
use swanky_field_binary::{F2, F8b};

// VOLE operations used by proof generation and verification.

impl<P: Params> VoleProver<P> {
    /// Create witness and mask correlations for a proof, binding their consistency
    /// values to the transcript. The transcript must already contain the public
    /// statement context; the secret and external RNG derive the seed and IV.
    pub(crate) fn create_for_proof<Secret: AsSecretBytes>(
        extended_witness_length: usize,
        transcript: &mut Transcript,
        secret: &Secret,
        rng: &mut impl CryptoRng,
    ) -> Self {
        log::info!("NB VOLES {:?}", extended_witness_length);
        let statement_sig = transcript.statement_signature::<P>();

        let vole = VoleProver::create(
            &statement_sig,
            secret,
            extended_witness_length,
            transcript,
            rng,
        );

        // Part of line 13.
        transcript.append_vole_consistency(&vole.u_tilda, &vole.h_v);

        vole
    }

    /// Get the total number of VOLE correlations supported by this random VOLE instance.
    ///
    /// This should be $`\ell + r\tau`$, where $`\ell`$ is the `extended_witness_length` parameter
    /// passed to [`Self::create_for_proof()`];
    /// $`r`$ is the [`SmallVoleSize`](crate::parameters::SmallVoleSize); and $`\tau`$ is the [`RepetitionParam`].
    pub(crate) fn count(&self) -> usize {
        self.u.len()
    }

    /// Get the number of extended witness elements supported by this random VOLE instance.
    pub(crate) fn extended_witness_length(&self) -> usize {
        self.count() - MaskLength::<P>::USIZE
    }

    /// Get the mask for the witness; this is $`\bf u_{[1..\ell]}`$ in the paper, where
    /// $`\ell`$ is the value returned by [`Self::extended_witness_length()`].
    ///
    /// In the paper, this is used in Figure 7, Round 1, step 1.
    ///
    /// Important: the values returned from this method must not overlap with those returned by
    /// [`Self::aggregate_commitment_values()`].
    pub(crate) fn witness_mask(&self) -> &[F2] {
        &self.u[0..self.extended_witness_length()]
    }

    /// Gets the VOLE values ($`u_i \text{ for } i \in [\ell + 1..\ell + r\tau]`$ in the paper),
    /// embedded into [`FLambda`] from [`F2`].
    ///
    /// In the paper, this is defined in Figure 7, Round 1, step 2 and used in Round 3, step 2.
    /// These are combined into a mask for the aggregated commitment $`\tilde a`$.
    ///
    /// Important: the values returned from this method must not overlap with those returned by
    /// [`Self::witness_mask()`].
    pub(crate) fn aggregate_commitment_values(&self) -> Array<FLambda<P>, MaskLength<P>> {
        let ell = self.extended_witness_length();
        self.u[ell..ell + MaskLength::<P>::USIZE]
            .iter()
            .map(|f2| P::f2_embed(*f2))
            .collect::<Vec<_>>()
            .try_into()
            .unwrap()
    }

    /// Gets the VOLE masks ($`v_i \text{ for } i \in [\ell + 1..\ell + r\tau]`$ in the paper),
    /// lifted into [`FLambda`] from vectors of [`F8b`].
    ///
    /// In the paper, this is defined in Figure 7, Round 1, step 2 and used in Round 3, step 2.
    /// These are combined into a mask for the aggregated commitment $`\tilde b`$.
    ///
    /// Important: the values returned from this method must not overlap with those returned by
    /// [`Self::witness_mask()`].
    pub(crate) fn aggregate_commitment_masks(&self) -> Array<FLambda<P>, MaskLength<P>> {
        let ell = self.extended_witness_length();
        self.v[ell..ell + MaskLength::<P>::USIZE]
            .to_vec()
            .try_into()
            .unwrap()
    }

    /// Get the `i`th component of the VOLE mask (`v` in the paper), lifted into [`FLambda`] from
    /// a [$`\tau`$](crate::parameters::RepetitionParam)-length vector in [`F8b`].
    ///
    /// In the paper, this is defined in Figure 7, Round 1, step 3 and used in Round 3, steps 1
    /// and 2.
    ///
    /// The index `i` must be in the range $`[0, \ell)`$, where $`\ell`$ is the
    /// value returned by [`Self::extended_witness_length()`].
    pub(crate) fn vole_mask(&self, i: usize) -> Result<FLambda<P>> {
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
}

impl<P: Params> VoleVerifier<P> {
    /// Reconstruct the VOLE material from a decommitment in a proof.
    ///
    /// In the ideal functionality, this corresponds to the `get` function.
    /// In practice, this "expands" the decommitment information, performs
    /// any checks, corrections, challenge evaluations, and any other details
    /// that need to happen before the VOLE key ∆ and the VOLE value tags `Q`
    /// are computed.
    pub(crate) fn reconstruct(
        decom: &PartialDecommitment<P>,
        chall3: &Chall3<P>,
        transcript: &mut Transcript,
    ) -> Self {
        let statement_sig = transcript.statement_signature::<P>();

        let verifier = VoleVerifier::create(&statement_sig, decom, chall3, transcript);
        assert_eq!(verifier.q.len(), verifier.l + SecurityParam::<P>::USIZE);

        transcript.append_vole_consistency(verifier.u_tilda(), verifier.h_v());

        verifier
    }

    /// Get the length of the extended witness.
    pub(crate) fn extended_witness_length(&self) -> usize {
        // by definition, this should be the same as self.q.len() - COMMITMENT_COUNT
        self.l
    }

    /// Get the verifier key array $`\mathbf \Delta`$.
    pub(crate) fn verifier_key_array(&self) -> &Array<F8b, RepetitionParam<P>> {
        &self.delta
    }

    /// Get the lifted verifier key $`\Delta`$.
    pub(crate) fn verifier_key(&self) -> FLambda<P> {
        P::f8_linear_bijection(&self.delta)
    }

    /// Get the value tags corresponding to the witness $`\mathbf Q_{[0..\ell)}`$,
    /// where $`\ell`$ is the [`Self::extended_witness_length`].
    pub(crate) fn witness_voles(&self) -> &[Array<F8b, RepetitionParam<P>>] {
        let count = self.q.len();
        &self.q[0..count - SecurityParam::<P>::USIZE]
    }

    /// Get the value tags corresponding to the mask
    /// $`\mathbf Q_{[\ell..\ell + \lambda)}`$, where $`\ell`$ is the
    /// [`Self::extended_witness_length`] and $`\lambda`$ is the security
    /// parameter (and equal to [`RepetitionParam`]` * `[`SmallVoleSize`](crate::parameters::SmallVoleSize)).
    pub(crate) fn mask_voles(&self) -> Array<FLambda<P>, MaskLength<P>> {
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
    use crate::parameters::MaskLength;
    use hybrid_array::typenum::Unsigned;

    fn everything_is_the_expected_size<P: Params>() {
        let transcript = &mut Transcript::new();
        let secret: Vec<F2> = Vec::new();

        let witness = 100;
        let voles = VoleProver::<P>::create_for_proof(witness, transcript, &secret, &mut rng());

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

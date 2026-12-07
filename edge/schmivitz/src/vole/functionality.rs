//! Implementation of the core VOLE protocol.
//!
//! The implementation is based on v1.1 of the FAEST spec[^1].
//!
//! [^1]: <https://faest.info/faest-spec-v1.1.pdf>
#![allow(clippy::needless_range_loop)]
use std::time::Instant;

use crate::Transcript;
use crate::parameters::{
    FLambda, MaskLength, Params, RepetitionParam, SecurityParam, SecurityParamPadded,
};
use crate::vole::AsSecretBytes;
use crate::vole::DecommitmentSerde;
use crate::vole::all_but_one_vc::{Decom, Pdecom};
use crate::vole::commit_reconstruct::{
    Corrections, VoleCommitment, apply_corrections_to_q, compute_secret_key, l_hat, recompose_d,
    vole_open, vole_reconstruct,
};
use crate::vole::consistency_check::{HashConsistency, VoleHasher};
use crate::vole::crypto_primitives::{Chall3, H1, IV};
use hybrid_array::Array;
use hybrid_array::typenum::Unsigned;
use rand::CryptoRng;
use rayon::prelude::*;
use swanky_error::{ErrorKind, Result, bail};
use swanky_field_binary::{F2, F8b};
use swanky_field_traits::FiniteRing;

fn bits_to_u8_many(bits: &[F2]) -> Vec<u8> {
    let mut idx = 0;
    let mut b = 0u8;
    let mut out = vec![];

    for bit in bits.iter() {
        b |= (if *bit == F2::ZERO { 0 } else { 1 }) << idx;
        if idx == 7 {
            idx = 0;
            out.push(b);
            b = 0u8; // reset
        } else {
            idx += 1;
        }
    }
    if idx != 0 {
        out.push(b);
    }
    out
}

/// Structure of vole created by the functionality on the prover side.
#[derive(Clone)]
pub struct VoleProver<P: Params> {
    /// Initialization vector.
    iv: IV,
    /// Decommitment for the VOLE commitment.
    decom: Array<Decom<P>, RepetitionParam<P>>,
    /// VOLE corrections.
    corrections: Corrections<P>,
    /// VOLE `u` values.
    pub(crate) u: Vec<F2>,
    /// VOLE `v` values.
    pub(crate) v: Vec<FLambda<P>>,
    /// Consistency hash of `u`.
    pub(crate) u_tilda: HashConsistency<P>,
    /// Hash of the consistency hash of `V`.
    pub(crate) h_v: H1<P>,
    /// Length of the extended witness. Corresponds to `ℓ` in the paper.
    extended_witness_len: usize,
}

impl<P: Params> VoleProver<P> {
    /// Create witness and mask correlations for a proof, binding their consistency
    /// values to the transcript. The transcript must already contain the public
    /// statement context; the secret and external RNG derive the seed and IV.
    pub(crate) fn create<Secret: AsSecretBytes>(
        extended_witness_len: usize,
        transcript: &mut Transcript,
        secret: &Secret,
        rng: &mut impl CryptoRng,
    ) -> Self {
        log::info!("NB VOLES {:?}", extended_witness_len);
        let statement_sig = transcript.statement_signature::<P>();

        // Line 2: Hash the statement signature.
        //
        // The output corresponds to `μ` in the spec.
        let hash_of_stmt = H1::hash(&statement_sig);

        // Derive the seed and IV from a private transcript fork, the witness,
        // and fresh external randomness.
        let (seed, iv) = transcript.vole_seed_and_iv::<P>(secret, rng);

        // Line 5: Commit to the VOLEs.
        let t = Instant::now();
        let VoleCommitment {
            h_com,
            decom,
            corrections,
            u,
            v,
        } = VoleCommitment::create(seed, iv, l_hat::<P>(extended_witness_len));
        log::info!("vole_commit running time: {:?}", t.elapsed());

        // Line 6: Compute first challenge.
        let t = Instant::now();
        let chall1 = transcript.vole_challenge_1(&hash_of_stmt, &h_com, &corrections, &iv);
        log::info!("compute_chall_1 running time: {:?}", t.elapsed());

        let t = Instant::now();
        let hasher = VoleHasher::from_seed(chall1, extended_witness_len);
        log::info!("VoleHasher::from_seed running time: {:?}", t.elapsed());

        // Line 8: Hash `u` --> `u~`.
        let t = Instant::now();
        let u_tilda = hasher.hash(&u);
        log::info!("vole_hash(u) running time: {:?}", t.elapsed());

        // Line 9: Hash `V` column-wise --> `V~`.
        let t = Instant::now();
        let v_tilda = hasher.hash_matrix(&v).iter().flatten().collect::<Vec<_>>();
        assert_eq!(
            v_tilda.len(),
            SecurityParamPadded::<P>::USIZE * SecurityParam::<P>::USIZE
        );
        log::info!("vole_hash(V) running time: {:?}", t.elapsed());

        // Line 10: Hash `V~` in column-major order.
        let h_v = H1::hash(&bits_to_u8_many(&v_tilda));

        // Line 15: Truncate `u`.
        let mut u_mut = u;
        u_mut.truncate(extended_witness_len + SecurityParam::<P>::USIZE);

        // Line 16 and FAEST.AES.AESProve Line 2.
        let t = std::time::Instant::now();
        // NOTE: using `into_par_iter` from rayon here brings a 10x perf improvement on this part.
        let v_lifted = v
            .into_par_iter()
            .take(extended_witness_len + SecurityParam::<P>::USIZE)
            .map(|vi| P::f8_linear_bijection(&vi))
            .collect();
        log::info!("v_lifted running time: {:?}", t.elapsed());

        let vole = Self {
            iv,
            decom,
            corrections,
            u: u_mut,
            v: v_lifted,
            u_tilda,
            h_v,
            extended_witness_len,
        };

        // Part of line 13.
        transcript.append_vole_consistency(&vole.u_tilda, &vole.h_v);

        vole
    }

    /// Compute a partial decommitment to this set of random VOLEs.
    ///
    /// This method simulates the verifier revealing their choice bits and receiving the
    /// decommitments to the VOLEs. This consumes the VOLEs because
    /// it would be insecure for the prover to make any further computations based on the random
    /// VOLEs after the verifier "reveals" their choice bits.
    ///
    /// In the paper, this is implicit in Figure 7, Verification, step 1. However, the paper is
    /// written interactively; in this implementation, this will be called by the prover and the
    /// output incorporated into the proof.
    ///
    /// The challenge must incorporate all public information, including the degree 0 and 1
    /// commitments and all previous challenges.
    pub(crate) fn decommit(self, chall3: &Chall3<P>) -> PartialDecommitment<P> {
        let t = std::time::Instant::now();
        let pdecom = vole_open(chall3, &self.decom);
        log::info!("vole_open running time: {:?}", t.elapsed());

        PartialDecommitment {
            pdecom,
            corrections: self.corrections,
            iv: self.iv,
            u_tilda: self.u_tilda,
            extended_witness_len: self.extended_witness_len,
        }
    }

    /// Get the total number of VOLE correlations supported by this random VOLE instance.
    ///
    /// This should be $`\ell + r\tau`$, where $`\ell`$ is the `extended_witness_length` parameter
    /// passed to [`Self::create()`];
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

/// Partial decommitment produced by the prover.
#[derive(Clone, Debug)]
pub struct PartialDecommitment<P: Params> {
    pdecom: Array<Pdecom<P>, RepetitionParam<P>>,
    corrections: Corrections<P>,
    iv: IV,
    /// VOLE hash of `u`.
    u_tilda: HashConsistency<P>,
    /// Length of the extended witness. `ℓ` in the paper.
    extended_witness_len: usize,
}

impl<P: Params> DecommitmentSerde for PartialDecommitment<P> {
    fn proof_size_estimate(&self) -> usize {
        let size_com = (SecurityParam::<P>::USIZE * 2) / 8;
        let size_key = SecurityParam::<P>::USIZE / 8;
        let pdecom_bytes =
            RepetitionParam::<P>::USIZE * (self.pdecom[2].0.len() * size_key + size_com);

        let corrections_bytes = (self.corrections.length() / 8) * (RepetitionParam::<P>::USIZE - 1);

        let iv_bytes = 16;
        // FIXME(hamlinb): Should this be (SECURITY_PARAM + B) / 8?
        let u_tilda_bytes = SecurityParamPadded::<P>::USIZE / 8;

        pdecom_bytes + corrections_bytes + iv_bytes + u_tilda_bytes
    }
}

/// Structure of VOLE created by the functionality on the verifier side.
#[derive(Clone)]
pub struct VoleVerifier<P: Params> {
    /// correlations on verifier side. This should have length `l + SecurityParam`.
    pub(crate) q: Vec<Array<F8b, RepetitionParam<P>>>,
    /// Consistency check.
    u_tilda: HashConsistency<P>,
    /// Consistency check. TODO: update challenge appropriately!!
    h_v: H1<P>,
    /// secret key
    pub(crate) delta: Array<F8b, RepetitionParam<P>>,
    /// Size of extended witness. `ell` in the paper.
    pub(crate) l: usize,
}

impl<P: Params> VoleVerifier<P> {
    /// Reconstruct the VOLE material from a decommitment in a proof.
    ///
    /// In the ideal functionality, this corresponds to the `get` function.
    /// In practice, this "expands" the decommitment information, performs
    /// any checks, corrections, challenge evaluations, and any other details
    /// that need to happen before the VOLE key ∆ and the VOLE value tags `Q`
    /// are computed.
    #[inline(never)]
    pub(crate) fn reconstruct(
        decommitment_prover: &PartialDecommitment<P>,
        chall3: &Chall3<P>,
        transcript: &mut Transcript,
    ) -> Self {
        let statement_sig = transcript.statement_signature::<P>();

        // line 1
        let PartialDecommitment {
            corrections,
            u_tilda,
            pdecom,
            iv,
            extended_witness_len,
        } = decommitment_prover;

        // line 2
        let mu: H1<P> = H1::hash(&statement_sig);

        // lines 3-4
        let t = std::time::Instant::now();
        let (h, q) = vole_reconstruct::<P>(chall3, pdecom, *iv, l_hat::<P>(*extended_witness_len));
        log::info!("vole_reconstruct running time: {:?}", t.elapsed());

        // line 5
        let chall1 = transcript.vole_challenge_1(&mu, &h, corrections, iv);

        // lines 6-14
        let t = std::time::Instant::now();
        let q_f8arrs =
            apply_corrections_to_q(q, chall3, corrections, l_hat::<P>(*extended_witness_len));
        log::info!("apply_corrections_to_q running time: {:?}", t.elapsed());

        // line 15
        // hash column-wise Q\tilda + D\tilda
        let t = std::time::Instant::now();
        let hasher = VoleHasher::<P>::from_seed(chall1, *extended_witness_len);
        let q_tilda = hasher
            .hash_matrix(&q_f8arrs)
            .iter()
            .flatten()
            .collect::<Vec<_>>();
        assert_eq!(
            q_tilda.len(),
            SecurityParamPadded::<P>::USIZE * SecurityParam::<P>::USIZE
        );

        log::info!("vole_hash(Q) running time: {:?}", t.elapsed());

        // line 11
        let t = std::time::Instant::now();
        let big_d = recompose_d(chall3, u_tilda);
        log::info!("recompose_d running time: {:?}", t.elapsed());

        // line 16
        let t = std::time::Instant::now();
        let q_xor_d: Vec<F2> = q_tilda
            .iter()
            .zip(big_d.iter())
            .map(|(a, b)| *a + *b)
            .collect();
        log::info!("Q + D running time: {:?}", t.elapsed());

        let h_v = H1::hash(&bits_to_u8_many(&q_xor_d));

        // compute the secret key (AESVerify, line 1)
        let delta = compute_secret_key::<P>(chall3);

        // Truncate the qs (part of line 19)
        let mut q = q_f8arrs;
        q.truncate(extended_witness_len + SecurityParam::<P>::USIZE);

        let verifier = Self {
            q,
            u_tilda: u_tilda.clone(),
            h_v,
            delta,
            l: *extended_witness_len,
        };
        assert_eq!(verifier.q.len(), verifier.l + SecurityParam::<P>::USIZE);

        transcript.append_vole_consistency(&verifier.u_tilda, &verifier.h_v);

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
mod test {
    use crate::parameters::{Binary128Bit, Binary256Bit, Params};

    use std::iter::repeat_with;

    use super::{VoleProver, VoleVerifier};
    use crate::Transcript;
    use crate::parameters::{FLambda, MaskLength, SecurityParam, SecurityParamBytes};
    use hybrid_array::{Array, typenum::Unsigned};
    use rand::{Rng, rng};
    use swanky_field_binary::{F2, F8b};
    use swanky_field_traits::FiniteRing;
    use swanky_serialization::CanonicalSerialize;

    fn vole_round_trip_preserves_correlations<P: Params>() {
        let rng = &mut P::new_prng(&Array::from_fn(|_| 42));
        let witness_length = 100;
        let secret = repeat_with(|| F2::random(rng))
            .take(witness_length)
            .collect::<Vec<_>>();

        let prover = VoleProver::<P>::create(witness_length, &mut Transcript::new(), &secret, rng);
        let u = prover.u.clone();
        let v = prover.v.clone();
        let h_v = prover.h_v.clone();

        // This component test supplies the opening challenge directly. Full proof tests
        // cover deriving it from the protocol transcript.
        let mut challenge = Array::default();
        rng.fill_bytes(&mut challenge);
        let decommitment = prover.decommit(&challenge);
        let verifier = VoleVerifier::reconstruct(&decommitment, &challenge, &mut Transcript::new());

        let count = witness_length + SecurityParam::<P>::USIZE;
        assert_eq!(u.len(), count);
        assert_eq!(v.len(), count);
        assert_eq!(verifier.q.len(), count);
        assert_eq!(verifier.l, witness_length);

        let delta = P::f8_linear_bijection(&verifier.delta);
        // Include the trailing mask correlations as well as the witness correlations.
        for i in 0..count {
            let q = P::f8_linear_bijection(&verifier.q[i]);
            assert_eq!(v[i] + P::f2_scale(u[i], delta), q, "correlation {i}");
        }
        assert_eq!(h_v.as_ref(), verifier.h_v.as_ref());
    }

    fn everything_is_the_expected_size<P: Params>() {
        let transcript = &mut Transcript::new();
        let secret: Vec<F2> = Vec::new();

        let witness = 100;
        let voles = VoleProver::<P>::create(witness, transcript, &secret, &mut rng());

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
        let verifier = VoleVerifier::reconstruct(&decom, &challenge, verifier_transcript);

        assert_eq!(verifier.extended_witness_length(), witness);
        assert_eq!(verifier.witness_voles().len(), witness);
        // This will panic if there's a length problem:
        verifier.mask_voles();
        assert_eq!(
            challenge,
            verifier_transcript.extract_decommitment_challenge::<P>()
        );
    }

    fn test_form<P: Params>() {
        let v: Array<_, SecurityParamBytes<P>> = Array::from_fn(|_| 27u8);
        let t: FLambda<P> = FLambda::<P>::from_bytes(&v).unwrap();
        assert_eq!(t.to_bytes()[0], 27u8);
        assert_eq!(t.to_bytes()[1], 27u8);

        let v = 43u8;
        let v_f8b: F8b = F8b::from_bytes(&[v].into()).unwrap();
        let v_back: u8 = v_f8b.to_bytes()[0];
        assert_eq!(v_back, 43u8);
    }

    macro_rules! make_tests {
        (mod $name:ident { params = $params:ty $(,)? }) => {
            mod $name {
                use super::*;
                #[test]
                fn vole_round_trip_preserves_correlations() {
                    super::vole_round_trip_preserves_correlations::<$params>();
                }
                #[test]
                fn everything_is_the_expected_size() {
                    super::everything_is_the_expected_size::<$params>();
                }
                #[test]
                fn test_form() {
                    super::test_form::<$params>();
                }
            }
        };
    }

    make_tests! { mod binary_128_bit { params = Binary128Bit } }
    make_tests! { mod binary_256_bit { params = Binary256Bit } }
}

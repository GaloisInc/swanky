//! Implementation of the core VOLE protocol.
//!
//! The implementation is based on v1.1 of the FAEST spec[^1].
//!
//! [^1]: <https://faest.info/faest-spec-v1.1.pdf>
#![allow(clippy::needless_range_loop)]
use std::time::Instant;

use crate::Transcript;
use crate::parameters::{
    FLambda, Params, RepetitionParam, SecurityParam, SecurityParamBytes, SecurityParamPadded, Xof,
};
use crate::vole::AsSecretBytes;
use crate::vole::DecommitmentSerde;
use crate::vole::all_but_one_vc::{Decom, Pdecom};
use crate::vole::commit_reconstruct::{
    Corrections, VoleCommitment, apply_corrections_to_q, compute_secret_key, l_hat, recompose_d,
    vole_open, vole_reconstruct,
};
use crate::vole::consistency_check::{HashConsistency, VoleHasher};
use crate::vole::crypto_primitives::{Chall3, H1, H3, IV, Seed};
use hybrid_array::Array;
use hybrid_array::typenum::Unsigned;
use rayon::prelude::*;
use sha3::digest::Update;
use swanky_field::FiniteRing;
use swanky_field_binary::{F2, F8b};

/// Compute a seed and initialization vection from secret key and hash of
/// statement to prove.
///
/// NOTE: `mu` is coming from the FAEST spec but expected to change when doing
/// more general circuits/polynomials. It's supposed to be a representation
/// of the public components of the computation.
pub(crate) fn compute_seed_iv<P: Params, Secret: AsSecretBytes>(
    secret: &Secret,
    mu: &H1<P>,
) -> (Seed<P>, IV) {
    let mut hasher = Xof::<P>::default();

    hasher.update(secret.as_bytes().as_ref());
    hasher.update(mu.as_ref());
    let r_iv: H3<P> = H3::from_xof(hasher);

    // Split hash digest into `r` and `iv`. These unwraps are safe because the
    // lengths are fixed.
    let (r_slice, iv_slice) = r_iv.as_ref().split_at(SecurityParamBytes::<P>::USIZE);
    let r = r_slice.try_into().unwrap();
    let iv = iv_slice.try_into().unwrap();
    (r, iv)
}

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
    /// Create VOLEs given a statement signature.
    ///
    /// Adapted from parts of `FAEST.sign`, Figure 8.2 from the FAEST spec.
    pub(crate) fn create<Secret: AsSecretBytes>(
        statement_sig: &[u8],
        // Corresponds to `sk` in the spec.
        secret: &Secret,
        // Corresponds to `ℓ` in the spec.
        extended_witness_len: usize,
        transcript: &mut Transcript,
    ) -> Self {
        // Line 2: Hash the statement signature.
        //
        // The output corresponds to `μ` in the spec.
        let hash_of_stmt = H1::hash(statement_sig);

        // Line 3: Compute the seed and IV from the secret and the hash of the
        // statement.
        let (seed, iv) = compute_seed_iv(secret, &hash_of_stmt);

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
        let hasher = VoleHasher::<P>::from_seed(chall1, extended_witness_len);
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

        Self {
            iv,
            decom,
            corrections,
            u: u_mut,
            v: v_lifted,
            u_tilda,
            h_v,
            extended_witness_len,
        }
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
    /// Create VOLEs given a statement signature and a proof, on the verifier side.
    ///
    /// Adapted from parts of FAEST.verify from Fig. 8.2
    #[inline(never)]
    pub(crate) fn create(
        statement_sig: &[u8],
        decommitment_prover: &PartialDecommitment<P>,
        chall3: &Chall3<P>,
        transcript: &mut Transcript,
    ) -> Self {
        // line 1
        let PartialDecommitment {
            corrections,
            u_tilda,
            pdecom,
            iv,
            extended_witness_len,
        } = decommitment_prover;

        // line 2
        let mu: H1<P> = H1::hash(statement_sig);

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

        Self {
            q,
            u_tilda: u_tilda.clone(),
            h_v,
            delta,
            l: *extended_witness_len,
        }
    }

    pub(crate) fn u_tilda(&self) -> &HashConsistency<P> {
        &self.u_tilda
    }
    pub(crate) fn h_v(&self) -> &H1<P> {
        &self.h_v
    }
}

#[cfg(test)]
mod test {
    use crate::parameters::{Binary128Bit, Binary256Bit, Params};

    use std::iter::repeat_with;

    use super::{VoleProver, VoleVerifier};
    use crate::Transcript;
    use crate::parameters::{FLambda, SecurityParam, SecurityParamBytes};
    use crate::vole::crypto_primitives::Chall3;
    use hybrid_array::{Array, typenum::Unsigned};
    use rand::Rng;
    use swanky_field::FiniteRing;
    use swanky_field_binary::{F2, F8b};
    use swanky_serialization::CanonicalSerialize;

    fn vole_round_trip_preserves_correlations<P: Params>() {
        let rng = &mut P::new_prng(&Array::from_fn(|_| 42));
        let witness_length = 100;
        let statement_sig = [1u8];
        let secret = repeat_with(|| F2::random(rng))
            .take(witness_length)
            .collect::<Vec<_>>();

        let prover = VoleProver::<P>::create(
            &statement_sig,
            &secret,
            witness_length,
            &mut Transcript::new(),
        );
        let u = prover.u.clone();
        let v = prover.v.clone();
        let h_v = prover.h_v.clone();

        // This component test supplies the opening challenge directly. Full proof tests
        // cover deriving it from the protocol transcript.
        let mut challenge = Chall3::<P>::default();
        rng.fill_bytes(&mut challenge);
        let decommitment = prover.decommit(&challenge);
        let verifier = VoleVerifier::<P>::create(
            &statement_sig,
            &decommitment,
            &challenge,
            &mut Transcript::new(),
        );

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
                fn test_form() {
                    super::test_form::<$params>();
                }
            }
        };
    }

    make_tests! { mod binary_128_bit { params = Binary128Bit } }
    make_tests! { mod binary_256_bit { params = Binary256Bit } }
}

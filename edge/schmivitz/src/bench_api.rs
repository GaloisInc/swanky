//! Thin public wrappers around the crate-private BAVC functions so that
//! Criterion benches (compiled as a separate crate) can call them.
//! Only compiled with `--features bench`; not part of the real public API.
#![allow(dead_code)]

use std::hint::black_box;

use crate::vole::all_but_one_vc::{commit as vc_commit, Decom, Pdecom};
use crate::vole::crypto_primitives::{Seed, H1};
use crate::vole_prime::all_but_one_vc::{open as vc_open, reconstruct as vc_reconstruct};

/// Tree root key (same layout as the crate's `Key`, `SECURITY_PARAM / 8` bytes).
pub type Key = [u8; crate::parameters::SECURITY_PARAM / 8];
/// Initialisation vector (same layout as the crate's `IV`).
pub type IV = [u8; 16];

/// Opaque prover state after `commit` (holds the decommitment).
pub struct Committed {
    decom: Decom,
}

/// Opaque partial decommitment produced by `open`.
#[derive(Clone)]
pub struct Opened {
    pdecom: Pdecom,
}

/// Opaque verifier output of `reconstruct`.
pub struct Reconstructed {
    h: H1,
    seeds: Vec<Seed>,
}

/// Wraps `vole::all_but_one_vc::commit`.
pub fn commit(r: Key, iv: IV, depth: usize) -> Committed {
    let (h, decom, seeds) = vc_commit(r, iv, depth);
    // Keep the hash and seeds "used" so nothing gets optimised away.
    black_box((h, seeds));
    Committed { decom }
}

/// Wraps `vole_prime::all_but_one_vc::open`.
pub fn open(c: &Committed, chall_bytes: Vec<u8>, depth: usize) -> Opened {
    Opened {
        pdecom: vc_open(&c.decom, chall_bytes, depth),
    }
}

/// Wraps `vole_prime::all_but_one_vc::reconstruct`.
pub fn reconstruct(o: Opened, chall_bytes: Vec<u8>, iv: IV, depth: usize) -> Reconstructed {
    let (h, seeds) = vc_reconstruct(o.pdecom, chall_bytes, iv, depth);
    Reconstructed { h, seeds }
}

// ---------------------------------------------------------------------------
// vole_prime::commit_reconstruct
// ---------------------------------------------------------------------------

use swanky_field::PrimeFiniteField;
use swanky_field_fft::FieldForFFT;

use crate::parameters::{D0, D1, KC, NC, T0, TAU};
use crate::vole::all_but_one_vc::h1_on_coms;
use crate::vole::crypto_primitives::Com;
use crate::vole_prime::commit_reconstruct::{
    get_prime_ell_hat_len, vole_commit as vc_vole_commit, vole_open as vc_vole_open,
    vole_verify as vc_vole_verify,
};

/// Opaque prover state after `vole_commit` (the commitment and all τ decommitments).
#[derive(Clone)]
pub struct VoleCommitted {
    com: Com,
    decom: Vec<Decom>,
}

/// Opaque output of `vole_open`: one partial decommitment per tree.
#[derive(Clone)]
pub struct VoleOpened {
    pdecom: Vec<Pdecom>,
}

/// Opaque partial decommitment of a single tree.
#[derive(Clone)]
pub struct TreeOpening(Pdecom);

/// Opaque verifier output of `vole_verify` for a single tree.
pub struct VoleVerified {
    h: H1,
    seeds: Vec<Seed>,
}

impl VoleOpened {
    /// Splits the opening into per-tree openings, in tree order.
    pub fn into_trees(self) -> Vec<TreeOpening> {
        self.pdecom.into_iter().map(TreeOpening).collect()
    }
}

/// ℓ̂ for a witness of length ℓ (wraps `get_prime_ell_hat_len`).
pub fn prime_ell_hat_len(ell: usize) -> usize {
    get_prime_ell_hat_len(ell)
}

/// Wraps `vole_prime::commit_reconstruct::vole_commit` with the crate's fixed parameters.
pub fn vole_commit<Fp: PrimeFiniteField + FieldForFFT<2>>(
    r: Key,
    iv: IV,
    ell_hat: usize,
) -> VoleCommitted {
    let c = vc_vole_commit::<Fp>(r, iv, ell_hat, TAU, NC, KC, D0, D1);
    // Keep the VOLE outputs "used" so nothing gets optimised away.
    black_box((c.U1, c.P, c.V, c.C));
    VoleCommitted {
        com: c.com,
        decom: c.decom,
    }
}

/// Wraps `vole_prime::commit_reconstruct::vole_open` with the crate's fixed parameters.
pub fn vole_open<Fp: PrimeFiniteField>(c: VoleCommitted, chall: Vec<Fp>) -> VoleOpened {
    VoleOpened {
        pdecom: vc_vole_open(chall, c.decom, TAU, T0, D0, D1),
    }
}

/// Wraps `vole_prime::commit_reconstruct::vole_verify` for tree `tree_idx`
/// (the tree depth is derived from `T0`, `D0` and `D1`).
pub fn vole_verify<Fp: PrimeFiniteField>(
    tree: TreeOpening,
    delta: Vec<Fp>,
    iv: IV,
    tree_idx: usize,
) -> VoleVerified {
    let depth = if tree_idx < T0 { D0 } else { D1 };
    let (h, seeds) = vc_vole_verify(tree.0, delta, iv, depth, tree_idx);
    VoleVerified { h, seeds }
}

/// Runs commit → open → verify on all trees and checks the reconstructed
/// commitment matches, as in the unit test. Used by the bench as a sanity check.
pub fn vole_roundtrip_ok<Fp: PrimeFiniteField + FieldForFFT<2>>(
    r: Key,
    iv: IV,
    ell_hat: usize,
    chall: Vec<Fp>,
) -> bool {
    let c = vc_vole_commit::<Fp>(r, iv, ell_hat, TAU, NC, KC, D0, D1);
    let pdecom = vc_vole_open(chall.clone(), c.decom, TAU, T0, D0, D1);
    let coms: Vec<Com> = pdecom
        .into_iter()
        .enumerate()
        .map(|(i, p)| {
            let depth = if i < T0 { D0 } else { D1 };
            vc_vole_verify(p, chall.clone(), iv, depth, i).0.into_com()
        })
        .collect();
    *h1_on_coms(&coms).as_ref() == c.com
}

// ---------------------------------------------------------------------------
// vole_prime::consistency_check
// ---------------------------------------------------------------------------

use crate::parameters::SECURITY_PARAM;
use crate::vole_prime::consistency_check::{
    compute_Delta_Chall as vc_compute_delta_chall, compute_Hv_Chall as vc_compute_hv_chall,
    vole_hash as vc_vole_hash,
};

/// A 2λ-bit hash value (same layout as the crate's `Com` and `H1`).
pub type HashBytes = [u8; 2 * SECURITY_PARAM / 8];

/// Wraps `vole_prime::consistency_check::vole_hash`.
/// `h` has `2 * ell_hat` elements; `inp` has `dim` rows of `ell_hat` elements.
pub fn vole_hash<Fp: PrimeFiniteField>(
    h: Vec<Fp>,
    inp: Vec<Vec<Fp>>,
    ell_hat: usize,
    dim: usize,
) -> Vec<Fp> {
    vc_vole_hash(h, inp, ell_hat, dim)
}

/// Wraps `vole_prime::consistency_check::compute_Hv_Chall`.
/// `c` holds the corrections, `ell_hat * (NC - KC)` elements in the protocol.
pub fn compute_hv_chall<Fp: PrimeFiniteField>(
    hcom: HashBytes,
    c: Vec<Fp>,
    ell_hat: usize,
) -> Vec<Fp> {
    vc_compute_hv_chall(hcom, c, ell_hat)
}

/// Wraps `vole_prime::consistency_check::compute_Delta_Chall`.
/// `u_tilde` has `2 * KC` elements in the protocol.
pub fn compute_delta_chall<Fp: PrimeFiniteField>(
    u_tilde: Vec<Fp>,
    h_small: HashBytes,
    nc: usize,
    tree_depth: usize,
) -> Vec<Fp> {
    vc_compute_delta_chall(u_tilde, H1::from_bytes(&h_small), nc, tree_depth)
}

// ---------------------------------------------------------------------------
// vole_prime::convert_to_vole
// ---------------------------------------------------------------------------

use crate::vole_prime::convert_to_vole::convert_to_vole as vc_convert_to_vole;

/// Wraps `vole_prime::convert_to_vole::convert_to_vole`.
/// `seeds` must hold `2^tree_depth` leaf seeds.
pub fn convert_to_vole<Fp: PrimeFiniteField>(
    seeds: Vec<Key>,
    iv: IV,
    ell_hat: usize,
    tree_depth: usize,
) -> (Vec<Fp>, Vec<Fp>) {
    vc_convert_to_vole(seeds, iv, ell_hat, tree_depth)
}

// ---------------------------------------------------------------------------
// vole_prime::functionality (VOLE.P1 / P2 / P3 and VOLE.V)
// ---------------------------------------------------------------------------

use crate::parameters::N0;
use crate::vole_prime::functionality::{
    create_vole_prover as vc_create_vole_prover, create_vole_verifier as vc_create_vole_verifier,
    prover_p1 as vc_prover_p1, prover_p2 as vc_prover_p2, prover_p3 as vc_prover_p3, VoleProver,
    P1, P2,
};

/// Prover state after VOLE.P1 (`prover_p1`).
#[derive(Clone)]
pub struct ProverP1<Fp: PrimeFiniteField> {
    v: Vec<Vec<Fp>>,
    decom: Vec<Decom>,
    com: Com,
    u1: Vec<Fp>,
    p: Vec<Fp>,
    c: Vec<Fp>,
}

/// Inputs of VOLE.P2 (`prover_p2`), which consumes them.
#[derive(Clone)]
pub struct ProverP2Input<Fp: PrimeFiniteField> {
    u1: Vec<Fp>,
    p: Vec<Fp>,
    chall: Vec<Fp>,
    v: Vec<Vec<Fp>>,
}

/// Prover state after VOLE.P2 (`prover_p2`).
#[derive(Clone)]
pub struct ProverP2<Fp: PrimeFiniteField> {
    h_small: H1,
    u_tilde: Vec<Fp>,
}

/// Inputs of VOLE.P3 (`prover_p3`), which consumes them.
#[derive(Clone)]
pub struct ProverP3Input<Fp: PrimeFiniteField> {
    delta: Vec<Fp>,
    decom: Vec<Decom>,
}

/// Output of VOLE.P3: one partial decommitment per tree.
pub struct ProverP3Output(Vec<Pdecom>);

impl<Fp: PrimeFiniteField> ProverP1<Fp> {
    /// The verifier challenge after VOLE.P1 (`compute_Hv_Chall`), as in `create_vole_prover`.
    pub fn hv_chall(&self, ell_hat: usize) -> Vec<Fp> {
        vc_compute_hv_chall(self.com, self.c.clone(), ell_hat)
    }

    /// Copies out the inputs of VOLE.P2.
    pub fn p2_input(&self, chall: Vec<Fp>) -> ProverP2Input<Fp> {
        ProverP2Input {
            u1: self.u1.clone(),
            p: self.p.clone(),
            chall,
            v: self.v.clone(),
        }
    }

    /// Copies out the inputs of VOLE.P3.
    pub fn p3_input(&self, delta: Vec<Fp>) -> ProverP3Input<Fp> {
        ProverP3Input {
            delta,
            decom: self.decom.clone(),
        }
    }
}

impl<Fp: PrimeFiniteField> ProverP2<Fp> {
    /// The verifier challenge after VOLE.P2 (`compute_Delta_Chall`), as in `create_vole_prover`.
    pub fn delta_chall(&self) -> Vec<Fp> {
        vc_compute_delta_chall(self.u_tilde.clone(), self.h_small, NC, D0)
    }
}

/// Wraps `functionality::prover_p1` (VOLE.P1) with the crate's fixed parameters.
pub fn prover_p1<Fp: PrimeFiniteField + FieldForFFT<2>>(
    r: Key,
    iv: IV,
    ell_hat: usize,
) -> ProverP1<Fp> {
    let P1 {
        V: v,
        decom,
        com,
        U1: u1,
        P: p,
        C: c,
    } = vc_prover_p1::<Fp>(r, iv, ell_hat, TAU, NC, KC, D0, D1);
    ProverP1 {
        v,
        decom,
        com,
        u1,
        p,
        c,
    }
}

/// Wraps `functionality::prover_p2` (VOLE.P2) with the crate's fixed parameters.
pub fn prover_p2<Fp: PrimeFiniteField + FieldForFFT<2>>(
    input: ProverP2Input<Fp>,
    ell_hat: usize,
) -> ProverP2<Fp> {
    let P2 {
        h_small,
        U_tilde: u_tilde,
    } = vc_prover_p2(input.u1, input.p, input.chall, input.v, ell_hat, KC, NC);
    ProverP2 { h_small, u_tilde }
}

/// Wraps `functionality::prover_p3` (VOLE.P3) with the crate's fixed parameters.
pub fn prover_p3<Fp: PrimeFiniteField + FieldForFFT<2>>(input: ProverP3Input<Fp>) -> ProverP3Output {
    ProverP3Output(vc_prover_p3(input.delta, NC, T0, D0, input.decom))
}

/// Opaque VOLE proof produced by `create_vole_prover`.
#[derive(Clone)]
pub struct VoleProof<Fp: PrimeFiniteField>(VoleProver<Fp>);

/// Wraps `functionality::create_vole_prover` (VOLE.P1–P3) with the crate's fixed parameters.
pub fn create_vole_prover<Fp: PrimeFiniteField + FieldForFFT<2>>(
    r: Key,
    iv: IV,
    ell_hat: usize,
) -> VoleProof<Fp> {
    VoleProof(vc_create_vole_prover(r, iv, ell_hat, TAU, NC, KC, T0, D0, D1))
}

/// Wraps `functionality::create_vole_verifier` (VOLE.V); returns `is_verifier`.
pub fn create_vole_verifier<Fp: PrimeFiniteField + FieldForFFT<2>>(
    proof: VoleProof<Fp>,
    iv: IV,
    ell_hat: usize,
) -> bool {
    let out = vc_create_vole_verifier(proof.0, iv, ell_hat, TAU, N0, D0, D1, T0, NC, KC);
    black_box(&out.Q);
    out.is_verifier
}

// ---------------------------------------------------------------------------
// vole_prime::functionality_LF
// ---------------------------------------------------------------------------

use crate::vole_prime::functionality_LF::{
    create_vole_LF_prover as vc_create_vole_lf_prover,
    create_vole_LF_verifier as vc_create_vole_lf_verifier, prover_LF_p1 as vc_prover_lf_p1,
    prover_LF_p2 as vc_prover_lf_p2, VoleProver_LF, P1_LF, P2_LF,
};

/// Prover state after `prover_LF_p1` (VOLE.P1 + challenge + VOLE.P2 on 2ℓ̂).
#[derive(Clone)]
pub struct LfProverP1<Fp: PrimeFiniteField> {
    v: Vec<Vec<Fp>>,
    decom: Vec<Decom>,
    u1: Vec<Fp>,
    p: Vec<Fp>,
    h_small: H1,
    u_tilde: Vec<Fp>,
}

/// Inputs of `prover_LF_p2`, which consumes them.
#[derive(Clone)]
pub struct LfProverP2Input<Fp: PrimeFiniteField> {
    u1: Vec<Fp>,
    p: Vec<Fp>,
    v: Vec<Vec<Fp>>,
    delta_prime: Vec<Fp>,
    decom: Vec<Decom>,
}

/// Output of `prover_LF_p2`.
pub struct LfProverP2Output<Fp: PrimeFiniteField>(P2_LF<Fp>);

impl<Fp: PrimeFiniteField> LfProverP1<Fp> {
    /// The challenge δ′ between the two LF phases (`compute_Delta_Chall` with one
    /// output), as in `create_vole_LF_prover`.
    pub fn delta_prime_chall(&self) -> Vec<Fp> {
        vc_compute_delta_chall(self.u_tilde.clone(), self.h_small, 1, D0)
    }

    /// Copies out the inputs of `prover_LF_p2`.
    pub fn p2_input(&self, delta_prime: Vec<Fp>) -> LfProverP2Input<Fp> {
        LfProverP2Input {
            u1: self.u1.clone(),
            p: self.p.clone(),
            v: self.v.clone(),
            delta_prime,
            decom: self.decom.clone(),
        }
    }
}

/// Wraps `functionality_LF::prover_LF_p1`. Takes ℓ̂ and passes 2ℓ̂, as
/// `create_vole_LF_prover` does.
pub fn prover_lf_p1<Fp: PrimeFiniteField + FieldForFFT<2>>(
    r: Key,
    iv: IV,
    ell_hat: usize,
) -> LfProverP1<Fp> {
    let P1_LF { p1, p2, chall: _ } =
        vc_prover_lf_p1::<Fp>(r, iv, 2 * ell_hat, TAU, NC, KC, D0, D1);
    let P1 {
        V: v,
        decom,
        U1: u1,
        P: p,
        ..
    } = p1;
    let P2 {
        h_small,
        U_tilde: u_tilde,
    } = p2;
    LfProverP1 {
        v,
        decom,
        u1,
        p,
        h_small,
        u_tilde,
    }
}

/// Wraps `functionality_LF::prover_LF_p2` with the crate's fixed parameters.
pub fn prover_lf_p2<Fp: PrimeFiniteField + FieldForFFT<2>>(
    input: LfProverP2Input<Fp>,
    ell_hat: usize,
) -> LfProverP2Output<Fp> {
    LfProverP2Output(vc_prover_lf_p2(
        input.u1,
        input.p,
        input.v,
        input.delta_prime,
        ell_hat,
        NC,
        KC,
        T0,
        D0,
        input.decom,
    ))
}

/// Opaque LF VOLE proof produced by `create_vole_lf_prover`.
#[derive(Clone)]
pub struct LfProof<Fp: PrimeFiniteField> {
    com: Com,
    c: Vec<Fp>,
    chall: Vec<Fp>,
    u_tilde: Vec<Fp>,
    h_small: H1,
    delta_prime: Vec<Fp>,
    delta: Vec<Fp>,
    decom_delta: Vec<Pdecom>,
    h_large: H1,
    s: Vec<Fp>,
}

/// Wraps `functionality_LF::create_vole_LF_prover` with the crate's fixed parameters.
pub fn create_vole_lf_prover<Fp: PrimeFiniteField + FieldForFFT<2>>(
    r: Key,
    iv: IV,
    ell_hat: usize,
) -> LfProof<Fp> {
    let VoleProver_LF {
        com,
        C: c,
        chall,
        U_tilde: u_tilde,
        h_small,
        delta_prime,
        delta,
        decom_delta,
        h_large,
        S: s,
    } = vc_create_vole_lf_prover::<Fp>(r, iv, ell_hat, TAU, NC, KC, T0, D0, D1);
    LfProof {
        com,
        c,
        chall,
        u_tilde,
        h_small,
        delta_prime,
        delta,
        decom_delta,
        h_large,
        s,
    }
}

/// Wraps `functionality_LF::create_vole_LF_verifier`; returns `is_verifier`.
pub fn create_vole_lf_verifier<Fp: PrimeFiniteField + FieldForFFT<2>>(
    proof: LfProof<Fp>,
    iv: IV,
    ell_hat: usize,
) -> bool {
    let p = VoleProver_LF {
        com: proof.com,
        C: proof.c,
        chall: proof.chall,
        U_tilde: proof.u_tilde,
        h_small: proof.h_small,
        delta_prime: proof.delta_prime,
        delta: proof.delta,
        decom_delta: proof.decom_delta,
        h_large: proof.h_large,
        S: proof.s,
    };
    let out = vc_create_vole_lf_verifier(p, iv, ell_hat, TAU, N0, D0, D1, T0, NC, KC);
    black_box(&out.S_LF);
    out.is_verifier
}
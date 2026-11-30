//! Non-interactive VOLE based on FAEST, tailored to the VOLE-in-the-head proof.
//!
//! Decommitments must only be revealed at the end of the proof, after the prover has
//! finished computing its responses: opening reveals the verifier's choice bits.
//! See Baum et al., Section 3.2, for the protocol's ordering requirements.

use swanky_field::FiniteField;

/// Combine field elements using successive powers of the extension field's generator.
///
/// Specifically, computes
/// $`\operatorname{combine}(z_0,\ldots,z_{r-1})=\sum_{k=0}^{r-1}z_kX^k`$, where $`X`$ is
/// the extension field's multiplicative generator.
pub(crate) fn combine<FE: FiniteField>(values: &[FE]) -> FE {
    // Start with `X^0 = 1`
    let mut power = FE::ONE;
    let mut acc = FE::ZERO;

    for vi in values {
        acc += *vi * power;
        power *= FE::GENERATOR;
    }
    acc
}

// Exposing these modules for benchmarking at the moment.
pub(crate) mod all_but_one_vc;
pub(crate) mod commit_reconstruct;
pub(crate) mod consistency_check;
pub(crate) mod convert_to_vole;
pub(crate) mod crypto_primitives;
pub mod functionality;
pub(crate) mod integration;

/// Trait capturing the interface of serializable/deserializable Decommitment
pub trait DecommitmentSerde {
    /// For now only a only a proof size estimate until we get full ser/de capabilities.
    fn proof_size_estimate(&self) -> usize;
}

/// The prover's secret must have a bytes-wise representation.
///
/// Note: Ideally this would not require new allocation into a `Vec` but
/// I can't figure out how to do it for our secret type.
pub trait AsSecretBytes {
    /// Byte-wise representation of the secret.
    fn as_bytes(&self) -> Vec<u8>;
}

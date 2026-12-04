//! Prove the packaged AES-256 SIEVE IR circuit and report the estimated proof size.
//!
//! Run with:
//! ```text
//! cargo run --release -p schmivitz --example aes_proof_size
//! ```

use hybrid_array::typenum::Unsigned;
use merlin::Transcript;
use schmivitz::{
    Proof,
    circuit::load_circuit_from_strings_prover,
    circuit_validator::validate_circuit,
    parameters::{
        Binary128Bit, Binary256Bit, FLambda, Params, RepetitionParam, SecurityParam, SmallVoleSize,
    },
    vole::functionality::{VoleProver, VoleVerifier},
};
use swanky_field_binary::F2;
use swanky_field_traits::IsSubFieldOf;

use std::time::Instant;

/// The circuit and its witness are compiled in so the example needs no arguments.
///
/// Note that the "256" here is the AES key size, and is unrelated to the
/// [security parameter](SecurityParam).
const CIRCUIT: &str = include_str!("../circuits/aes_256_conv.sieve");
const PRIVATE_INPUT: &str = include_str!("../circuits/aes_256_conv_private.sieve");

/// A fresh transcript. The prover and the verifier must start from identical transcripts.
fn transcript() -> Transcript {
    Transcript::new(b"schmivitz aes_proof_size example")
}

fn run<P: Params>() -> swanky_error::Result<()>
where
    F2: IsSubFieldOf<FLambda<P>>,
{
    let security_param = <SecurityParam<P> as Unsigned>::USIZE;
    let vole_size_param = <SmallVoleSize as Unsigned>::USIZE;
    let repetition_param = <RepetitionParam<P> as Unsigned>::USIZE;
    println!(
        "parameters: lambda = {security_param}, r = {vole_size_param}, tau = {repetition_param}"
    );

    let t = Instant::now();
    let circuit = load_circuit_from_strings_prover(CIRCUIT, PRIVATE_INPUT)?;
    validate_circuit(&circuit)?;
    println!("parsed and validated circuit in {:?}", t.elapsed());

    let t = Instant::now();
    let proof = Proof::<VoleProver<P>, VoleVerifier<P>>::prove_with_circuit(
        &circuit,
        &mut transcript(),
        &mut rand::rng(),
    )?;
    println!("proved in {:?}", t.elapsed());

    // Verify before reporting a size, so we're describing a proof that actually checks out.
    let t = Instant::now();
    proof.verify_with_circuit(&circuit, &mut transcript())?;
    println!("verified in {:?}", t.elapsed());

    let bytes = proof.proof_size_estimate();
    println!(
        "estimated proof size: {bytes} bytes ({:.1} KiB)",
        bytes as f64 / 1024.0
    );

    // TODO: `proof_size_estimate` is an estimate, and currently an imprecise one: it omits
    // `assert_zero_commitment`, hardcodes the degree-1 commitment at 16 bytes rather than
    // `SecurityParam / 8`, and computes `u_tilda` as `SecurityParam + B / 8` where `(SecurityParam
    // + B) / 8` was intended. It is also not a serialized length, since the proof has no
    // serialization yet.
    Ok(())
}

fn main() -> swanky_error::Result<()> {
    run::<Binary128Bit>()?;
    run::<Binary256Bit>()
}

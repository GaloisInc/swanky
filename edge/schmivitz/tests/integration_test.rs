mod test {
    use schmivitz::parameters::{Binary128Bit, Binary256Bit, FLambda, Params};

    use fancy_circuits::{
        binary::Add,
        crypto::aes::Aes128,
        crypto::hmac::HmacSha256,
        crypto::sha::{Sha256, Sha256CompressionFunction},
    };
    use fancy_traits::{
        BinaryBundle, Circuit as FancyCircuit, FancyBinary, FancyConstant, FancyZeroKnowledge,
    };
    use merlin::Transcript;
    use rand::rng;
    use schmivitz::{
        Proof,
        circuit::{Circuit, load_circuit_from_strings_prover},
        proof::{test_circuit, test_sieveir},
        vole::functionality::{VoleProver, VoleVerifier},
    };
    use std::{sync::Once, time::Instant};
    use swanky_channel::Channel;
    use swanky_error::Result;
    use swanky_field_binary::F2;
    use swanky_field_traits::{FiniteRing, IsSubFieldOf};
    use swanky_sieve_ir_codegen::compile_sieve_ir_str;

    static DO_LOGGING: bool = false;
    static INIT: Once = Once::new();

    fn init_logger() {
        INIT.call_once(|| {
            let _ =
                env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info"))
                    .try_init();
        });
    }

    // Get a fresh transcript
    fn transcript() -> Transcript {
        Transcript::new(b"basic happy test transcript")
    }

    // Create a proof for the given circuit and input.
    fn create_proof<P: Params>(
        circuit_bytes: &'static str,
        private_input_bytes: &'static str,
    ) -> (Result<Proof<VoleProver<P>, VoleVerifier<P>>>, Circuit)
    where
        F2: IsSubFieldOf<FLambda<P>>,
    {
        let circuit = load_circuit_from_strings_prover(circuit_bytes, private_input_bytes).unwrap();

        let rng = &mut rng();

        let t = std::time::Instant::now();
        let t1 = Proof::prove_with_circuit::<_>(&circuit, &mut transcript(), rng);
        log::info!("proof time: {:?}", t.elapsed());
        (t1, circuit)
    }

    fn prove_doesnt_explode<P: Params>() -> Result<()>
    where
        F2: IsSubFieldOf<FLambda<P>>,
    {
        let mini_circuit_bytes = "version 2.0.0;
        circuit;
        @type field 2;
        @begin
          $0 <- @private(0);
          $1 <- @mul(0: $0, $0);
          $2 <- @add(0: $0, $0);
        @end ";
        let private_input_bytes = "version 2.0.0;
        private_input;
        @type field 2;
        @begin
            < 1 >;
        @end";

        let (proof, mini_circuit) = create_proof::<P>(mini_circuit_bytes, private_input_bytes);
        let verif = proof?.verify_with_circuit(&mini_circuit, &mut transcript());
        assert!(verif.is_ok());

        Ok(())
    }

    compile_sieve_ir_str!(
        DoesntExplode,
        "version 2.0.0;
        circuit;
        @type field 2;
        @begin
          $0 <- @private(0);
          $1 <- @mul(0: $0, $0);
          $2 <- @add(0: $0, $0);
        @end
    "
    );

    fn prove_sieveir_codegen<P: Params>() -> Result<()>
    where
        F2: IsSubFieldOf<FLambda<P>>,
    {
        let mini_circuit_bytes = "version 2.0.0;
        circuit;
        @type field 2;
        @begin
          $0 <- @private(0);
          $1 <- @mul(0: $0, $0);
          $2 <- @add(0: $0, $0);
        @end ";
        let private_input_bytes = "version 2.0.0;
        private_input;
        @type field 2;
        @begin
            < 1 >;
        @end";

        let (proof, mini_circuit) = create_proof::<P>(mini_circuit_bytes, private_input_bytes);
        let proof = proof.unwrap();
        let verif = proof.verify_with_circuit(&mini_circuit, &mut transcript());
        assert!(verif.is_ok());

        // Verify the dynamic circuit with the compiled circuit.
        let verif = proof.verify(&DoesntExplode, &mut transcript());
        assert!(verif.is_ok());

        // Verify the compiled circuit with the dynamic circuit.
        let rng = &mut rng();
        let proof = Proof::<VoleProver<P>, VoleVerifier<P>>::prove(
            &DoesntExplode,
            &mini_circuit.private_inputs,
            None,
            &mut transcript(),
            rng,
        )
        .unwrap();
        let verif = proof.verify_with_circuit(&mini_circuit, &mut transcript());
        assert!(verif.is_ok());

        Ok(())
    }

    compile_sieve_ir_str!(
        AssertZero,
        "version 2.0.0;
        circuit;
        @type field 2;
        @begin
          $0 <- @private(0);
          $1 <- @add(0: $0, $0);
          @assert_zero(0: $0);
          @assert_zero(0: $1);
        @end
    "
    );

    fn prove_sieveir_assert_zero<P: Params>() -> Result<()>
    where
        F2: IsSubFieldOf<FLambda<P>>,
    {
        let mini_circuit_bytes = "version 2.0.0;
        circuit;
        @type field 2;
        @begin
          $0 <- @private(0);
          $1 <- @add(0: $0, $0);
          @assert_zero(0: $0);
          @assert_zero(0: $1);
        @end ";
        let private_input_bytes = "version 2.0.0;
        private_input;
        @type field 2;
        @begin
            < 0 >;
        @end";

        let (proof, mini_circuit) = create_proof::<P>(mini_circuit_bytes, private_input_bytes);
        let proof = proof.unwrap();
        let verif = proof.verify_with_circuit(&mini_circuit, &mut transcript());
        assert!(verif.is_ok());

        // Verify the dynamic circuit with the compiled circuit.
        let verif = proof.verify(&AssertZero, &mut transcript());
        assert!(verif.is_ok());

        let rng = &mut rng();
        let proof = Proof::<VoleProver<P>, VoleVerifier<P>>::prove(
            &AssertZero,
            &mini_circuit.private_inputs,
            None,
            &mut transcript(),
            rng,
        )
        .unwrap();
        let verif = proof.verify_with_circuit(&mini_circuit, &mut transcript());
        assert!(verif.is_ok());

        Ok(())
    }

    struct TestAssertZero;

    impl<F: FancyBinary + FancyConstant<F2> + FancyZeroKnowledge<F2>> FancyCircuit<F>
        for TestAssertZero
    {
        type Input = ();
        type Output = ();

        fn execute(
            &self,
            backend: &mut F,
            _: Self::Input,
            channel: &mut Channel,
        ) -> Result<Self::Output> {
            let x = backend.witness(channel)?;
            backend.assert_zero(&x, channel)?;
            let y = backend.xor(&x, &x);
            backend.assert_zero(&y, channel)?;
            let one = backend.constant(F2::ONE);
            let y = backend.xor(&x, &one);
            let z = backend.xor(&y, &one);
            backend.assert_zero(&z, channel)?;
            Ok(())
        }
    }

    fn prove_circuit_assert_zero<P: Params>() -> Result<()>
    where
        F2: IsSubFieldOf<FLambda<P>>,
    {
        let private_input = [F2::ZERO; 1];
        test_circuit::<_, P>(&TestAssertZero, &private_input)
    }

    fn prove_sieveir_assert_zero_interleaved<P: Params>() -> Result<()>
    where
        F2: IsSubFieldOf<FLambda<P>>,
    {
        let mini_circuit_bytes = "version 2.0.0;
        circuit;
        @type field 2;
        @begin
          $0 <- @private(0);
          $1 <- @add(0: $0, $0);
          @assert_zero(0: $0);
          $2 <- @private(0);
          $3 <- @mul(0: $1, $2);
          @assert_zero(0: $3);
        @end ";
        let private_input_bytes = "version 2.0.0;
        private_input;
        @type field 2;
        @begin
            < 0 >;
            < 1 >;
        @end";

        let (proof, mini_circuit) = create_proof::<P>(mini_circuit_bytes, private_input_bytes);
        let proof = proof.unwrap();
        let verif = proof.verify_with_circuit(&mini_circuit, &mut transcript());
        assert!(verif.is_ok());

        Ok(())
    }

    fn prove_sieveir_assert_zero_interleaved_fail<P: Params>() -> Result<()>
    where
        F2: IsSubFieldOf<FLambda<P>>,
    {
        let mini_circuit_bytes = "version 2.0.0;
        circuit;
        @type field 2;
        @begin
          $0 <- @private(0);
          $1 <- @add(0: $0, $0);
          @assert_zero(0: $0);
          $2 <- @private(0);
          $3 <- @mul(0: $1, $2);
          @assert_zero(0: $3);
        @end ";
        let private_input_bytes = "version 2.0.0;
        private_input;
        @type field 2;
        @begin
            < 1 >;
            < 1 >;
        @end";

        let (proof, mini_circuit) = create_proof::<P>(mini_circuit_bytes, private_input_bytes);
        let proof = proof.unwrap();
        let verif = proof.verify_with_circuit(&mini_circuit, &mut transcript());
        assert!(verif.is_err());

        Ok(())
    }

    fn prove_addc_doesnt_explode<P: Params>() -> Result<()>
    where
        F2: IsSubFieldOf<FLambda<P>>,
    {
        let mini_circuit_bytes = "version 2.0.0;
        circuit;
        @type field 2;
        @begin
          $0 <- @private(0);
          $1 <- @mul(0: $0, $0);
          $2 <- @add(0: $0, $0);
          $3 <- @addc(0: $0, < 1 >);
          $4 <- @private(0);
          $5 <- @mul(0: $3, $4);
          $6 <- @addc(0: $5, < 1 >);
        @end ";
        let private_input_bytes = "version 2.0.0;
        private_input;
        @type field 2;
        @begin
            < 1 >;
            < 1 >;
        @end ";

        let (proof, mini_circuit) = create_proof::<P>(mini_circuit_bytes, private_input_bytes);
        let verif = proof?.verify_with_circuit(&mini_circuit, &mut transcript());
        assert!(verif.is_ok());

        Ok(())
    }

    const SMALL_CIRCUIT: &str = "version 2.0.0;
    circuit;
    @type field 2;
    @begin
      $0 ... $4 <- @private(0);
      $5 <- @add(0: $0, $0);
      $6 <- @add(0: $0, $1);
      $7 <- @add(0: $0, $2);
      $8 <- @add(0: $0, $3);
      $9 <- @add(0: $0, $4);
      $10 <- @mul(0: $0, $5);
      $11 <- @mul(0: $0, $6);
      $12 <- @mul(0: $0, $7);
      $13 <- @mul(0: $0, $8);
      $14 <- @mul(0: $0, $9);
    @end ";

    fn prove_works_on_slightly_larger_circuit<P: Params>() -> Result<()>
    where
        F2: IsSubFieldOf<FLambda<P>>,
    {
        let private_input_bytes = "version 2.0.0;
        private_input;
        @type field 2;
        @begin
            < 1 >;
            < 1 >;
            < 1 >;
            < 0 >;
            < 0 >;
        @end ";

        let (proof, small_circuit) = create_proof::<P>(SMALL_CIRCUIT, private_input_bytes);
        assert!(
            proof?
                .verify_with_circuit(&small_circuit, &mut transcript())
                .is_ok()
        );

        Ok(())
    }

    struct TestBinaryAddition<'a, const N: usize>(Add<'a, N>, &'static str);

    impl<'a, F: FancyBinary + FancyZeroKnowledge<F2>, const N: usize> FancyCircuit<F>
        for TestBinaryAddition<'a, N>
    {
        type Input = ();
        type Output = ();

        fn execute(
            &self,
            backend: &mut F,
            _: Self::Input,
            channel: &mut Channel,
        ) -> Result<Self::Output> {
            let x = (0..N)
                .map(|_| backend.witness(channel))
                .collect::<Result<Vec<_>>>()?;
            let x = BinaryBundle::new(x.try_into().expect("vector should be of length `N`"));
            let y = (0..N)
                .map(|_| backend.witness(channel))
                .collect::<Result<Vec<_>>>()?;
            let y = BinaryBundle::new(y.try_into().expect("vector should be of length `N`"));
            let (z, carry) = self.0.execute(backend, (&x, &y), channel)?;
            for (wire, c) in z.wires().iter().zip(self.1.chars()) {
                match c {
                    '0' => backend.assert_zero(wire, channel)?,
                    '1' => {
                        let z = backend.negate(wire);
                        backend.assert_zero(&z, channel)?;
                    }
                    _ => panic!("Unexpected character in boolean string"),
                }
            }
            backend.assert_zero(&carry, channel)?;
            Ok(())
        }
    }

    fn prove_binary_addition_circuit<P: Params>() -> Result<()>
    where
        F2: IsSubFieldOf<FLambda<P>>,
    {
        let mut x = [F2::ZERO; 8];
        let mut y = [F2::ZERO; 8];
        // Test 1 + 1 = 2.
        x[0] = F2::ONE;
        y[0] = F2::ONE;
        test_circuit::<_, P>(
            &TestBinaryAddition(Add::<8>::default(), "01000000"),
            &[x, y].concat(),
        )?;
        // Test 3 + 3 = 6.
        x[1] = F2::ONE;
        y[1] = F2::ONE;
        test_circuit::<_, P>(
            &TestBinaryAddition(Add::<8>::default(), "01100000"),
            &[x, y].concat(),
        )
    }

    fn prove_aes256_sieveir<P: Params>() -> Result<()>
    where
        F2: IsSubFieldOf<FLambda<P>>,
    {
        if DO_LOGGING {
            init_logger();
        }

        let circuit_bytes = include_str!("../circuits/aes_256_conv.sieve");
        let private_input_bytes = include_str!("../circuits/aes_256_conv_private.sieve");

        let t = std::time::Instant::now();
        let circuit = load_circuit_from_strings_prover(circuit_bytes, private_input_bytes).unwrap();
        log::info!("parsing: {:?}", t.elapsed());

        test_sieveir::<P>(&circuit)
    }

    struct TestAes(Aes128);

    impl<F: FancyBinary + FancyConstant<F2> + FancyZeroKnowledge<F2>> FancyCircuit<F> for TestAes {
        type Input = ();
        type Output = ();

        fn execute(
            &self,
            backend: &mut F,
            _: Self::Input,
            channel: &mut Channel,
        ) -> Result<Self::Output> {
            let key = (0..128)
                .map(|_| backend.witness(channel))
                .collect::<Result<Vec<_>>>()?
                .try_into()
                .unwrap();
            let block = (0..128)
                .map(|_| backend.witness(channel))
                .collect::<Result<Vec<_>>>()?
                .try_into()
                .unwrap();
            let output = self.0.execute(backend, (key, block), channel)?;
            let expected = "01100110111010010100101111010100111011111000101000101100001110111000100001001100111110100101100111001010001101000010101100101110";
            for (x, c) in output.iter().zip(expected.chars()) {
                match c {
                    '0' => backend.assert_zero(x, channel)?,
                    '1' => {
                        let y = backend.negate(x);
                        backend.assert_zero(&y, channel)?;
                    }
                    _ => panic!("Unexpected character in boolean string"),
                }
            }
            Ok(())
        }
    }

    fn prove_aes_circuit<P: Params>() -> Result<()>
    where
        F2: IsSubFieldOf<FLambda<P>>,
    {
        // if log-level `RUST_LOG` not already set, then set to info
        if DO_LOGGING {
            init_logger();
        }

        let circuit = TestAes(Aes128::new());

        let private_input = (0..256).map(|_| F2::ZERO).collect::<Vec<_>>();
        test_circuit::<_, P>(&circuit, &private_input)
    }

    fn prove_sha256_compression_fn_sieveir<P: Params>() -> Result<()>
    where
        F2: IsSubFieldOf<FLambda<P>>,
    {
        // if log-level `RUST_LOG` not already set, then set to info
        if DO_LOGGING {
            init_logger();
        }
        let circuit_bytes = include_str!("../circuits/sha256_conv.sieve");
        let private_input_bytes = include_str!("../circuits/sha256_conv_private.sieve");

        let t = std::time::Instant::now();
        let circuit = load_circuit_from_strings_prover(circuit_bytes, private_input_bytes).unwrap();
        log::info!("parsing: {:?}", t.elapsed());

        test_sieveir::<P>(&circuit)
    }

    struct TestSha256CompressionFunction(Sha256CompressionFunction);

    impl<F: FancyBinary + FancyConstant<F2> + FancyZeroKnowledge<F2>> FancyCircuit<F>
        for TestSha256CompressionFunction
    {
        type Input = ();
        type Output = ();

        fn execute(
            &self,
            backend: &mut F,
            _: Self::Input,
            channel: &mut Channel,
        ) -> Result<Self::Output> {
            let block = (0..512)
                .map(|_| backend.witness(channel))
                .collect::<Result<Vec<_>>>()?
                .try_into()
                .unwrap();
            let chain = (0..256)
                .map(|_| backend.witness(channel))
                .collect::<Result<Vec<_>>>()?
                .try_into()
                .unwrap();
            let _ = self.0.execute(backend, (block, chain), channel)?;
            Ok(())
        }
    }

    fn prove_sha256_compression_fn_circuit<P: Params>() -> Result<()>
    where
        F2: IsSubFieldOf<FLambda<P>>,
    {
        // if log-level `RUST_LOG` not already set, then set to info
        if DO_LOGGING {
            init_logger();
        }

        let t = Instant::now();
        let circuit = TestSha256CompressionFunction(Sha256CompressionFunction::new());
        log::info!("parsing: {:?}", t.elapsed());

        let private_input = (0..768).map(|_| F2::ZERO).collect::<Vec<_>>();
        test_circuit::<_, P>(&circuit, &private_input)
    }

    struct TestSha256(Sha256);

    impl<F: FancyBinary + FancyConstant<F2> + FancyZeroKnowledge<F2>> FancyCircuit<F> for TestSha256 {
        type Input = ();
        type Output = ();

        fn execute(
            &self,
            backend: &mut F,
            _: Self::Input,
            channel: &mut Channel,
        ) -> Result<Self::Output> {
            let input = (0..512)
                .map(|_| backend.witness(channel))
                .collect::<Result<Vec<_>>>()?;
            let _ = self.0.execute(backend, input, channel)?;
            Ok(())
        }
    }

    fn prove_sha256_circuit<P: Params>() -> Result<()>
    where
        F2: IsSubFieldOf<FLambda<P>>,
    {
        // if log-level `RUST_LOG` not already set, then set to info
        if DO_LOGGING {
            init_logger();
        }

        let t = Instant::now();
        let circuit = TestSha256(Sha256::new());
        log::info!("parsing: {:?}", t.elapsed());

        let private_input = (0..512).map(|_| F2::ZERO).collect::<Vec<_>>();
        test_circuit::<_, P>(&circuit, &private_input)
    }

    struct TestHmac<'a>(HmacSha256<'a>);

    impl<'a, F: FancyBinary + FancyConstant<F2> + FancyZeroKnowledge<F2>> FancyCircuit<F>
        for TestHmac<'a>
    {
        type Input = ();
        type Output = ();

        fn execute(
            &self,
            backend: &mut F,
            _: Self::Input,
            channel: &mut Channel,
        ) -> Result<Self::Output> {
            let key = (0..512)
                .map(|_| backend.witness(channel))
                .collect::<Result<Vec<_>>>()?
                .try_into()
                .unwrap();
            let input = (0..32)
                .map(|_| backend.witness(channel))
                .collect::<Result<Vec<_>>>()?;
            let outputs = self.0.execute(backend, (&key, &input), channel)?;
            let expected = "0100001110110000110011101111100110010010011001011111100111100011010011000001000011101010100111010011010100000001100100100110110100100111101100111001111101010111110001101101011001110100010101100001110110001011101000100011011011100111101010000001100111111011";
            for (x, c) in outputs.iter().zip(expected.chars()) {
                match c {
                    '0' => backend.assert_zero(x, channel)?,
                    '1' => {
                        let y = backend.negate(x);
                        backend.assert_zero(&y, channel)?
                    }
                    _ => panic!("Unexpected character in boolean string"),
                };
            }
            Ok(())
        }
    }

    fn prove_hmac_circuit<P: Params>() -> Result<()>
    where
        F2: IsSubFieldOf<FLambda<P>>,
    {
        // if log-level `RUST_LOG` not already set, then set to info
        if DO_LOGGING {
            init_logger();
        }

        let t = Instant::now();
        let circuit = TestHmac(HmacSha256::new());
        log::info!("parsing: {:?}", t.elapsed());

        let key = (0..512).map(|_| F2::ZERO).collect::<Vec<_>>();
        let message = "01110100011001010111001101110100"
            .chars()
            .map(|c| match c {
                '0' => F2::ZERO,
                '1' => F2::ONE,
                _ => panic!("Unexpected character in boolean string"),
            })
            .collect();
        let private_input = [key, message].concat();

        test_circuit::<_, P>(&circuit, &private_input)
    }

    macro_rules! make_tests {
        (mod $name:ident { params = $params:ty $(,)? }) => {
            mod $name {
                use super::*;
                #[test]
                fn prove_doesnt_explode() -> Result<()> {
                    super::prove_doesnt_explode::<$params>()
                }
                #[test]
                fn prove_sieveir_codegen() -> Result<()> {
                    super::prove_sieveir_codegen::<$params>()
                }
                #[test]
                fn prove_sieveir_assert_zero() -> Result<()> {
                    super::prove_sieveir_assert_zero::<$params>()
                }
                #[test]
                fn prove_circuit_assert_zero() -> Result<()> {
                    super::prove_circuit_assert_zero::<$params>()
                }
                #[test]
                fn prove_sieveir_assert_zero_interleaved() -> Result<()> {
                    super::prove_sieveir_assert_zero_interleaved::<$params>()
                }
                #[test]
                fn prove_sieveir_assert_zero_interleaved_fail() -> Result<()> {
                    super::prove_sieveir_assert_zero_interleaved_fail::<$params>()
                }
                #[test]
                fn prove_addc_doesnt_explode() -> Result<()> {
                    super::prove_addc_doesnt_explode::<$params>()
                }
                #[test]
                fn prove_works_on_slightly_larger_circuit() -> Result<()> {
                    super::prove_works_on_slightly_larger_circuit::<$params>()
                }
                #[test]
                fn prove_binary_addition_circuit() -> Result<()> {
                    super::prove_binary_addition_circuit::<$params>()
                }
                #[test]
                fn prove_aes256_sieveir() -> Result<()> {
                    super::prove_aes256_sieveir::<$params>()
                }
                #[test]
                fn prove_aes_circuit() -> Result<()> {
                    super::prove_aes_circuit::<$params>()
                }
                #[test]
                fn prove_sha256_compression_fn_sieveir() -> Result<()> {
                    super::prove_sha256_compression_fn_sieveir::<$params>()
                }
                #[test]
                fn prove_sha256_compression_fn_circuit() -> Result<()> {
                    super::prove_sha256_compression_fn_circuit::<$params>()
                }
                #[test]
                fn prove_sha256_circuit() -> Result<()> {
                    super::prove_sha256_circuit::<$params>()
                }
                #[test]
                fn prove_hmac_circuit() -> Result<()> {
                    super::prove_hmac_circuit::<$params>()
                }
            }
        };
    }

    make_tests! { mod binary_128_bit { params = Binary128Bit } }
    make_tests! { mod binary_256_bit { params = Binary256Bit } }
}

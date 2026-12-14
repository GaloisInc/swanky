//! Structs and functions for creating, streaming, and evaluating garbled circuits.

mod evaluator;
mod garbler;

pub use crate::garble::{evaluator::Evaluator, garbler::Garbler};

#[cfg(test)]
mod helpers {
    use rand::rng;

    use fancy_plaintext::{Dummy, DummyVal};
    use fancy_traits::{CircuitInputMapper, CircuitOutputMapper};
    use swanky_field_binary::F2;

    pub(crate) fn plaintext<C: CircuitInputMapper<Dummy> + CircuitOutputMapper<Dummy>>(
        circuit: &C,
    ) -> (Vec<F2>, Vec<F2>) {
        let mut rng = rng();

        let inputs = (0..<C as CircuitInputMapper<Dummy>>::ninputs(circuit))
            .map(|_| DummyVal::rand(&mut rng))
            .collect::<Vec<_>>();
        let plaintext = inputs.iter().map(|x| x.val()).collect::<Vec<_>>();

        let expected = Dummy::eval(
            circuit,
            <C as CircuitInputMapper<Dummy>>::map(circuit, inputs),
        )
        .unwrap();
        let expected = C::flatten(expected)
            .iter()
            .map(|x| x.val())
            .collect::<Vec<_>>();

        (plaintext, expected)
    }
}

#[cfg(test)]
mod nonstreaming {
    use crate::classic::GarbledCircuit;
    use crate::wire::{WireLabel, WireMod2};
    use crate::{Evaluator, Garbler};
    use fancy_circuits::binary::{TestMul, TestOrMany, TestTwosComplement};
    use fancy_plaintext::Dummy;
    use fancy_traits::{CircuitInputMapper, CircuitOutputMapper};
    use swanky_field_binary::F2;
    use swanky_rng::SwankyRng;
    use vectoreyes::U8x16;

    // Check that non-streaming evaluation of a circuit execution equals the
    // dummy evaluation of the same function.
    fn garble_test_helper<
        W: WireLabel<F2, Repr = U8x16>,
        Ex: CircuitInputMapper<Dummy>
            + CircuitOutputMapper<Dummy>
            + CircuitInputMapper<Garbler<W, SwankyRng>>
            + CircuitOutputMapper<Garbler<W, SwankyRng>>
            + CircuitInputMapper<Evaluator<W>>
            + CircuitOutputMapper<Evaluator<W>>,
    >(
        circuit: &Ex,
    ) {
        let mut rng = SwankyRng::new();
        for _ in 0..16 {
            let (inputs, expected) = super::helpers::plaintext(circuit);

            let (en, ev) = GarbledCircuit::garble(circuit, &mut rng).unwrap();

            let xs = en.encode_inputs(&inputs);
            let decoded = ev
                .eval(
                    circuit,
                    <Ex as CircuitInputMapper<Evaluator<W>>>::map(circuit, xs),
                )
                .unwrap();
            assert_eq!(decoded, expected);
        }
    }

    #[test]
    fn non_streaming_garbled_circuits_work() {
        garble_test_helper::<WireMod2, _>(&TestOrMany(16));
        garble_test_helper::<WireMod2, _>(&TestMul::<16, 32>::default());
        garble_test_helper::<WireMod2, _>(&TestTwosComplement::<16>);
    }
}

#[cfg(test)]
mod streaming {
    use crate::wire::{WireLabel, WireMod2, WireMod2PrivacyFree};
    use crate::{Evaluator, Garbler};
    use fancy_circuits::binary::{TestMul, TestTwosComplement};
    use fancy_plaintext::Dummy;
    use fancy_traits::{CircuitInputMapper, CircuitOutputMapper};
    use fancy_traits::{FancyEncode, FancyOutput, FancyReceive};
    use swanky_field_binary::F2;
    use swanky_rng::SwankyRng;
    use vectoreyes::U8x16;

    // Check that streaming evaluation of a circuit execution equals the dummy
    // evaluation of the same function.
    fn streaming_test_helper<
        W: WireLabel<F2, Repr = U8x16> + Send,
        Ex: CircuitInputMapper<Dummy>
            + CircuitOutputMapper<Dummy>
            + CircuitInputMapper<Garbler<W, SwankyRng>>
            + CircuitOutputMapper<Garbler<W, SwankyRng>>
            + CircuitInputMapper<Evaluator<W>>
            + CircuitOutputMapper<Evaluator<W>>
            + Send
            + Sync,
    >(
        circuit: &Ex,
    ) {
        let rng = SwankyRng::new();

        let (inputs, expected) = super::helpers::plaintext(circuit);

        let mut gb = Garbler::new(rng);
        let mut ev = Evaluator::new();
        let (_, result) = swanky_channel::local::local_channel_pair(
            |channel| {
                let zeros = gb.encode_many(&inputs, channel)?;
                let outputs = circuit.execute(
                    &mut gb,
                    <Ex as CircuitInputMapper<Garbler<_, _>>>::map(circuit, zeros),
                    channel,
                )?;
                gb.outputs(
                    &<Ex as CircuitOutputMapper<Garbler<_, _>>>::flatten(outputs),
                    channel,
                )?;
                Ok(())
            },
            |channel| {
                let wires = ev.receive_many(inputs.len(), channel)?;
                let outputs = circuit.execute(
                    &mut ev,
                    <Ex as CircuitInputMapper<Evaluator<_>>>::map(circuit, wires),
                    channel,
                )?;
                Ok(ev
                    .outputs(
                        &<Ex as CircuitOutputMapper<Evaluator<_>>>::flatten(outputs),
                        channel,
                    )?
                    .unwrap())
            },
        )
        .unwrap();

        assert_eq!(result, expected);
    }

    #[test]
    fn streaming_garbled_circuits_work() {
        streaming_test_helper::<WireMod2, _>(&TestMul::<16, 32>::default());
        streaming_test_helper::<WireMod2, _>(&TestTwosComplement::<16>);
    }

    #[test]
    fn streaming_privacy_free_garbled_circuits_work() {
        streaming_test_helper::<WireMod2PrivacyFree, _>(&TestMul::<16, 32>::default());
        streaming_test_helper::<WireMod2PrivacyFree, _>(&TestTwosComplement::<16>);
    }
}

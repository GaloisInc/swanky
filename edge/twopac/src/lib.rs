//! Semi-honest two-party computation using garbled circuits.
#![deny(missing_docs)]

mod evaluator;
mod garbler;

pub use evaluator::Evaluator;
pub use garbler::Garbler;

#[cfg(test)]
mod tests {
    use super::*;
    use fancy_circuits::{crypto::aes::Aes128, test_circuits::TestAndGate};
    use fancy_garbling::wire::WireMod2;
    use fancy_plaintext::{Dummy, DummyVal};
    use fancy_traits::{
        Circuit, CircuitInputMapper, CircuitOutputMapper, FancyEncode, FancyOutput, FancyReceive,
    };
    use swanky_field_binary::F2;
    use swanky_field_traits::FiniteRing;
    use swanky_ot_chou_orlandi::ChouOrlandi;
    use swanky_ot_traits::{Receiver, Sender};
    use swanky_rng::SwankyRng;

    type GB = Garbler<WireMod2, ChouOrlandi<Sender>, SwankyRng>;
    type EV = Evaluator<WireMod2, ChouOrlandi<Receiver>, SwankyRng>;

    #[test]
    fn and_gate_works() {
        let circuit = TestAndGate;
        for a in [F2::ZERO, F2::ONE] {
            for b in [F2::ZERO, F2::ONE] {
                let (_, output) = swanky_channel::local::local_channel_pair(
                    |channel| {
                        let rng = SwankyRng::new();
                        let mut gb = GB::new(channel, rng)?;
                        let x = gb.encode(a, channel)?;
                        let y = gb.receive(channel)?;
                        let outputs = circuit.execute(&mut gb, (x, y), channel)?;
                        let result = gb.output(&outputs, channel)?;
                        assert!(result.is_none());
                        Ok(())
                    },
                    |channel| {
                        let rng = SwankyRng::new();
                        let mut ev = EV::new(channel, rng)?;
                        let x = ev.receive(channel)?;
                        let y = ev.encode(b, channel)?;
                        let output = circuit.execute(&mut ev, (x, y), channel)?;
                        let result = ev.output(&output, channel)?;
                        Ok(result.unwrap())
                    },
                )
                .unwrap();
                assert_eq!((a * b), output);
            }
        }
    }

    #[test]
    fn aes_circuit_works() {
        let circ = Aes128::new();
        let (_, out) = swanky_channel::local::local_channel_pair(
            |channel| {
                let rng = SwankyRng::new();
                let mut gb = GB::new(channel, rng)?;
                let mut xs = gb.encode_many(&[F2::ZERO; 128], channel)?;
                let ys = gb.receive_many(128, channel)?;
                xs.extend(ys);
                let outputs = circ.execute(
                    &mut gb,
                    <Aes128 as CircuitInputMapper<GB>>::map(&circ, xs),
                    channel,
                )?;
                gb.outputs(
                    &<Aes128 as CircuitOutputMapper<GB>>::flatten(outputs),
                    channel,
                )?;
                Ok(())
            },
            |channel| {
                let rng = SwankyRng::new();
                let mut ev = EV::new(channel, rng)?;
                let mut xs = ev.receive_many(128, channel)?;
                let ys = ev.encode_many(&[F2::ZERO; 128], channel)?;
                xs.extend(ys);
                let wirelabels = circ.execute(
                    &mut ev,
                    <Aes128 as CircuitInputMapper<EV>>::map(&circ, xs),
                    channel,
                )?;
                let out = ev.outputs(
                    &<Aes128 as CircuitOutputMapper<EV>>::flatten(wirelabels),
                    channel,
                )?;
                Ok(out.unwrap())
            },
        )
        .unwrap();

        let target = Dummy::eval(
            &circ,
            <Aes128 as CircuitInputMapper<Dummy>>::map(&circ, vec![DummyVal::new(F2::ZERO); 256]),
        )
        .unwrap();
        let target = <Aes128 as CircuitOutputMapper<Dummy>>::flatten(target)
            .into_iter()
            .map(|x: DummyVal<F2>| x.val())
            .collect::<Vec<_>>();

        assert_eq!(out, target);
    }
}

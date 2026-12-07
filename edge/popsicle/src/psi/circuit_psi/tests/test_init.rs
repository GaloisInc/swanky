//! Testing the initialization phase in Base PSI.

#[cfg(test)]
mod tests {
    use crate::{
        circuit_psi::tests::TEST_TRIALS,
        psi::circuit_psi::base_psi::{BasePsi, receiver::OpprfReceiver, sender::OpprfSender},
    };
    use swanky_rng::SwankyRng;

    #[test]
    fn psty_init_works() {
        for _ in 0..TEST_TRIALS {
            let (sender, receiver) = swanky_channel::local::local_channel_pair(
                |channel| {
                    let mut rng = SwankyRng::new();
                    Ok(OpprfSender::init(true, channel, &mut rng))
                },
                |channel| {
                    let mut rng = SwankyRng::new();
                    Ok(OpprfReceiver::init(true, channel, &mut rng))
                },
            )
            .unwrap();
            assert!(
                sender.is_ok(),
                "PSTY Initialization failed on the sender side"
            );
            assert!(
                receiver.is_ok(),
                "PSTY Initialization failed on the receiver side"
            );
        }
    }
}

#![deny(missing_docs)]
//! Implementation of the batched, related-key oblivious pseudorandom function
//! (BaRK-OPRF) protocol of Kolesnikov, Kumaresan, Rosulek, and Trieu (cf.
//! <https://eprint.iacr.org/2016/799>, Figure 2).

#![allow(non_upper_case_globals)]

mod block512;
pub use block512::Block512;

mod prc;

use prc::PseudorandomCode;
use rand::{CryptoRng, Rng, RngExt, SeedableRng};
use std::marker::PhantomData;
use swanky_adversary::SemiHonest;
use swanky_channel::Channel;
use swanky_error::{ErrorKind, Result, WrapErr};
use swanky_field_binary::{F2, F2BitDeserializer};
use swanky_oprf_traits::{ObliviousPrf, Receiver as OprfReceiver, Sender as OprfSender};
use swanky_ot_traits::{ObliviousTransfer, Receiver as OtReceiver, Sender as OtSender};
use swanky_party::{either::PartyEither, private::PartyPrivate, ty_eq::Witness};
use swanky_rng::SwankyRng;
use swanky_serialization::SequenceDeserializer;
use vectoreyes::U8x16;

/// KKRT oblivious PRF sender.
pub struct Sender<OT: ObliviousTransfer<OtReceiver> + SemiHonest = swanky_ot_iknp::IKNP<OtReceiver>>
{
    _ot: PhantomData<OT>,
    s: Vec<F2>,
    s_: [u8; 64],
    code: PseudorandomCode,
    rngs: Vec<SwankyRng>,
}

impl<OT: ObliviousTransfer<OtReceiver> + SemiHonest> ObliviousPrf for Sender<OT> {
    type Seed = Block512;
    type Input = U8x16;
    type Output = Block512;
}

impl<OT: ObliviousTransfer<OtReceiver> + SemiHonest> OprfSender for Sender<OT> {
    fn init<RNG>(channel: &mut Channel, rng: &mut RNG) -> Result<Self>
    where
        RNG: CryptoRng,
    {
        let mut ot = OT::init(channel, rng)?;
        let mut s_ = [0u8; 64];
        rng.fill_bytes(&mut s_);
        let s = F2BitDeserializer::new(&mut std::io::empty())
            .wrap_err(
                ErrorKind::SerializationError,
                "Could not initialize bit deserializer",
            )?
            .read_vec(&mut &s_[..], 8 * 64)
            .wrap_err(ErrorKind::SerializationError, "Failed to read bits")?;
        let seeds = (0..4).map(|_| rng.random()).collect::<Vec<U8x16>>();
        let keys = swanky_cointoss::send(channel, &seeds)
            .wrap_err(ErrorKind::NetworkError, "Unable to send cointoss")?;
        let code = PseudorandomCode::new(keys[0], keys[1], keys[2], keys[3]);
        let mut outputs = PartyPrivate::new(Vec::with_capacity(s.len()));
        ot.ot(
            PartyEither::new(Witness::EQUAL_TYPES, &s[..]),
            PartyPrivate::empty(Witness::EQUAL_TYPES),
            outputs.as_mut(),
            channel,
            rng,
        )?;
        let ks = outputs.into_inner(Witness::EQUAL_TYPES);
        let rngs = ks
            .into_iter()
            .map(SwankyRng::from_seed)
            .collect::<Vec<SwankyRng>>();
        Ok(Self {
            _ot: PhantomData::<OT>,
            s,
            s_,
            code,
            rngs,
        })
    }

    fn send<RNG>(&mut self, channel: &mut Channel, m: usize, _: &mut RNG) -> Result<Vec<Self::Seed>>
    where
        RNG: CryptoRng,
    {
        // Round up if necessary so that `m mod 16 ≡ 0`.
        let nrows = if !m.is_multiple_of(16) {
            m + (16 - m % 16)
        } else {
            m
        };
        const ncols: usize = 512;
        let mut t0 = vec![0u8; nrows / 8];
        let mut t1 = vec![0u8; nrows / 8];
        let mut qs = vec![0u8; nrows * ncols / 8];
        for (j, &b) in self.s.iter().enumerate() {
            let range = j * nrows / 8..(j + 1) * nrows / 8;
            let q = &mut qs[range];
            self.rngs[j].fill_bytes(q);
            channel.read_bytes(&mut t0)?;
            channel.read_bytes(&mut t1)?;
            q.iter_mut()
                .zip(if b.into() { t1.iter() } else { t0.iter() })
                .for_each(|(a, &b)| *a ^= b);
        }
        let qs = swanky_bit_matrix_transpose::transpose(&qs, ncols, nrows);
        let seeds = qs
            .chunks(ncols / 8)
            .map(|q| q.try_into().unwrap())
            .collect::<Vec<Self::Seed>>();
        Ok(seeds[0..m].to_vec())
    }

    fn compute(&self, seed: Self::Seed, input: Self::Input) -> Self::Output {
        let mut output = Self::Output::default();
        self.encode(input, &mut output);
        output
            .as_mut()
            .iter_mut()
            .zip(seed.as_ref().iter())
            .for_each(|(a, &b)| *a ^= b);
        output
    }
}

// Separate out `encode` function for optimization purposes.
impl<OT: ObliviousTransfer<OtReceiver> + SemiHonest> Sender<OT> {
    /// Encode `input` into `output`. This is *not* the same as the `compute`
    /// method as it does not integrate the OPRF seed. However, it is useful for
    /// optimization purposes (e.g., when the same seed is used on multiple
    /// encoded inputs).
    pub fn encode(
        &self,
        input: <Sender<OT> as ObliviousPrf>::Input,
        output: &mut <Sender<OT> as ObliviousPrf>::Output,
    ) {
        self.code.encode(input, output.into());
        output
            .as_mut()
            .iter_mut()
            .zip(self.s_.iter())
            .for_each(|(a, &b)| *a &= b);
    }
}

/// KKRT oblivious PRF receiver.
pub struct Receiver<OT: ObliviousTransfer<OtSender> + SemiHonest = swanky_ot_iknp::IKNP<OtSender>> {
    _ot: PhantomData<OT>,
    code: PseudorandomCode,
    rngs: Vec<(SwankyRng, SwankyRng)>,
}

impl<OT: ObliviousTransfer<OtSender> + SemiHonest> ObliviousPrf for Receiver<OT> {
    type Seed = Block512;
    type Input = U8x16;
    type Output = Block512;
}

impl<OT: ObliviousTransfer<OtSender> + SemiHonest> OprfReceiver for Receiver<OT> {
    fn init<RNG: CryptoRng>(channel: &mut Channel, rng: &mut RNG) -> Result<Self> {
        let mut ot = OT::init(channel, rng)?;
        let seeds = (0..4).map(|_| rng.random()).collect::<Vec<U8x16>>();
        let keys = swanky_cointoss::receive(channel, &seeds)
            .wrap_err(ErrorKind::NetworkError, "Unable to receive cointoss")?;
        let code = PseudorandomCode::new(keys[0], keys[1], keys[2], keys[3]);
        let mut ks = Vec::with_capacity(512);
        let mut k0 = U8x16::default();
        let mut k1 = U8x16::default();
        for _ in 0..512 {
            rng.fill_bytes(k0.as_mut());
            rng.fill_bytes(k1.as_mut());
            ks.push([k0, k1]);
        }
        ot.ot::<Vec<_>>(
            PartyEither::new(Witness::EQUAL_TYPES, ks.len()),
            PartyPrivate::new(&ks[..]),
            PartyPrivate::empty(Witness::EQUAL_TYPES),
            channel,
            rng,
        )?;
        let rngs = ks
            .into_iter()
            .map(|[k0, k1]| (SwankyRng::from_seed(k0), SwankyRng::from_seed(k1)))
            .collect::<Vec<(SwankyRng, SwankyRng)>>();
        Ok(Self {
            _ot: PhantomData::<OT>,
            code,
            rngs,
        })
    }

    fn receive<RNG: CryptoRng>(
        &mut self,
        channel: &mut Channel,
        inputs: &[Self::Input],
        rng: &mut RNG,
    ) -> Result<Vec<Self::Output>> {
        let m = inputs.len();
        // Round up if necessary so that `m mod 16 ≡ 0`.
        let nrows = if m % 16 != 0 { m + (16 - m % 16) } else { m };
        const ncols: usize = 512;
        let mut t0s = vec![0u8; nrows * ncols / 8];
        rng.fill_bytes(&mut t0s);
        let out = t0s
            .chunks(ncols / 8)
            .map(|c| c.try_into().unwrap())
            .collect::<Vec<Block512>>();
        let mut t1s = t0s.clone();
        let mut c = Block512::default();
        for (j, input) in inputs.iter().enumerate() {
            // Compute `C(input) ⊕ t_{0,j}`. Thus, `range` is a 512-bit chunk.
            let range = j * ncols / 8..(j + 1) * ncols / 8;
            let t1 = &mut t1s[range];
            self.code.encode(*input, (&mut c).into());
            t1.iter_mut()
                .zip(c.as_ref().iter())
                .for_each(|(a, &b)| *a ^= b);
        }
        let t0s = swanky_bit_matrix_transpose::transpose(&t0s, nrows, ncols);
        let t1s = swanky_bit_matrix_transpose::transpose(&t1s, nrows, ncols);
        let mut t = vec![0u8; nrows / 8];
        for j in 0..self.rngs.len() {
            let range = j * nrows / 8..(j + 1) * nrows / 8;
            let t0 = &t0s[range];
            let range = j * nrows / 8..(j + 1) * nrows / 8;
            let t1 = &t1s[range];
            self.rngs[j].0.fill_bytes(&mut t);
            t.iter_mut().zip(t0.iter()).for_each(|(a, &b)| *a ^= b);
            channel.write_bytes(&t)?;
            self.rngs[j].1.fill_bytes(&mut t);
            t.iter_mut().zip(t1.iter()).for_each(|(a, &b)| *a ^= b);
            channel.write_bytes(&t)?;
        }
        channel
            .force_flush()
            .wrap_err(ErrorKind::NetworkError, "Unable to flush channel")?;
        Ok(out[0..m].to_vec())
    }
}

impl<OT: ObliviousTransfer<OtReceiver> + SemiHonest> SemiHonest for Sender<OT> {}
impl<OT: ObliviousTransfer<OtSender> + SemiHonest> SemiHonest for Receiver<OT> {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use swanky_channel::local::local_channel_pair;
    use swanky_ot_traits::{Receiver as OtReceiver, Sender as OtSender};
    use swanky_rng::SwankyRng;

    #[test]
    fn test_seed() {
        let mut rng = SwankyRng::new();
        let mut input = [0u8; 64];
        rng.fill_bytes(&mut input);
        let seed = Block512::from(input);
        assert_eq!(seed.as_ref(), input.as_slice());
    }

    fn rand_u8x16_vec(size: usize) -> Vec<U8x16> {
        (0..size).map(|_| rand::random::<U8x16>()).collect()
    }

    fn _test_oprf(n: usize) {
        let selections = rand_u8x16_vec(n);
        let selections_ = selections.clone();
        let results = Arc::new(Mutex::new(vec![]));
        let results_ = results.clone();

        let (_, outputs) = local_channel_pair(
            |c| {
                let mut rng = SwankyRng::new();
                let mut oprf =
                    Sender::<swanky_ot_iknp::IKNP<OtReceiver>>::init(c, &mut rng).unwrap();
                let seeds = oprf.send(c, n, &mut rng).unwrap();
                let mut results = results.lock().unwrap();
                *results = selections_
                    .iter()
                    .zip(seeds)
                    .map(|(&inp, seed)| oprf.compute(seed, inp))
                    .collect::<Vec<Block512>>();
                Ok(())
            },
            |c| {
                let mut rng = SwankyRng::new();
                let mut oprf =
                    Receiver::<swanky_ot_iknp::IKNP<OtSender>>::init(c, &mut rng).unwrap();
                Ok(oprf.receive(c, &selections, &mut rng).unwrap())
            },
        )
        .unwrap();

        let results_ = results_.lock().unwrap();
        for j in 0..n {
            assert_eq!(results_[j], outputs[j]);
        }
    }

    #[test]
    fn test_oprf() {
        _test_oprf(1);
        _test_oprf(8);
        _test_oprf(11);
        _test_oprf(64);
    }
}

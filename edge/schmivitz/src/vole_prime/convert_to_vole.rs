#![allow(clippy::needless_range_loop)]

use crate::vole_prime::crypto_primitives::{pPRG, prg_compact_to_fp, prg_expand_to_fp};

use crate::vole::crypto_primitives::{Seed, IV};

use swanky_field::PrimeFiniteField;

pub type Corrections<Fp> = Vec<Fp>;

// pub(crate) fn convert_to_vole<Fp: PrimeFiniteField>(
//     seeds: Vec<Seed>,
//     iv: IV,
//     ell_hat: usize,
//     tree_depth: usize,
// ) -> (Vec<Fp>, Vec<Fp>) {
//     debug_assert_eq!(seeds.len().trailing_zeros() as usize, tree_depth); // Calling training zeros should be fine as seeds.len() is always 1 << some_n
//     let N_i = 1 << tree_depth;

//     assert!(N_i <= 1 << 32); // NOTE: Let's limit us to max tree depth of 32, I guess that's alright

//     let Fp_bit_len = Fp::ZERO.bit_decomposition().len();
//     assert_ne!(Fp_bit_len, 0);

//     let mut u: Vec<Fp> = vec![Fp::ZERO; ell_hat];
//     let mut v: Vec<Fp> = vec![Fp::ZERO; ell_hat];
//     let prg_bit_out_len = ell_hat * Fp_bit_len;

//     // line VOLE.P1::4-5
//     for j in 0..N_i {
//         let prg_out = pPRG::new(seeds[j], iv);
//         let out = prg_compact_to_fp(prg_out.prg_compact(prg_bit_out_len), prg_bit_out_len); // vec of size ell_hat returned

//         // if j == 0 {
//         //     log::info!("OUT: {:?}, {:?}", out, seeds[j]);
//         // }

//         let Fp_j = Fp::try_from(j as u128).unwrap_or_default();
//         for Fp_elem_idx in 0..ell_hat {
//             u[Fp_elem_idx] += out[Fp_elem_idx];
//             v[Fp_elem_idx] -= Fp_j * out[Fp_elem_idx];
//         }
//     }

//     (u, v)
// }


pub(crate) fn convert_to_vole<Fp: PrimeFiniteField>(
    seeds: Vec<Seed>,
    iv: IV,
    ell_hat: usize,
    tree_depth: usize,
) -> (Vec<Fp>, Vec<Fp>) {
    debug_assert_eq!(seeds.len().trailing_zeros() as usize, tree_depth); // Calling training zeros should be fine as seeds.len() is always 1 << some_n
    let N_i = 1 << tree_depth;

    assert!(N_i <= 1 << 32); // NOTE: Let's limit us to max tree depth of 32, I guess that's alright

    let Fp_bit_len = Fp::ZERO.bit_decomposition().len();
    assert_ne!(Fp_bit_len, 0);

    let prg_bit_out_len = ell_hat * Fp_bit_len;

/*     // Expands leaf j into its ell_hat field elements r_j.
    let expand = |j: usize| -> Vec<Fp> {
        let prg_out = pPRG::new(seeds[j], iv);
        prg_compact_to_fp(prg_out.prg_compact(prg_bit_out_len), prg_bit_out_len) // vec of size ell_hat returned
    };

    // line VOLE.P1::4-5
    // We need  u = sum_j r_j  and  v = -sum_j j * r_j.
    // Walking the leaves from last to first, `acc` holds the suffix sum
    // r_j + r_{j+1} + ... + r_{N-1}. Subtracting `acc` from v once per step j >= 1
    // subtracts r_j exactly j times in total, so no multiplication is needed.
    let mut acc: Vec<Fp> = vec![Fp::ZERO; ell_hat];
    let mut v: Vec<Fp> = vec![Fp::ZERO; ell_hat];

    for j in (1..N_i).rev() {
        let out = expand(j);
        for Fp_elem_idx in 0..ell_hat {
            acc[Fp_elem_idx] += out[Fp_elem_idx];
            v[Fp_elem_idx] -= acc[Fp_elem_idx];
        }
    }

    // Leaf 0 contributes to u only (its coefficient in v is zero).
    let out = expand(0);
    for Fp_elem_idx in 0..ell_hat {
        acc[Fp_elem_idx] += out[Fp_elem_idx];
    }

    // `acc` is now the sum over all leaves, which is u.
    (acc, v)
} */

    // Two buffers reused for every leaf of this tree.
    let mut bytes: Vec<u8> = Vec::new();
    let mut out: Vec<Fp> = Vec::with_capacity(ell_hat);
 
    // line VOLE.P1::4-5
    // u = sum_j r_j  and  v = -sum_j j * r_j, using suffix sums (no multiplications).
    let mut acc: Vec<Fp> = vec![Fp::ZERO; ell_hat];
    let mut v: Vec<Fp> = vec![Fp::ZERO; ell_hat];
 
    for j in (1..N_i).rev() {
        prg_expand_to_fp(pPRG::new(seeds[j], iv), ell_hat, &mut bytes, &mut out);
        for Fp_elem_idx in 0..ell_hat {
            acc[Fp_elem_idx] += out[Fp_elem_idx];
            v[Fp_elem_idx] -= acc[Fp_elem_idx];
        }
    }
 
    // Leaf 0 contributes to u only.
    prg_expand_to_fp(pPRG::new(seeds[0], iv), ell_hat, &mut bytes, &mut out);
    for Fp_elem_idx in 0..ell_hat {
        acc[Fp_elem_idx] += out[Fp_elem_idx];
    }
 
    (acc, v)
}

#[cfg(test)]
mod test {

    use std::sync::Once;

use super::convert_to_vole;
    use crate::vole_prime::convert_to_vole::Seed;
    use rand::Rng;
    use swanky_field::{FiniteField, PrimeFiniteField};
    use swanky_field_ff_primes::{Frs127p, F128p, F256p, F32p, F384p, F400p, F61p, F64p};

    static INIT: Once = Once::new();
    fn init_logger() {
        INIT.call_once(|| {
            let _ =
                env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info"))
                    .try_init();
        });
    }

    fn test_convert_to_vole<Fp>()
    where
        Fp: FiniteField + PrimeFiniteField,
        <Fp as TryFrom<u128>>::Error: std::fmt::Debug,
    {
        // if log-level `RUST_LOG` not already set, then set to info
        init_logger();
        
        for ell_hat in 1..3 {
            for depth in (2..16).step_by(6) {
                let seed_len = 1 << depth;
                let mut seeds: Vec<Seed> = Vec::with_capacity(seed_len);
                let mut iv = [0u8; 16];

                let mut seed = [0u8; 16];
                for _ in 0..seed_len {
                    for seed_idx in 0..16 {
                        seed[seed_idx] = rand::thread_rng().gen_range(0..(1 << 8) - 1) as u8;
                    }
                    seeds.push(seed);
                }

                for idx in 0..16 {
                    iv[idx] = rand::thread_rng().gen_range(0..(1 << 8) - 1) as u8;
                }

                let (u, v) = convert_to_vole::<Fp>(seeds, iv, ell_hat, depth);

                debug_assert_eq!(u.len(), ell_hat);
                debug_assert_eq!(v.len(), ell_hat);
            }
        }
    }

    #[test]
    fn test_convert_to_vole_f32p() {
        test_convert_to_vole::<F32p>();
    }
    #[test]
    fn test_convert_to_vole_f64p() {
        test_convert_to_vole::<F64p>();
    }
    #[test]
    fn test_convert_to_vole_frs127p() {
        test_convert_to_vole::<Frs127p>();
    }
    #[test]
    fn test_convert_to_vole_f128p() {
        test_convert_to_vole::<F128p>();
    }
    #[test]
    fn test_convert_to_vole_f256p() {
        test_convert_to_vole::<F256p>();
    }
}

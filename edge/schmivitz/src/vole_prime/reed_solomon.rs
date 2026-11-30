use std::ops::Div;

use crypto_bigint::{ArrayEncoding, Limb, NonZero, Uint, U2048};
use proptest::{bits::u64};
use rayon::iter::{IntoParallelIterator, ParallelIterator};
use swanky_field::PrimeFiniteField;
use swanky_field_fft::{self, fft2, fft2_in_place, fft2_inverse};

use crate::parameters::{MAX_LIMBS_SUPPORTED, NC};

pub(crate) fn compute_nth_root_of_unity<Fp: PrimeFiniteField>(N: usize) -> Fp {
    let primitive_element = Fp::GENERATOR;
    let order = Fp::ZERO - Fp::ONE; // prime_mod - 1

    let order_uint: crypto_bigint::Uint<MAX_LIMBS_SUPPORTED> = order.as_int();
    let N_uint: NonZero<Uint<MAX_LIMBS_SUPPORTED>> = NonZero::new(U2048::from_u64(N as u64)).expect("N must be non-zero");
    
    // let exponent_uint = order_uint.rem(&N_uint); // should divide with 0 rem
    // debug_assert_eq!(exponent_uint, U2048::from_u64(0));

    let (exponent_uint, remainder) = order_uint.div_rem(&N_uint);
    debug_assert_eq!(remainder, U2048::from_u64(0), "N must divide p - 1");

    let exponent = Fp::try_from_int(exponent_uint).expect("failed from U2048 to Fp");

    let exponent_bits = Fp::bit_decomposition(&exponent);

    let mut base: Fp = primitive_element.clone();
    let mut Nth_root_of_unity = Fp::ONE;

    for bit in exponent_bits {
        // while exponent != 0 {
        // TODO: make it constant time or get rekt by the side-channel boys!!!!!!!
        if bit == true {
            // if exponent & 1 == 1 {
            Nth_root_of_unity *= base;
        }
        base *= base;
        // exponent = exponent >> 1;
    }

    let mut Nth_root_of_unity_tmp = Fp::ONE;

    base = Nth_root_of_unity.clone();
    let test = Fp::try_from(N as u128).unwrap_or_default();
    let test_bit = Fp::bit_decomposition(&test);
    for bit in test_bit {
        // TODO: make it constant time or get rekt by the side-channel boys!!!!!!!
        if bit == true {
            Nth_root_of_unity_tmp *= base;
        }
        base *= base;
    }

    debug_assert_eq!(Nth_root_of_unity_tmp, Fp::ONE);

    // A primitive N-th root (N a power of two) satisfies w^(N/2) = -1, not 1.
    debug_assert_eq!(Nth_root_of_unity.pow((N / 2) as u128), Fp::ZERO - Fp::ONE);

    Nth_root_of_unity
    
}

pub(crate) fn reed_solomon_encode_fft<Fp: PrimeFiniteField + swanky_field_fft::FieldForFFT<2>>(
    Kc: usize,
    Nc: usize,
    x: Vec<Fp>,
    ell_hat: usize,
    N: usize,
) -> Vec<Fp> {
    debug_assert!(Kc <= Nc);
    debug_assert!(N >= Nc);
    debug_assert!(N % Kc == 0);
    let stride = N / Kc;

    let omega: Fp = compute_nth_root_of_unity(N);
    debug_assert!(omega.pow(N as u128) == Fp::ONE);
    let omega_0 = omega.pow((N / Kc) as u128);

    // The IFFT
    let mut coeff: Vec<Vec<Fp>> = Vec::with_capacity(ell_hat);
    for ell_hat_i in 0..ell_hat {
        let mut x_kc_elem: Vec<Fp> = Vec::with_capacity(Kc);
        for kc_i in 0..Kc {
            x_kc_elem.push(x[kc_i * ell_hat + ell_hat_i]);
        }
        coeff.push(fft2_inverse(&x_kc_elem, omega_0));

        let mut check = coeff[ell_hat_i].clone();
        check.resize(Kc, Fp::ZERO);
        debug_assert_eq!(fft2(&check, omega_0), x_kc_elem);
    }

    // The FFT
    let mut coeffeval: Vec<Vec<Fp>> = Vec::with_capacity(ell_hat);
    let mut zero_pads: Vec<Fp> = Vec::with_capacity(N - Kc);
    zero_pads.resize(N - Kc, Fp::ZERO);

    for ell_hat_i in 0..ell_hat {
        coeff[ell_hat_i].resize(N, Fp::ZERO);

        coeffeval.push(fft2(&coeff[ell_hat_i], omega));

        debug_assert_eq!(coeffeval[ell_hat_i].len(), N);
        debug_assert_eq!(fft2_inverse(&coeffeval[ell_hat_i], omega), coeff[ell_hat_i]);
    }

    for i in 0..Kc {
        let idx = i * stride;
        for ell_hat_i in 0..ell_hat {
            debug_assert_eq!(coeffeval[ell_hat_i][idx], x[i * ell_hat + ell_hat_i]);
        }
    }

    let mut C: Vec<Fp> = Vec::with_capacity(ell_hat * N);

    // message part
    for nckc_i in 0..Kc {
        for ell_hat_i in 0..ell_hat {
            C.push(coeffeval[ell_hat_i][nckc_i * stride]);
        }
    }

    // partity part
    for nckc_i in 0..N {
        if (nckc_i % stride != 0) {
            for ell_hat_i in 0..ell_hat {
                C.push(coeffeval[ell_hat_i][nckc_i]);
            }
        }
    }

    C
}

pub(crate) fn reed_solomon_encode<Fp: PrimeFiniteField + swanky_field_fft::FieldForFFT<2>>(
    Kc: usize,
    Nc: usize,
    x: Vec<Fp>,
    ell_hat: usize,
    N: usize,
) -> Vec<Fp> {
    // With only a few columns (the verifier encodes 2), building the parity matrix
    // costs more than it saves, so use the per-column FFT path.
    if ell_hat <= 2 * Kc {
        return reed_solomon_encode_fft(Kc, Nc, x, ell_hat, N);
    }
 
    assert!(x.len() >= Kc * ell_hat);
    let n_parity = N - Kc;
 
    // Parity matrix. Encoding the Kc x Kc identity (column `k` is the unit vector e_k)
    // gives, in its parity rows, parity_matrix[r * Kc + k] = parity symbol r of e_k.
    let mut identity = vec![Fp::ZERO; Kc * Kc];
    for k in 0..Kc {
        identity[k * Kc + k] = Fp::ONE;
    }
    let unit_code = reed_solomon_encode_fft(Kc, Nc, identity, Kc, N);
    assert_eq!(unit_code.len(), Kc * N);
    let parity_matrix = &unit_code[Kc * Kc..];
 
    // Parity row r = sum_k parity_matrix[r][k] * (message row k).
    // Each task streams through contiguous message rows.
    let parity_rows: Vec<Vec<Fp>> = (0..n_parity)
        .into_par_iter()
        .map(|r| {
            let mut row = vec![Fp::ZERO; ell_hat];
            for k in 0..Kc {
                let m = parity_matrix[r * Kc + k];
                let src = &x[k * ell_hat..(k + 1) * ell_hat];
                for (dst, s) in row.iter_mut().zip(src) {
                    *dst += m * *s;
                }
            }
            row
        })
        .collect();
 
    // The code is systematic: the first Kc output rows are the input itself.
    let mut out: Vec<Fp> = Vec::with_capacity(ell_hat * N);
    out.extend_from_slice(&x[..Kc * ell_hat]);
    for row in parity_rows {
        out.extend(row);
    }
    out
}


#[cfg(test)]
mod test {
    use std::sync::Once;

use swanky_field::{FiniteField, FiniteRing, PrimeFiniteField};
    use swanky_field_ff_primes::{Frs127p, F128p, F256p, F32p, F384p, F400p, F61p, F64p};
    use swanky_field_fft::{fft2, fft2_inverse};

    use super::compute_nth_root_of_unity;

    static INIT: Once = Once::new();
    fn init_logger() {
        INIT.call_once(|| {
            let _ =
                env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info"))
                    .try_init();
        });
    }

    /// Just checking the basic kth root of unity
    fn test_root_of_unity<Fp>()
    where
        Fp: FiniteField + PrimeFiniteField + swanky_field_fft::FieldForFFT<2>,
        <Fp as TryFrom<u128>>::Error: std::fmt::Debug,
    {

        // if log-level `RUST_LOG` not already set, then set to info
        init_logger();
        
        let n = 16;
        let omega: Fp = compute_nth_root_of_unity(n);
        // alpha ^ (prime_mod-1 / k) = omega, for any k that divides prime_mod-1, and omega is the root of unity
        // and omega ^ n = 1, is the n^th root of unity
        debug_assert_eq!(omega.pow(n as u128), Fp::ONE);
    }

    #[test]
    fn reed_solomon_matrix_path_matches_fft_path() {
        use super::{reed_solomon_encode, reed_solomon_encode_fft};
        use crate::parameters::{KC, NC};
        use rand::Rng;
 
        fn check<Fp>()
        where
            Fp: PrimeFiniteField + swanky_field_fft::FieldForFFT<2>,
            <Fp as TryFrom<u128>>::Error: std::fmt::Debug,
        {
            let ell_hat = 100; // > 2 * KC, so the matrix path is taken
            let mut rng = rand::thread_rng();
            let x: Vec<Fp> = (0..KC * ell_hat)
                .map(|_| Fp::try_from(rng.gen_range(0..1u128 << 31)).unwrap())
                .collect();
            let a = reed_solomon_encode(KC, NC, x.clone(), ell_hat, NC);
            let b = reed_solomon_encode_fft(KC, NC, x, ell_hat, NC);
            assert!(a == b);
        }
        check::<F64p>();
        check::<F128p>();
        check::<F256p>();
    }

    #[test]
    fn test_root_of_unity_f32p() {
        test_root_of_unity::<F32p>();
    }
    #[test]
    fn test_root_of_unity_f64p() {
        test_root_of_unity::<F64p>();
    }
    #[test]
    fn test_root_of_unity_frs127p() {
        test_root_of_unity::<Frs127p>();
    }
    #[test]
    fn test_root_of_unity_f128p() {
        test_root_of_unity::<F128p>();
    }
    #[test]
    fn test_root_of_unity_f256p() {
        test_root_of_unity::<F256p>();
    }
}

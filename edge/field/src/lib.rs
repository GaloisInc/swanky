//! This crate contains base types and traits for finite fields.
//!
//! See [`FiniteField`] and [`FiniteRing`] to get started.
#![deny(missing_docs)]

mod error;
mod field;
mod ring;
pub use error::BiggerThanModulus;
pub use field::{
    Degree, DegreeModulo, FiniteField, IsSubFieldOf, PrimeFiniteField, StatisticallySecureField,
    standard_bit_decomposition,
};
pub use ring::{FiniteRing, IsSubRingOf};

/// Dependent crates might not neccessarily depend on `num_traits`, for example,
/// themselves. Nonetheless, macros written in _this_ crate need to be able to
/// access these crates, even when those macros are invoked from other crates.
/// To solve this problem, we re-export the crates that our macros need.
#[doc(hidden)]
pub mod __macro_export {
    pub use num_traits;
    pub use rand;
    pub use swanky_serialization;
}

//! Utilities which can be used for testing finite field and finite ring implementations.
//!
//! The `test_field!` macro is the main macro of this crate.

#![deny(missing_docs)]
/// Dependent crates might not neccessarily depend on `proptest`, for example, themsevles.
/// Nonetheless, macros written in _this_ crate need to be able to access `proptest`, even when
/// those macros are invoked from other crates. To solve this problem, we re-export the crates that
/// our macros need.
#[doc(hidden)]
pub mod __internal_macro_exports {
    pub use criterion;
    pub use hybrid_array;
    pub use proptest;
    pub use rand;
    pub use swanky_field_traits;
    pub use swanky_polynomial;
    pub use swanky_rng;
    pub use swanky_serialization;
}

mod bench;
mod field;
mod ring;
pub use field::*;
pub use ring::*;

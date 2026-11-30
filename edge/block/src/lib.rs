#![deny(missing_docs)]
//! 128-, 256- and 512-bit blocks of data.

mod block256;
pub use block256::Block256;

mod block512;
pub use block512::Block512;

#![no_std]
#![doc = include_str!("../README.md")]
#![forbid(unsafe_op_in_unsafe_fn)]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

pub mod alg;
pub mod authdata;
pub mod authenticator;
pub mod base64url;
pub mod cbor;
pub mod clientdata;
pub mod cose;
pub mod ct;
pub mod error;
pub mod json;
pub mod keccak;
pub mod mldsa;
pub mod response;
pub mod server;

pub use alg::Alg;
pub use error::{Error, ErrorCode};

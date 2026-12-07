#![allow(clippy::module_inception)]
//! Experimental wallet-key derivation and signing adapters.
//!
//! These adapters are separate from the core identity/signing/encryption model and
//! should not be treated as audited production custody software.
pub mod bitcoin;
pub mod ethereum;
pub mod solana;
pub mod types;
pub mod utils;

pub use bitcoin::bitcoin::*;
pub use bitcoin::constants::*;
pub use bitcoin::types::*;
pub use ethereum::constants::*;
pub use ethereum::ethereum::*;
pub use ethereum::types::*;
pub use solana::constants::*;
pub use solana::solana::*;
pub use solana::types::*;
pub use types::*;

//! KanaTEE core — software Trusted Execution Environment primitives for the
//! Knox-tripped SM-J610F.

pub mod api;
pub mod crypto;
pub mod error;
pub mod gatekeeper;
pub mod hat;
pub mod hex;
pub mod keymaster;
pub mod keyring;
pub mod sealing;

pub use error::{KanaError, Result};

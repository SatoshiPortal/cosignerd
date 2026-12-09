//! A cosigner that signs no output twice.
//!
//! This cosigner cosigns bitcoin transactions with ephemeral keys. There are two guarantees:
//! no ephemeral key produces two signatures for the same outpoint (no competing spends), and
//! the ephemeral key is deleted once all signatures are produced.
//!
//! The cosigner provides an attestation, signed by its identity key, for every output key it
//! signed under.

pub mod api;
pub mod auth;
pub mod config;
pub mod db;
pub mod schema;
pub mod session;
pub mod store;

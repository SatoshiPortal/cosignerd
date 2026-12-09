//! OpenAPI schemas for what utoipa can't derive from the Rust types: foreign types, and the
//! attestation, a struct sent as a hex string. Fields name them with `#[schema(value_type = ...)]`.

use utoipa::ToSchema;

/// Compressed secp256k1 public key, 33 bytes as hex.
#[derive(ToSchema)]
#[schema(
	pattern = "^0[23][0-9a-f]{64}$",
	examples("02bbaeff9dc50394a21886a2cf2018fce2e3a215032ba4f0ff9bb7b37c52614605"),
)]
pub struct PublicKey(pub String);

/// BIP340 signature, 64 bytes as hex.
#[derive(ToSchema)]
#[schema(pattern = "^[0-9a-f]{128}$")]
pub struct SchnorrSignature(pub String);

/// MuSig2 public nonce, 66 bytes as hex.
#[derive(ToSchema)]
#[schema(pattern = "^[0-9a-f]{132}$")]
pub struct PublicNonce(pub String);

/// MuSig2 aggregate of every signer's public nonce, 66 bytes as hex.
#[derive(ToSchema)]
#[schema(pattern = "^[0-9a-f]{132}$")]
pub struct AggregatedNonce(pub String);

/// MuSig2 partial signature, 32 bytes as hex.
#[derive(ToSchema)]
#[schema(pattern = "^[0-9a-f]{64}$")]
pub struct PartialSignature(pub String);

/// Consensus-encoded transaction as hex.
#[derive(ToSchema)]
#[schema(pattern = "^([0-9a-f]{2})+$")]
pub struct Transaction(pub String);

/// A transaction output, as rust-bitcoin serializes it.
#[derive(ToSchema)]
pub struct TxOut {
	/// Satoshis.
	pub value: u64,
	/// Script as hex.
	#[schema(pattern = "^([0-9a-f]{2})*$")]
	pub script_pubkey: String,
}

/// A cosigner's BIP340 signature, by its identity key, over the tagged hash
/// `snot/attestation/output-key/v1` of a 32 byte x-only taproot output key. It says that one of
/// the keys aggregated into that output key was the ephemeral key of one of the cosigner's
/// sessions, that the key signed only what the session asked for, and that it is deleted.
/// Nothing beyond what was presigned can spend through the key path of that output key.
///
/// Hex of `version(1) || cosigner_pubkey(33) || taproot_output_key(32) || signature(64)`,
/// version 1. Tagged hashes are BIP340's, `SHA256(SHA256(tag) || SHA256(tag) || data)`.
#[derive(ToSchema)]
#[schema(
	pattern = "^01[0-9a-f]{258}$",
	examples(
		"0102989c0b76cb563971fdc9bef31ec06c3560f3249d6ee9e5d83c57625596e05f6f1b84c5567b12\
		6440995d3ed5aaba0565d71e1834604819ff9c17f5e9d5dd078fa648d73493dd655c1f13397075ae\
		d9299e8a975ddbb94d86c0c2d4c7928627c117a6a8546127ffcad16d55a97c904671a1bc9b8ed5e1\
		a23b1cf12f3b04437437"
	),
)]
pub struct SnotOutputKeyAttestation(pub String);

use serde::{Deserialize, Serialize};

use crate::attestation::SnotOutputKeyAttestation;
use crate::secp::musig::{PartialSignature, PublicNonce};
use crate::secp::PublicKey;

pub use crate::sighash::{CosignRequest, SigSpec, SighashType, Tweak};

/// What a cosigner publishes about itself, at `/api/v1/info` and `/.well-known/snot`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct Info {
	/// Where this cosigner is reachable; the registry checks `https://<domain>/.well-known/snot`.
	#[cfg_attr(feature = "utoipa", schema(example = "cosigner.example.org"))]
	pub domain: String,
	/// The public half of the cosigner's identity key.
	#[cfg_attr(feature = "utoipa", schema(value_type = crate::openapi::PublicKey))]
	pub cosigner_pubkey: PublicKey,
}

/// What a coordinator may ask of one session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct SessionLimits {
	/// A session is dropped this long after it was opened, signed or not.
	pub session_ttl_secs: u64,
	/// Most nonces a session may ask for, one per sighash it will sign.
	#[cfg_attr(feature = "utoipa", schema(minimum = 1))]
	pub max_nonces: usize,
	/// Largest cosign request body accepted.
	pub max_cosign_body_bytes: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct CreateSession {
	/// How many sighashes this session may sign at most, capped at the cosigner's `max_nonces`.
	#[serde(default = "one")]
	#[cfg_attr(feature = "utoipa", schema(minimum = 1, default = 1))]
	pub nb_nonces: usize,
	/// Request a portable commitment to this particular refresh attempt.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub refresh_v1: Option<crate::refresh::RefreshAttempt>,
}

fn one() -> usize {
	1
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct SessionCreated {
	/// The session's ephemeral key, deleted once the session signed or ended.
	#[cfg_attr(feature = "utoipa", schema(value_type = crate::openapi::PublicKey))]
	pub session_pubkey: PublicKey,
	/// `nb_nonces` MuSig2 public nonces. Nonce `i` signs `sigs[i]` of the cosign request.
	#[cfg_attr(feature = "utoipa", schema(value_type = Vec<crate::openapi::PublicNonce>))]
	pub nonces: Vec<PublicNonce>,
	/// Present when the request included refresh_v1.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub refresh_v1: Option<crate::refresh::RefreshCommitment>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct CosignResponse {
	/// One per `sigs` entry, same order.
	#[cfg_attr(feature = "utoipa", schema(value_type = Vec<crate::openapi::PartialSignature>))]
	pub partial_sigs: Vec<PartialSignature>,
	/// One per distinct taproot output key signed under.
	#[cfg_attr(
		feature = "utoipa",
		schema(value_type = Vec<crate::openapi::SnotOutputKeyAttestation>)
	)]
	pub attestations: Vec<SnotOutputKeyAttestation>,
}

/// `created` until the session signs, then `signed`. `aborted` ran out its lifetime without
/// signing. `poisoned` lost its state to an internal error and never signs. Only a `created`
/// session still holds its ephemeral key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[serde(rename_all = "kebab-case")]
pub enum StateName {
	Created,
	Signed,
	Aborted,
	Poisoned,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct SessionStatus {
	#[cfg_attr(feature = "utoipa", schema(value_type = crate::openapi::PublicKey))]
	pub session_pubkey: PublicKey,
	pub state: StateName,
	/// One per distinct taproot output key signed under, once the session is `signed`.
	#[cfg_attr(
		feature = "utoipa",
		schema(value_type = Option<Vec<crate::openapi::SnotOutputKeyAttestation>>)
	)]
	pub attestations: Option<Vec<SnotOutputKeyAttestation>>,
}

/// The body of every error answer. The HTTP status says what kind of error it is.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct ErrorResponse {
	pub message: String,
}

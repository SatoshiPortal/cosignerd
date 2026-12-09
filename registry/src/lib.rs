//! Registry of cosigners keyed by domain.
//!
//! A registration is accepted when two independent checks pass: the domain publishes the
//! pubkey at `https://<domain>/.well-known/snot`, and the cosigner, which MUST be
//! served at `https://<domain>/api/v1`, answers a fresh challenge with a signature by that
//! pubkey bound to the domain. The first check shows control of the domain, the second
//! control of the key.

#[cfg(feature = "server")]
pub mod api;
#[cfg(feature = "server")]
pub mod config;
#[cfg(feature = "server")]
pub mod db;
#[cfg(feature = "server")]
pub mod health;
#[cfg(feature = "server")]
pub mod schema;
#[cfg(feature = "server")]
pub mod verify;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use snot_protocol::attestation::SnotOutputKeyAttestation;
use snot_protocol::secp::PublicKey;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct RegisterRequest {
	#[cfg_attr(feature = "utoipa", schema(value_type = snot_protocol::openapi::PublicKey))]
	pub pubkey: PublicKey,
	/// Host name, optionally with a port. Trimmed, lower-cased and without port 443 before use.
	#[cfg_attr(feature = "utoipa", schema(example = "cosigner.example.org"))]
	pub domain: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct Cosigner {
	#[cfg_attr(feature = "utoipa", schema(value_type = snot_protocol::openapi::PublicKey))]
	pub pubkey: PublicKey,
	pub domain: String,
	pub registered_at: DateTime<Utc>,
	/// Last successful registration of this pubkey.
	pub updated_at: DateTime<Utc>,
	/// Result of the registry's last health check: the domain still publishes the registered
	/// pubkey and the cosigner behind it answers a challenge with it. None until the first check.
	pub healthy: Option<bool>,
	pub checked_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::IntoParams))]
#[cfg_attr(feature = "utoipa", into_params(parameter_in = Query))]
pub struct CosignerQuery {
	/// Only this domain, normalised like a registration.
	pub domain: Option<String>,
	/// Only this pubkey.
	#[cfg_attr(feature = "utoipa", param(value_type = Option<snot_protocol::openapi::PublicKey>))]
	pub pubkey: Option<PublicKey>,
	/// Page size. Values outside the range are clamped.
	#[cfg_attr(feature = "utoipa", param(default = 100, minimum = 1, maximum = 1000))]
	pub limit: Option<i64>,
	/// Opaque token from the previous page's `next_cursor`.
	pub cursor: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct VerifyAttestation {
	#[cfg_attr(
		feature = "utoipa",
		schema(value_type = snot_protocol::openapi::SnotOutputKeyAttestation)
	)]
	pub attestation: SnotOutputKeyAttestation,
}

/// `valid` is the conjunction of the two checks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct AttestationVerdict {
	/// Both checks passed.
	pub valid: bool,
	/// The signature verifies against `cosigner_pubkey` over the attestation's own fields.
	pub signature_valid: bool,
	/// `cosigner_pubkey` is a registered cosigner.
	pub registered: bool,
	pub cosigner: Option<Cosigner>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct CosignerPage {
	pub cosigners: Vec<Cosigner>,
	/// Pass as `cursor` to get the next page. None when this was the last page.
	pub next_cursor: Option<String>,
}

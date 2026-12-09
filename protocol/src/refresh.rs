//! Authenticated reservation of a MuSig session for one refresh attempt.
//! The resulting public commitment is evidence of readiness. A wallet must
//! also verify the funded VTXO's signed path and the daemon's output receipts.

use bitcoin::hashes::{sha256, Hash, HashEngine};
use serde::{Deserialize, Serialize};

use crate::crypto::{tagged_engine, Hex32};
use crate::secp::musig::PublicNonce;
use crate::secp::{schnorr, Keypair, PublicKey};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct RefreshAttempt {
	/// Consensus byte order of the chain's genesis block hash.
	pub genesis_hash: Hex32,
	/// A fresh, random 32-byte identifier for each attempt, including retries.
	pub attempt_id: Hex32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct RefreshCommitment {
	pub nonce_digest: Hex32,
	#[cfg_attr(feature = "utoipa", schema(value_type = crate::openapi::SchnorrSignature))]
	pub identity_signature: schnorr::Signature,
	#[cfg_attr(feature = "utoipa", schema(value_type = crate::openapi::SchnorrSignature))]
	pub session_signature: schnorr::Signature,
}

impl RefreshCommitment {
	/// Hash the ordered fixed-size nonce encodings so an offline verifier can
	/// retain a fixed-size receipt while the captain checks the whole batch.
	pub fn nonce_digest(nonces: &[PublicNonce]) -> Hex32 {
		let mut e = tagged_engine("snot/refresh/nonces/v1");
		e.input(&(nonces.len() as u64).to_le_bytes());
		for nonce in nonces {
			e.input(&nonce.serialize());
		}
		Hex32(sha256::Hash::from_engine(e).to_byte_array())
	}

	fn message(
		attempt: RefreshAttempt, coordinator: PublicKey, identity: PublicKey,
		session: PublicKey, nonce_digest: Hex32,
	) -> [u8; 32] {
		let mut e = tagged_engine("snot/refresh/session/v1");
		e.input(&attempt.genesis_hash.0);
		e.input(&attempt.attempt_id.0);
		e.input(&coordinator.serialize());
		e.input(&identity.serialize());
		e.input(&session.serialize());
		e.input(&nonce_digest.0);
		sha256::Hash::from_engine(e).to_byte_array()
	}

	pub fn sign(
		attempt: RefreshAttempt, coordinator: PublicKey, identity: &Keypair,
		session: &Keypair, nonces: &[PublicNonce],
	) -> Self {
		let nonce_digest = Self::nonce_digest(nonces);
		let msg = Self::message(attempt, coordinator, identity.public_key(), session.public_key(), nonce_digest);
		Self {
			nonce_digest,
			identity_signature: identity.sign_schnorr(&msg),
			session_signature: session.sign_schnorr(&msg),
		}
	}

	/// Verify the binding using the expected identity and attempt. At
	/// reservation time also compare nonce_digest to the received nonces.
	pub fn verify(
		&self, attempt: RefreshAttempt, coordinator: PublicKey, identity: PublicKey, session: PublicKey,
	) -> bool {
		let identity_key = identity.x_only_public_key().0;
		let session_key = session.x_only_public_key().0;
		let coordinator_key = coordinator.x_only_public_key().0;
		if identity_key == session_key || identity_key == coordinator_key || session_key == coordinator_key {
			return false;
		}
		let msg = Self::message(attempt, coordinator, identity, session, self.nonce_digest);
		self.identity_signature.verify(&msg, &identity_key).is_ok()
			&& self.session_signature.verify(&msg, &session_key).is_ok()
	}
}

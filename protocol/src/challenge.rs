use bitcoin::hashes::{sha256, Hash, HashEngine};
use serde::{Deserialize, Serialize};

use crate::crypto::{input_domain, tagged_engine, Hex32};
use crate::secp::{schnorr, Keypair, PublicKey};

pub const TAG: &str = "snot/challenge/v1";

pub fn message(domain: &str, challenge: Hex32) -> [u8; 32] {
	let mut e = tagged_engine(TAG);
	input_domain(&mut e, domain);
	e.input(&challenge.0);
	sha256::Hash::from_engine(e).to_byte_array()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct ChallengeRequest {
	/// Random, chosen by the verifier.
	pub challenge: Hex32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct ChallengeResponse {
	#[cfg_attr(feature = "utoipa", schema(value_type = crate::openapi::SchnorrSignature))]
	pub signature: schnorr::Signature,
}

impl ChallengeResponse {
	pub fn sign(identity: &Keypair, domain: &str, challenge: Hex32) -> Self {
		ChallengeResponse { signature: identity.sign_schnorr(&message(domain, challenge)) }
	}

	pub fn verify(&self, identity: &PublicKey, domain: &str, challenge: Hex32) -> bool {
		self.signature.verify(&message(domain, challenge), &identity.x_only_public_key().0).is_ok()
	}
}

#[cfg(test)]
mod test {
	use super::*;

	#[test]
	fn signature_binds_key_domain_and_challenge() {
		let kp = Keypair::from_secret_bytes([7u8; 32]).unwrap();
		let other = Keypair::from_secret_bytes([8u8; 32]).unwrap().public_key();
		let c = Hex32([1u8; 32]);
		let r = ChallengeResponse::sign(&kp, "a.example", c);
		assert!(r.verify(&kp.public_key(), "a.example", c));
		assert!(!r.verify(&other, "a.example", c));
		assert!(!r.verify(&kp.public_key(), "b.example", c));
		assert!(!r.verify(&kp.public_key(), "a.example", Hex32([2u8; 32])));
	}
}

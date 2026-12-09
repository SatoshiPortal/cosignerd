//! A coordinator signs every request that opens a session or cosigns. The key it signs with
//! is who the session belongs to, and what a cosigner that serves only some coordinators
//! knows them by. The signature travels in the [HEADER] header as
//! `<coordinator_pubkey>:<timestamp>:<signature>` and commits to the cosigner's domain, the time,
//! the method, the path and the body.

use std::fmt;
use std::str::FromStr;

use bitcoin::hashes::{sha256, Hash, HashEngine};

use crate::crypto::{input_str, tagged_engine};
use crate::secp::{schnorr, Keypair, PublicKey};

pub const TAG: &str = "snot/coordinator/v1";
pub const HEADER: &str = "snot-coordinator";

/// `path` is the API path on the cosigner, such as `/api/v1/session`, without scheme, host
/// or query.
pub fn message(domain: &str, timestamp: u64, method: &str, path: &str, body: &[u8]) -> [u8; 32] {
	let mut e = tagged_engine(TAG);
	input_str(&mut e, domain);
	e.input(&timestamp.to_le_bytes());
	input_str(&mut e, method);
	input_str(&mut e, path);
	e.input(sha256::Hash::hash(body).as_byte_array());
	sha256::Hash::from_engine(e).to_byte_array()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CoordinatorSignature {
	pub coordinator_pubkey: PublicKey,
	/// Unix time in seconds.
	pub timestamp: u64,
	pub signature: schnorr::Signature,
}

impl CoordinatorSignature {
	pub fn sign(
		key: &Keypair,
		timestamp: u64,
		domain: &str,
		method: &str,
		path: &str,
		body: &[u8],
	) -> CoordinatorSignature {
		CoordinatorSignature {
			coordinator_pubkey: key.public_key(),
			timestamp,
			signature: key.sign_schnorr(&message(domain, timestamp, method, path, body)),
		}
	}

	pub fn verify(&self, domain: &str, method: &str, path: &str, body: &[u8]) -> bool {
		let msg = message(domain, self.timestamp, method, path, body);
		self.signature.verify(&msg, &self.coordinator_pubkey.x_only_public_key().0).is_ok()
	}
}

impl fmt::Display for CoordinatorSignature {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		write!(f, "{}:{}:{}", self.coordinator_pubkey, self.timestamp, self.signature)
	}
}

#[derive(Debug, thiserror::Error)]
#[error("expected <coordinator_pubkey>:<timestamp>:<signature>")]
pub struct ParseError;

impl FromStr for CoordinatorSignature {
	type Err = ParseError;
	fn from_str(s: &str) -> Result<Self, ParseError> {
		let mut parts = s.trim().split(':');
		let (Some(pubkey), Some(timestamp), Some(signature), None) =
			(parts.next(), parts.next(), parts.next(), parts.next())
		else {
			return Err(ParseError);
		};
		Ok(CoordinatorSignature {
			coordinator_pubkey: pubkey.parse().map_err(|_| ParseError)?,
			timestamp: timestamp.parse().map_err(|_| ParseError)?,
			signature: signature.parse().map_err(|_| ParseError)?,
		})
	}
}

#[cfg(test)]
mod test {
	use super::*;

	#[test]
	fn signature_binds_every_field() {
		let kp = Keypair::from_secret_bytes([7u8; 32]).unwrap();
		let s =
			CoordinatorSignature::sign(&kp, 1000, "a.example", "POST", "/api/v1/session", b"{}");
		assert!(s.verify("a.example", "POST", "/api/v1/session", b"{}"));
		assert!(!s.verify("b.example", "POST", "/api/v1/session", b"{}"));
		assert!(!s.verify("a.example", "GET", "/api/v1/session", b"{}"));
		assert!(!s.verify("a.example", "POST", "/api/v1/session/x/cosign", b"{}"));
		assert!(!s.verify("a.example", "POST", "/api/v1/session", b"{ }"));
		let later = CoordinatorSignature { timestamp: 1001, ..s };
		assert!(!later.verify("a.example", "POST", "/api/v1/session", b"{}"));
		let other = Keypair::from_secret_bytes([8u8; 32]).unwrap().public_key();
		let stolen = CoordinatorSignature { coordinator_pubkey: other, ..s };
		assert!(!stolen.verify("a.example", "POST", "/api/v1/session", b"{}"));
	}

	#[test]
	fn header_form_round_trips() {
		let kp = Keypair::from_secret_bytes([7u8; 32]).unwrap();
		let s = CoordinatorSignature::sign(&kp, 1000, "a.example", "POST", "/api/v1/session", b"");
		assert_eq!(s.to_string().parse::<CoordinatorSignature>().unwrap(), s);
		assert!("".parse::<CoordinatorSignature>().is_err());
		assert!(format!("{}:", s).parse::<CoordinatorSignature>().is_err());
		let bad_timestamp = s.to_string().replacen(":1000:", ":x:", 1);
		assert!(bad_timestamp.parse::<CoordinatorSignature>().is_err());
	}
}

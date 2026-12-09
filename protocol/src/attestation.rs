use std::collections::HashSet;
use std::fmt;
use std::str::FromStr;

use bitcoin::hashes::{sha256, Hash, HashEngine};
use bitcoin::hex::{DisplayHex, FromHex, HexToBytesError};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::crypto::tagged_engine;
use crate::secp::{schnorr, Keypair, PublicKey, XOnlyPublicKey};

pub const TAG: &str = "snot/attestation/output-key/v1";

pub fn message(taproot_output_key: &XOnlyPublicKey) -> [u8; 32] {
	let mut e = tagged_engine(TAG);
	e.input(&taproot_output_key.to_byte_array());
	sha256::Hash::from_engine(e).to_byte_array()
}

/// A cosigner's word, signed with its identity key, that one of the keys aggregated into
/// `taproot_output_key` was the ephemeral key of one of its sessions, that this key signed only
/// what the session asked for, and that it is deleted. Nothing beyond what was presigned can
/// ever spend through the key path of `taproot_output_key`.
///
/// `cosigner_pubkey` is the public half of the cosigner's identity key. `taproot_output_key` is
/// the tweaked output key of the taproot output being spent, not the session's key.
///
/// Encoded as `version || cosigner_pubkey || taproot_output_key || signature`, as hex in its string
/// form and in JSON.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnotOutputKeyAttestation {
	pub cosigner_pubkey: PublicKey,
	pub taproot_output_key: XOnlyPublicKey,
	pub signature: schnorr::Signature,
}

const VERSION: u8 = 1;
const LEN: usize = 1 + 33 + 32 + 64;

impl SnotOutputKeyAttestation {
	pub fn sign(identity_key: &Keypair, taproot_output_key: XOnlyPublicKey) -> Self {
		SnotOutputKeyAttestation {
			cosigner_pubkey: identity_key.public_key(),
			taproot_output_key,
			signature: identity_key.sign_schnorr(&message(&taproot_output_key)),
		}
	}

	/// One attestation per distinct key, in the order each key first appears;
	/// `taproot_output_keys` may repeat.
	pub fn sign_all(identity_key: &Keypair, taproot_output_keys: &[XOnlyPublicKey]) -> Vec<Self> {
		let mut seen = HashSet::with_capacity(taproot_output_keys.len());
		taproot_output_keys
			.iter()
			.filter(|k| seen.insert(**k))
			.map(|k| Self::sign(identity_key, *k))
			.collect()
	}

	pub fn verify(&self) -> bool {
		let key = self.cosigner_pubkey.x_only_public_key().0;
		self.signature.verify(&message(&self.taproot_output_key), &key).is_ok()
	}

	pub fn serialize(&self) -> Vec<u8> {
		let mut v = Vec::with_capacity(LEN);
		v.push(VERSION);
		v.extend_from_slice(&self.cosigner_pubkey.serialize());
		v.extend_from_slice(&self.taproot_output_key.to_byte_array());
		v.extend_from_slice(&self.signature.to_byte_array());
		v
	}

	pub fn deserialize(b: &[u8]) -> Result<Self, ParseError> {
		if b.len() != LEN {
			return Err(ParseError::Length(b.len()));
		}
		if b[0] != VERSION {
			return Err(ParseError::Version(b[0]));
		}
		Ok(SnotOutputKeyAttestation {
			cosigner_pubkey: PublicKey::from_slice(&b[1..34]).map_err(|_| ParseError::Key)?,
			taproot_output_key: XOnlyPublicKey::from_byte_array(b[34..66].try_into().unwrap())
				.map_err(|_| ParseError::Key)?,
			signature: schnorr::Signature::from_byte_array(b[66..].try_into().unwrap()),
		})
	}
}

#[derive(Debug, thiserror::Error)]
pub enum ParseError {
	#[error("invalid hex: {0}")]
	Hex(#[from] HexToBytesError),
	#[error("expected {LEN} bytes, got {0}")]
	Length(usize),
	#[error("unknown attestation version {0}")]
	Version(u8),
	#[error("invalid public key")]
	Key,
}

impl fmt::Display for SnotOutputKeyAttestation {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		write!(f, "{}", self.serialize().as_hex())
	}
}

impl FromStr for SnotOutputKeyAttestation {
	type Err = ParseError;
	fn from_str(s: &str) -> Result<Self, ParseError> {
		Self::deserialize(&Vec::<u8>::from_hex(s)?)
	}
}

impl Serialize for SnotOutputKeyAttestation {
	fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
		s.collect_str(self)
	}
}

impl<'de> Deserialize<'de> for SnotOutputKeyAttestation {
	fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
		String::deserialize(d)?.parse().map_err(serde::de::Error::custom)
	}
}

#[cfg(test)]
mod test {
	use super::*;

	fn key(seed: u8) -> XOnlyPublicKey {
		Keypair::from_secret_bytes([seed; 32]).unwrap().x_only_public_key().0
	}

	#[test]
	fn signature_binds_the_taproot_output_key() {
		let kp = Keypair::from_secret_bytes([7u8; 32]).unwrap();
		let mut a = SnotOutputKeyAttestation::sign(&kp, key(1));
		assert!(a.verify());
		a.taproot_output_key = key(2);
		assert!(!a.verify());
	}

	#[test]
	fn one_attestation_per_taproot_output_key() {
		let kp = Keypair::from_secret_bytes([7u8; 32]).unwrap();
		let all = SnotOutputKeyAttestation::sign_all(&kp, &[key(1), key(2), key(1)]);
		assert!(all.iter().all(|a| a.verify()));
		let keys = all.iter().map(|a| a.taproot_output_key).collect::<Vec<_>>();
		assert_eq!(keys, vec![key(1), key(2)]);
	}

	#[test]
	fn pinned_string_parses_and_verifies() {
		let a: SnotOutputKeyAttestation = concat!(
			"0102989c0b76cb563971fdc9bef31ec06c3560f3249d6ee9e5d83c57625596e05f6f1b84c5567b12",
			"6440995d3ed5aaba0565d71e1834604819ff9c17f5e9d5dd078fa648d73493dd655c1f13397075ae",
			"d9299e8a975ddbb94d86c0c2d4c7928627c117a6a8546127ffcad16d55a97c904671a1bc9b8ed5e1",
			"a23b1cf12f3b04437437",
		).parse().unwrap();
		assert!(a.verify());
		assert_eq!(a.cosigner_pubkey, Keypair::from_secret_bytes([7u8; 32]).unwrap().public_key());
		assert_eq!(a.taproot_output_key, key(1));
	}

	#[test]
	fn string_form_round_trips_and_damage_fails() {
		let kp = Keypair::from_secret_bytes([7u8; 32]).unwrap();
		let a = SnotOutputKeyAttestation::sign(&kp, key(1));
		let s = a.to_string();
		assert_eq!(s.parse::<SnotOutputKeyAttestation>().unwrap(), a);
		assert_eq!(serde_json::to_value(&a).unwrap(), serde_json::Value::String(s.clone()));
		let json = serde_json::Value::String(s.clone());
		assert_eq!(serde_json::from_value::<SnotOutputKeyAttestation>(json).unwrap(), a);

		assert!(s[2..].parse::<SnotOutputKeyAttestation>().is_err(), "too short");
		assert!(format!("zz{}", &s[2..]).parse::<SnotOutputKeyAttestation>().is_err(), "not hex");

		let mut damaged = s.into_bytes();
		let last = damaged.len() - 1;
		damaged[last] = if damaged[last] == b'0' { b'1' } else { b'0' };
		let damaged = String::from_utf8(damaged).unwrap();
		let damaged = damaged.parse::<SnotOutputKeyAttestation>().unwrap();
		assert!(!damaged.verify(), "a damaged signature parses but does not verify");
	}
}

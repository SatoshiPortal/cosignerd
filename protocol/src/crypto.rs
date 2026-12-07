use std::fmt;

use bitcoin::hashes::{sha256, Hash, HashEngine};
use bitcoin::hex::{DisplayHex, FromHex};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// 32 bytes as hex.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "utoipa", schema(value_type = String, pattern = "^[0-9a-f]{64}$"))]
pub struct Hex32(pub [u8; 32]);

impl fmt::Debug for Hex32 {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		write!(f, "{}", self.0.as_hex())
	}
}

impl fmt::Display for Hex32 {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		write!(f, "{}", self.0.as_hex())
	}
}

impl Serialize for Hex32 {
	fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
		s.collect_str(&self.0.as_hex())
	}
}

impl<'de> Deserialize<'de> for Hex32 {
	fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
		let s = String::deserialize(d)?;
		<[u8; 32]>::from_hex(&s).map(Hex32).map_err(serde::de::Error::custom)
	}
}

pub type Sighash = Hex32;

pub fn tagged_engine(tag: &str) -> sha256::HashEngine {
	let tag_hash = sha256::Hash::hash(tag.as_bytes());
	let mut e = sha256::Hash::engine();
	e.input(tag_hash.as_byte_array());
	e.input(tag_hash.as_byte_array());
	e
}

/// Length-prefixed, so adjacent strings can't run into each other.
pub fn input_str(e: &mut sha256::HashEngine, s: &str) {
	e.input(&(s.len() as u64).to_le_bytes());
	e.input(s.as_bytes());
}

pub fn input_domain(e: &mut sha256::HashEngine, domain: &str) {
	input_str(e, domain);
}

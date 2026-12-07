use bitcoin::hashes::Hash;
use bitcoin::sighash::{Prevouts, SighashCache};
use bitcoin::taproot::{TapNodeHash, TapTweakHash};
use bitcoin::{TapSighashType, Transaction, TxOut};
use serde::{Deserialize, Serialize};

use crate::crypto::{Hex32, Sighash};
use crate::secp::musig::{AggregatedNonce, KeyAggCache};
use crate::secp::{PublicKey, Scalar};

// Only taproot key-path spends (BIP341 key spend, BIP340 signature) are supported.
// Segwit v0, legacy and taproot script-path inputs are rejected because MuSig2
// produces a single schnorr signature for the aggregate key and nothing else.
// A SigSpec must list the prevouts of every input of its transaction, since the
// taproot sighash commits to all of them.

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct CosignRequest {
	#[serde(with = "tx_hex")]
	#[cfg_attr(feature = "utoipa", schema(value_type = Vec<crate::openapi::Transaction>))]
	pub transactions: Vec<Transaction>,
	/// At most `nb_nonces` entries.
	#[cfg_attr(feature = "utoipa", schema(min_items = 1))]
	pub sigs: Vec<SigSpec>,
}

/// One signature: which input of which transaction, and the MuSig2 signer set for it.
/// The order of `pubkeys` is the key aggregation order and defines the aggregate key;
/// nothing is sorted here. `agg_nonce` aggregates the public nonce of every signer, the
/// cosigner's own included, as the untrusted nonce aggregator of BIP327 computes it: a
/// wrong one only yields a signature that does not verify.
///
/// A field this version does not know is refused, not skipped: `sighash_type` and `tweak` have
/// defaults, so a misspelt one would otherwise be signed as if it had not been sent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct SigSpec {
	/// Index into `transactions`.
	pub tx_index: usize,
	/// Index of the signed input in that transaction.
	pub input_index: usize,
	/// One per input of the transaction, in input order.
	#[cfg_attr(feature = "utoipa", schema(value_type = Vec<crate::openapi::TxOut>))]
	pub prevouts: Vec<TxOut>,
	/// `default` when omitted.
	#[serde(default)]
	pub sighash_type: SighashType,
	/// `none` when omitted.
	#[serde(default)]
	pub tweak: Tweak,
	/// Every key in the aggregate, in aggregation order, including the session's ephemeral key.
	#[cfg_attr(feature = "utoipa", schema(value_type = Vec<crate::openapi::PublicKey>))]
	pub pubkeys: Vec<PublicKey>,
	/// For `sigs[i]` it includes nonce `i` of the session.
	#[cfg_attr(feature = "utoipa", schema(value_type = crate::openapi::AggregatedNonce))]
	pub agg_nonce: AggregatedNonce,
}

/// BIP341 sighash type: `default` (0x00) or `all` (0x01).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[serde(rename_all = "kebab-case")]
pub enum SighashType {
	#[default]
	Default,
	All,
}

impl From<SighashType> for TapSighashType {
	fn from(t: SighashType) -> Self {
		match t {
			SighashType::Default => TapSighashType::Default,
			SighashType::All => TapSighashType::All,
		}
	}
}

/// How the aggregate key was tweaked: `none`, or BIP341 with an optional merkle root. The
/// tweaked key is the `taproot_output_key` of the attestation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub enum Tweak {
	#[default]
	None,
	Bip341 {
		merkle_root: Option<Hex32>,
	},
}

pub fn apply_tweak(cache: &mut KeyAggCache, tweak: &Tweak) -> Result<(), String> {
	match tweak {
		Tweak::None => Ok(()),
		Tweak::Bip341 { merkle_root } => {
			let internal = bitcoin::XOnlyPublicKey::from_slice(&cache.agg_pk().to_byte_array())
				.map_err(|e| e.to_string())?;
			let root = merkle_root.map(|h| TapNodeHash::from_byte_array(h.0));
			let t = TapTweakHash::from_key_and_tweak(internal, root).to_byte_array();
			let scalar = Scalar::from_be_bytes(t).map_err(|e| e.to_string())?;
			cache.pubkey_xonly_tweak_add(&scalar).map_err(|e| e.to_string())?;
			Ok(())
		},
	}
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Signable {
	pub sighash: Sighash,
	pub outpoint: bitcoin::OutPoint,
	pub tweak: Tweak,
}

#[derive(Debug, thiserror::Error)]
pub enum DataError {
	#[error("sig {0}: {1} prevouts given for {2} inputs")]
	PrevoutCount(usize, usize, usize),
	#[error("sig {0}: prevouts differ from sig {1} on the same transaction")]
	PrevoutConflict(usize, usize),
	#[error("sig {0}: transaction index {1} out of range")]
	TxIndex(usize, usize),
	#[error("sig {0}: input index {1} out of range")]
	InputIndex(usize, usize),
	#[error("sig {0}: sighash failed: {1}")]
	Sighash(usize, String),
	#[error("no sigs requested")]
	Empty,
	#[error("sig {0} and sig {1} both spend outpoint {2}")]
	DuplicateOutpoint(usize, usize, bitcoin::OutPoint),
}

mod tx_hex {
	use bitcoin::consensus::encode::{deserialize_hex, serialize_hex};
	use bitcoin::Transaction;
	use serde::{Deserialize, Deserializer, Serialize, Serializer};

	pub fn serialize<S: Serializer>(txs: &[Transaction], s: S) -> Result<S::Ok, S::Error> {
		txs.iter().map(serialize_hex).collect::<Vec<_>>().serialize(s)
	}

	pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<Transaction>, D::Error> {
		Vec::<String>::deserialize(d)?
			.iter()
			.map(|h| deserialize_hex(h).map_err(serde::de::Error::custom))
			.collect()
	}
}

pub fn validate(data: &CosignRequest) -> Result<(), DataError> {
	// A session with nothing to sign has no reason to exist.
	if data.sigs.is_empty() {
		return Err(DataError::Empty);
	}
	for (k, spec) in data.sigs.iter().enumerate() {
		let earlier = &data.sigs[..k];
		// The sig must point at a transaction and an input that exist.
		let tx = data.transactions.get(spec.tx_index).ok_or(DataError::TxIndex(k, spec.tx_index))?;
		if spec.input_index >= tx.input.len() {
			return Err(DataError::InputIndex(k, spec.input_index));
		}
		// The taproot sighash commits to the prevout of every input, so all of them are needed.
		if spec.prevouts.len() != tx.input.len() {
			return Err(DataError::PrevoutCount(k, spec.prevouts.len(), tx.input.len()));
		}
		// Two sigs on one transaction must agree on what that transaction spends.
		if let Some((other, _)) = earlier.iter().enumerate()
			.find(|(_, o)| o.tx_index == spec.tx_index && o.prevouts != spec.prevouts)
		{
			return Err(DataError::PrevoutConflict(k, other));
		}
		// One ephemeral key must never sign two spends of the same output. That would give
		// the output two valid key-spend paths, which defeats the CTV emulation.
		let outpoint = tx.input[spec.input_index].previous_output;
		if let Some((other, _)) = earlier.iter().enumerate().find(|(_, o)| {
			data.transactions[o.tx_index].input[o.input_index].previous_output == outpoint
		}) {
			return Err(DataError::DuplicateOutpoint(k, other, outpoint));
		}
	}
	Ok(())
}

pub fn signables(data: &CosignRequest) -> Result<Vec<Signable>, DataError> {
	let mut out = Vec::with_capacity(data.sigs.len());
	for (k, spec) in data.sigs.iter().enumerate() {
		let tx = &data.transactions[spec.tx_index];
		let mut cache = SighashCache::new(tx);
		let hash = cache
			.taproot_key_spend_signature_hash(
				spec.input_index,
				&Prevouts::All(&spec.prevouts),
				spec.sighash_type.into(),
			)
			.map_err(|e| DataError::Sighash(k, e.to_string()))?;
		out.push(Signable {
			sighash: Hex32(hash.to_byte_array()),
			outpoint: tx.input[spec.input_index].previous_output,
			tweak: spec.tweak,
		});
	}
	Ok(out)
}

pub fn compute(data: &CosignRequest) -> Result<Vec<Signable>, DataError> {
	validate(data)?;
	signables(data)
}

#[cfg(test)]
mod test {
	use super::*;
	use bitcoin::{Amount, OutPoint, ScriptBuf, Transaction, TxIn, Txid};

	fn spend(outpoint: OutPoint, value: u64) -> Transaction {
		Transaction {
			version: bitcoin::transaction::Version::TWO,
			lock_time: bitcoin::absolute::LockTime::ZERO,
			input: vec![TxIn { previous_output: outpoint, ..Default::default() }],
			output: vec![TxOut { value: Amount::from_sat(value), script_pubkey: ScriptBuf::new() }],
		}
	}

	fn spec(tx: usize) -> SigSpec {
		SigSpec {
			tx_index: tx,
			input_index: 0,
			prevouts: vec![
				TxOut { value: Amount::from_sat(1000), script_pubkey: ScriptBuf::new() },
			],
			sighash_type: SighashType::Default,
			tweak: Tweak::None,
			pubkeys: vec![],
			agg_nonce: AggregatedNonce::from_byte_array(&[0; 66]).unwrap(),
		}
	}

	#[test]
	fn rejects_two_spends_of_one_outpoint() {
		let op = OutPoint::new(Txid::from_byte_array([7; 32]), 3);
		let data = CosignRequest {
			transactions: vec![spend(op, 1), spend(op, 2)],
			sigs: vec![spec(0), spec(1)],
		};
		assert!(matches!(validate(&data), Err(DataError::DuplicateOutpoint(1, 0, o)) if o == op));

		let same_twice = CosignRequest {
			transactions: vec![spend(op, 1)],
			sigs: vec![spec(0), spec(0)],
		};
		assert!(matches!(validate(&same_twice), Err(DataError::DuplicateOutpoint(1, 0, _))));

		let other = OutPoint::new(Txid::from_byte_array([7; 32]), 4);
		let distinct = CosignRequest {
			transactions: vec![spend(op, 1), spend(other, 2)],
			sigs: vec![spec(0), spec(1)],
		};
		assert!(validate(&distinct).is_ok());
	}

	/// Every optional field has a default, so a name this version does not know must not be
	/// skipped: the caller would get a signature for something it did not ask for.
	#[test]
	fn unknown_fields_are_refused() {
		let op = OutPoint::new(Txid::from_byte_array([7; 32]), 0);
		let data = CosignRequest { transactions: vec![spend(op, 1)], sigs: vec![spec(0)] };
		let good = serde_json::to_value(&data).unwrap();
		assert!(serde_json::from_value::<CosignRequest>(good.clone()).is_ok());

		let mut misspelt = good.clone();
		misspelt["sigs"][0]["sighash_typ"] = "all".into();
		assert!(serde_json::from_value::<CosignRequest>(misspelt).is_err());

		let mut misspelt = good.clone();
		misspelt["sigs"][0]["tweek"] = serde_json::json!({"bip341": {"merkle_root": null}});
		assert!(serde_json::from_value::<CosignRequest>(misspelt).is_err());

		let mut extra = good.clone();
		extra["annex"] = "50".into();
		assert!(serde_json::from_value::<CosignRequest>(extra).is_err());

		let mut in_tweak = good.clone();
		in_tweak["sigs"][0]["tweak"] =
			serde_json::json!({"bip341": {"merkle_root": null, "merkle_rot": "00"}});
		assert!(serde_json::from_value::<CosignRequest>(in_tweak).is_err());

		// What is known still has its defaults.
		let mut defaults = good.clone();
		let sig = defaults["sigs"][0].as_object_mut().unwrap();
		sig.remove("sighash_type");
		sig.remove("tweak");
		assert_eq!(serde_json::from_value::<CosignRequest>(defaults).unwrap(), data);
		for unknown in ["anyonecanpay", "none", "single", "ALL", ""] {
			let mut other = good.clone();
			other["sigs"][0]["sighash_type"] = unknown.into();
			assert!(serde_json::from_value::<CosignRequest>(other).is_err(), "{:?}", unknown);
		}
	}

	#[test]
	fn json_is_hex_for_transactions_and_scripts() {
		let op = OutPoint::new(Txid::from_byte_array([7; 32]), 3);
		let data = CosignRequest { transactions: vec![spend(op, 1)], sigs: vec![spec(0)] };
		let v: serde_json::Value = serde_json::to_value(&data).unwrap();
		assert!(v["transactions"][0].is_string());
		assert_eq!(v["sigs"][0]["prevouts"][0]["value"], 1000);
		assert_eq!(v["sigs"][0]["prevouts"][0]["script_pubkey"], "");
		assert_eq!(serde_json::from_value::<CosignRequest>(v).unwrap(), data);
	}
}

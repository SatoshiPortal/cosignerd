use std::collections::HashMap;

use bitcoin::hashes::Hash;
use bitcoin::sighash::{Prevouts, SighashCache};
use bitcoin::taproot::{TapNodeHash, TapTweakHash};
use bitcoin::{OutPoint, TapSighashType, Transaction, TxOut};
use serde::{Deserialize, Serialize};

use crate::crypto::{Hex32, Sighash};
use crate::secp::musig::{AggregatedNonce, KeyAggCache};
use crate::secp::{PublicKey, Scalar};

// Only taproot key-path spends (BIP341 key spend, BIP340 signature) are supported: MuSig2
// produces a single schnorr signature for the aggregate key and nothing else. Nothing here
// looks at what kind of output an input spends; the cosigner refuses to sign for one that
// is not the taproot output of the aggregate key.
// A SigSpec must list the prevouts of every input of its transaction, since the
// taproot sighash commits to all of them.

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct CosignRequest {
	/// Only what `sigs` signs for: a transaction no entry names is refused.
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
	#[error("transaction {0}: no sig signs for it")]
	UnusedTransaction(usize),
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

/// One pass over the sigs. The cost is linear in the size of the request, which is what bounds
/// it: a caller chooses how many sigs, inputs and prevouts it sends.
pub fn validate(data: &CosignRequest) -> Result<(), DataError> {
	// A session with nothing to sign has no reason to exist.
	if data.sigs.is_empty() {
		return Err(DataError::Empty);
	}
	// The first sig on each transaction. Every later sig on it must carry the same prevouts,
	// so comparing against the first is comparing against all of them.
	let mut first_on_tx: Vec<Option<usize>> = vec![None; data.transactions.len()];
	let mut spent: HashMap<OutPoint, usize> = HashMap::with_capacity(data.sigs.len());
	for (k, spec) in data.sigs.iter().enumerate() {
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
		match first_on_tx[spec.tx_index] {
			Some(first) if data.sigs[first].prevouts != spec.prevouts => {
				return Err(DataError::PrevoutConflict(k, first));
			},
			Some(_) => {},
			None => first_on_tx[spec.tx_index] = Some(k),
		}
		// One ephemeral key must never sign two spends of the same output. That would give
		// the output two valid key-spend paths, which defeats the CTV emulation.
		let outpoint = tx.input[spec.input_index].previous_output;
		if let Some(other) = spent.insert(outpoint, k) {
			return Err(DataError::DuplicateOutpoint(k, other, outpoint));
		}
	}
	// A transaction nobody signs for has no business here, and it is cheap to send: twelve
	// bytes make one, and holding it with its hash cache takes some 300. With this, a request
	// has no more transactions than sigs, and a session no more sigs than nonces.
	if let Some(unused) = first_on_tx.iter().position(Option::is_none) {
		return Err(DataError::UnusedTransaction(unused));
	}
	Ok(())
}

/// The sighash of every sig. Only for data that passed [validate]: the indexes are used as they
/// are, and the sigs on one transaction share its [SighashCache], which is right only because
/// they were checked to carry the same prevouts. Sharing it hashes each transaction once
/// instead of once per sig.
fn signables(data: &CosignRequest) -> Result<Vec<Signable>, DataError> {
	let mut caches: Vec<Option<SighashCache<&Transaction>>> =
		data.transactions.iter().map(|_| None).collect();
	let mut out = Vec::with_capacity(data.sigs.len());
	for (k, spec) in data.sigs.iter().enumerate() {
		let tx = &data.transactions[spec.tx_index];
		let cache = caches[spec.tx_index].get_or_insert_with(|| SighashCache::new(tx));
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

/// Validates `data` and returns the sighash of every sig, in order.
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

	#[test]
	fn rejects_a_transaction_nobody_signs_for() {
		let (a, b) = (OutPoint::new(Txid::from_byte_array([7; 32]), 0), OutPoint::null());
		let mut data = CosignRequest {
			transactions: vec![spend(a, 1), spend(b, 2), spend(a, 3)],
			sigs: vec![spec(0), spec(1)],
		};
		assert!(matches!(validate(&data), Err(DataError::UnusedTransaction(2))));
		data.sigs = vec![spec(2)];
		assert!(matches!(validate(&data), Err(DataError::UnusedTransaction(0))));
		// One that could not be signed for at all, the cheapest to send.
		let empty = Transaction { input: vec![], output: vec![], ..spend(a, 1) };
		data.transactions = vec![spend(a, 1), empty];
		data.sigs = vec![spec(0)];
		assert!(matches!(validate(&data), Err(DataError::UnusedTransaction(1))));
		data.transactions.pop();
		assert!(validate(&data).is_ok());
	}

	fn tx(inputs: &[OutPoint], value: u64) -> Transaction {
		Transaction {
			version: bitcoin::transaction::Version::TWO,
			lock_time: bitcoin::absolute::LockTime::ZERO,
			input: inputs
				.iter()
				.map(|o| TxIn { previous_output: *o, ..Default::default() })
				.collect(),
			output: vec![TxOut { value: Amount::from_sat(value), script_pubkey: ScriptBuf::new() }],
		}
	}

	fn op(vout: u32) -> OutPoint {
		OutPoint::new(Txid::from_byte_array([7; 32]), vout)
	}

	fn prevouts(n: u64) -> Vec<TxOut> {
		(0..n)
			.map(|i| TxOut {
				value: Amount::from_sat(1000 + i),
				script_pubkey: ScriptBuf::new_op_return([i as u8]),
			})
			.collect()
	}

	#[test]
	fn rejects_what_does_not_point_at_an_input() {
		let one = CosignRequest { transactions: vec![spend(op(0), 1)], sigs: vec![spec(0)] };
		assert!(validate(&one).is_ok());

		let none = CosignRequest { transactions: vec![spend(op(0), 1)], sigs: vec![] };
		assert!(matches!(validate(&none), Err(DataError::Empty)));

		let mut no_tx = one.clone();
		no_tx.sigs[0].tx_index = 1;
		assert!(matches!(validate(&no_tx), Err(DataError::TxIndex(0, 1))));
		no_tx.sigs[0].tx_index = usize::MAX;
		assert!(matches!(validate(&no_tx), Err(DataError::TxIndex(0, usize::MAX))));

		let mut no_input = one.clone();
		no_input.sigs[0].input_index = 1;
		assert!(matches!(validate(&no_input), Err(DataError::InputIndex(0, 1))));
		no_input.sigs[0].input_index = usize::MAX;
		assert!(matches!(validate(&no_input), Err(DataError::InputIndex(0, usize::MAX))));

		let mut few = one.clone();
		few.sigs[0].prevouts.clear();
		assert!(matches!(validate(&few), Err(DataError::PrevoutCount(0, 0, 1))));
		let mut many = one.clone();
		many.sigs[0].prevouts = prevouts(2);
		assert!(matches!(validate(&many), Err(DataError::PrevoutCount(0, 2, 1))));

		// Each of them is refused by compute too, which is what the cosigner calls.
		for bad in [none, no_tx, no_input, few, many] {
			assert!(compute(&bad).is_err());
		}
	}

	#[test]
	fn sigs_on_one_transaction_must_agree_on_its_prevouts() {
		let three = |i: usize| SigSpec { input_index: i, prevouts: prevouts(3), ..spec(0) };
		let mut data = CosignRequest {
			transactions: vec![tx(&[op(0), op(1), op(2)], 1)],
			sigs: vec![three(0), three(1), three(2)],
		};
		assert!(validate(&data).is_ok());

		// The third sig claims another amount for an input the first two agreed on.
		data.sigs[2].prevouts[0].value = Amount::from_sat(1);
		assert!(matches!(validate(&data), Err(DataError::PrevoutConflict(2, 0))));

		// Sigs on different transactions are free to differ.
		let other = CosignRequest {
			transactions: vec![tx(&[op(0)], 1), tx(&[op(1)], 1)],
			sigs: vec![
				SigSpec { prevouts: prevouts(1), ..spec(0) },
				SigSpec { prevouts: vec![prevouts(2).remove(1)], ..spec(1) },
			],
		};
		assert!(validate(&other).is_ok());
	}

	/// The sigs on one transaction share a sighash cache. Each must come out as if it had been
	/// computed alone, whatever the order and the sighash type.
	#[test]
	fn sighashes_match_one_computed_alone() {
		let a = tx(&[op(0), op(1), op(2)], 5);
		let b = tx(&[op(3), op(4)], 6);
		let on = |t: usize, i: usize, n: u64, ty: SighashType| SigSpec {
			tx_index: t,
			input_index: i,
			prevouts: prevouts(n),
			sighash_type: ty,
			..spec(0)
		};
		let data = CosignRequest {
			transactions: vec![a, b],
			// Interleaved, so each cache is picked up again after the other was used.
			sigs: vec![
				on(0, 2, 3, SighashType::Default),
				on(1, 0, 2, SighashType::All),
				on(0, 0, 3, SighashType::All),
				on(1, 1, 2, SighashType::Default),
				on(0, 1, 3, SighashType::Default),
			],
		};
		let got = compute(&data).unwrap();
		assert_eq!(got.len(), data.sigs.len());
		for (s, spec) in got.iter().zip(&data.sigs) {
			let tx = &data.transactions[spec.tx_index];
			let alone = SighashCache::new(tx)
				.taproot_key_spend_signature_hash(
					spec.input_index,
					&Prevouts::All(&spec.prevouts),
					spec.sighash_type.into(),
				)
				.unwrap();
			assert_eq!(s.sighash.0, alone.to_byte_array());
			assert_eq!(s.outpoint, tx.input[spec.input_index].previous_output);
		}
		let distinct = got.iter().map(|s| s.sighash).collect::<std::collections::HashSet<_>>();
		assert_eq!(distinct.len(), got.len(), "no two inputs share a sighash");
	}

	/// Validation is one pass. This is quadratic work if it ever goes back to comparing every
	/// sig with every earlier one, and then it takes minutes instead of milliseconds.
	#[test]
	fn a_large_request_validates_in_one_pass() {
		let n = 2000;
		let inputs = (0..n).map(op).collect::<Vec<_>>();
		let all = prevouts(n as u64);
		let data = CosignRequest {
			transactions: vec![tx(&inputs, 1)],
			sigs: (0..n as usize)
				.map(|i| SigSpec { input_index: i, prevouts: all.clone(), ..spec(0) })
				.collect(),
		};
		let started = std::time::Instant::now();
		assert_eq!(compute(&data).unwrap().len(), n as usize);
		assert!(started.elapsed() < std::time::Duration::from_secs(20), "{:?}", started.elapsed());
	}

	/// Every optional field has a default, so a name this version does not know must not be
	/// skipped: the caller would get a signature for something it did not ask for.
	#[test]
	fn unknown_fields_are_refused() {
		let data = CosignRequest { transactions: vec![spend(op(0), 1)], sigs: vec![spec(0)] };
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

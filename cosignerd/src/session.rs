use std::time::{Duration, Instant};

use bitcoin::hashes::{sha256, Hash, HashEngine};
use snot_protocol::attestation::SnotOutputKeyAttestation;
use snot_protocol::protocol::StateName;
use snot_protocol::refresh::{RefreshAttempt, RefreshCommitment};
use snot_protocol::secp::ffi::MUSIG_SECNONCE_SIZE;
use snot_protocol::secp::musig::{
	new_nonce_pair, AggregatedNonce, KeyAggCache, PartialSignature, PublicNonce, SecretNonce,
	Session as MusigSession, SessionSecretRand,
};
use snot_protocol::secp::{Keypair, PublicKey, XOnlyPublicKey};
use snot_protocol::sighash::{self, apply_tweak, CosignRequest, DataError, Signable};

#[derive(Debug, thiserror::Error)]
pub enum SessionError {
	#[error("nb_nonces must be between 1 and {max}, got {got}")]
	NonceCount { got: usize, max: usize },
	#[error("session finished, ephemeral key deleted")]
	Finished,
	#[error("invalid data: {0}")]
	InvalidData(#[from] DataError),
	#[error("invalid cosign request: {0}")]
	InvalidCosign(String),
	#[error("session state lost after an earlier panic")]
	Poisoned,
}

#[allow(clippy::large_enum_variant)]
pub enum State {
	Created { secrets: Box<Secrets>, pubnonces: Vec<PublicNonce> },
	/// The key and nonces left the session with a [Signing], which is making the one answer
	/// this session gives. They do not come back: the session ends signed, or poisoned if the
	/// signing is lost.
	Signing,
	Signed { signed: Signed },
	Aborted,
	Poisoned,
}

/// The ephemeral key and its secret nonces, overwritten when dropped. Boxed, so moving a session
/// (a state change, the session map growing) moves a pointer instead of leaving copies behind.
/// Best effort only: the compiler may still leave copies on the stack.
pub struct Secrets {
	key: Keypair,
	nonces: Vec<SecretNonce>,
}

impl Secrets {
	fn wipe(&mut self) {
		self.key.non_secure_erase();
		for n in &mut self.nonces {
			n.non_secure_erase();
		}
	}
}

impl Drop for Secrets {
	fn drop(&mut self) {
		self.wipe();
	}
}

/// Moves a nonce out to sign with and leaves zeros behind, as libsecp256k1 does with the nonce it
/// signed with. A zeroed nonce is refused if anything signs with it.
fn take_nonce(n: &mut SecretNonce) -> SecretNonce {
	std::mem::replace(n, SecretNonce::dangerous_from_bytes([0; MUSIG_SECNONCE_SIZE]))
}

/// SHA256 of a cosign request as this cosigner writes it out. It stands in for the request a
/// session answered: the request itself can be as large as `max_cosign_body_bytes`, and a
/// signed session is held until it expires and its attestations are stored.
///
/// It is taken over the parsed request, so the same request spelled with other whitespace or
/// key order has the same digest. A collision could only make a session repeat an answer it
/// already gave; it never signs again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RequestDigest([u8; 32]);

impl RequestDigest {
	pub fn of(req: &CosignRequest) -> RequestDigest {
		struct Hasher(sha256::HashEngine);
		impl std::io::Write for Hasher {
			fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
				self.0.input(buf);
				Ok(buf.len())
			}
			fn flush(&mut self) -> std::io::Result<()> {
				Ok(())
			}
		}
		let mut out = std::io::BufWriter::with_capacity(1 << 16, Hasher(sha256::Hash::engine()));
		// The writer never fails and a CosignRequest has no map keys that are not strings.
		serde_json::to_writer(&mut out, req).expect("a cosign request serializes");
		let hasher = out.into_inner().unwrap_or_else(|_| unreachable!("the writer never fails"));
		RequestDigest(sha256::Hash::from_engine(hasher.0).to_byte_array())
	}
}

/// What a signed session keeps until it expires, so a caller that lost the response can
/// ask again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signed {
	pub request: RequestDigest,
	pub partial_sigs: Vec<PartialSignature>,
	pub attestations: Vec<SnotOutputKeyAttestation>,
}

impl Signed {
	/// Only the exact request that was answered is replayable.
	pub fn replay(&self, req: &RequestDigest) -> Result<Vec<PartialSignature>, SessionError> {
		if *req == self.request {
			Ok(self.partial_sigs.clone())
		} else {
			Err(SessionError::Finished)
		}
	}
}

/// The key and nonces of a session, taken out of it to sign one checked request. There is one
/// copy and whoever holds this holds it, so the signatures are made without the session and
/// without a lock on it. Signed with or not, the key is overwritten when this is dropped.
pub struct Signing {
	secrets: Box<Secrets>,
	prepared: PreparedCosign,
}

impl Signing {
	/// One partial signature per sig, then the key is deleted, then one attestation per output
	/// key. About 70 microseconds for a sig with an output key of its own, so a second and a
	/// half for the 21845 a session signs by default.
	pub fn sign(self, identity: &Keypair) -> Signed {
		let Signing { mut secrets, prepared } = self;
		let mut partial_sigs = Vec::with_capacity(prepared.sigs.len());
		let mut output_keys = Vec::with_capacity(prepared.sigs.len());
		let Secrets { key, nonces } = &mut *secrets;
		for ((s, cache, aggnonce), secnonce) in prepared.sigs.into_iter().zip(nonces.iter_mut()) {
			let session = MusigSession::new(&cache, aggnonce, &s.sighash.0);
			partial_sigs.push(session.partial_sign(take_nonce(secnonce), key, &cache));
			output_keys.push(cache.agg_pk());
		}
		drop(secrets);
		Signed {
			request: prepared.request,
			partial_sigs,
			attestations: SnotOutputKeyAttestation::sign_all(identity, &output_keys),
		}
	}
}

/// What a session does with a checked request.
pub enum Start {
	/// It gave up its key to sign the request. The result goes to [Session::finish_signing].
	Sign(Signing),
	/// It signed this request before, and this is its answer.
	Replay(Vec<PartialSignature>),
}

pub struct Session {
	pubkey: PublicKey,
	state: State,
	pub created_at: Instant,
	pub persisted: bool,
	/// The coordinator that opened the session, the only one that may cosign with it.
	pub owner: PublicKey,
}

impl Session {
	/// A fresh ephemeral key with `nb_nonces` MuSig2 nonces, for the coordinator `owner`. Each
	/// nonce signs at most one sighash; a cosign request may use any subset.
	pub fn new(
		nb_nonces: usize,
		max_nonces: usize,
		owner: PublicKey,
	) -> Result<Session, SessionError> {
		let key = Keypair::from_secret_bytes(rand::random()).expect("random bytes are a valid key");
		Session::from_keypair(key, nb_nonces, max_nonces, owner)
	}

	pub fn check_nonce_count(nb_nonces: usize, max_nonces: usize) -> Result<(), SessionError> {
		if nb_nonces == 0 || nb_nonces > max_nonces {
			return Err(SessionError::NonceCount { got: nb_nonces, max: max_nonces });
		}
		Ok(())
	}

	pub fn from_keypair(
		key: Keypair,
		nb_nonces: usize,
		max_nonces: usize,
		owner: PublicKey,
	) -> Result<Session, SessionError> {
		Session::check_nonce_count(nb_nonces, max_nonces)?;
		let mut secnonces = Vec::with_capacity(nb_nonces);
		let mut pubnonces = Vec::with_capacity(nb_nonces);
		for _ in 0..nb_nonces {
			let rand = SessionSecretRand::assume_uniformly_random(rand::random());
			let (sec, pub_) =
				new_nonce_pair(rand, None, Some(key.secret_key()), key.public_key(), None, None);
			secnonces.push(sec);
			pubnonces.push(pub_);
		}
		Ok(Session {
			pubkey: key.public_key(),
			state: State::Created {
				secrets: Box::new(Secrets { key, nonces: secnonces }),
				pubnonces,
			},
			created_at: Instant::now(),
			persisted: false,
			owner,
		})
	}

	pub fn pubkey(&self) -> PublicKey {
		self.pubkey
	}

	pub fn refresh_commitment(
		&self, attempt: RefreshAttempt, identity: &Keypair,
	) -> Result<RefreshCommitment, SessionError> {
		match &self.state {
			State::Created { secrets, pubnonces } => Ok(RefreshCommitment::sign(
				attempt, self.owner, identity, &secrets.key, pubnonces,
			)),
			State::Poisoned => Err(SessionError::Poisoned),
			_ => Err(SessionError::Finished),
		}
	}

	/// A session that is signing has no answer yet, so it is still `created` to who asks.
	pub fn state_name(&self) -> StateName {
		match self.state {
			State::Created { .. } | State::Signing => StateName::Created,
			State::Signed { .. } => StateName::Signed,
			State::Aborted => StateName::Aborted,
			State::Poisoned => StateName::Poisoned,
		}
	}

	pub fn key_deleted(&self) -> bool {
		matches!(self.state, State::Signed { .. } | State::Aborted)
	}

	/// Whether a [Signing] has the key and is making this session's answer.
	pub fn is_signing(&self) -> bool {
		matches!(self.state, State::Signing)
	}

	/// Whether the sweeper may forget the session: its lifetime is over, and it either holds
	/// nothing anyone can still ask for or its attestations are stored. A poisoned session holds
	/// nothing either; kept, it would take up one of `max_sessions` until the next restart.
	pub fn evictable(&self, now: Instant, ttl: Duration) -> bool {
		let expired = now.duration_since(self.created_at) >= ttl;
		expired && match self.state {
			// Still holds its key: the sweeper aborts it first.
			State::Created { .. } => false,
			// Its answer is on the way.
			State::Signing => false,
			State::Signed { .. } => self.persisted,
			State::Aborted | State::Poisoned => true,
		}
	}

	pub fn signed(&self) -> Option<&Signed> {
		match &self.state {
			State::Signed { signed, .. } => Some(signed),
			_ => None,
		}
	}

	pub fn attestations(&self) -> Option<&[SnotOutputKeyAttestation]> {
		self.signed().map(|s| s.attestations.as_slice())
	}

	/// The public nonces of a session that has not signed. None once [Session::take_nonces]
	/// took them.
	pub fn nonces(&self) -> Result<&[PublicNonce], SessionError> {
		match &self.state {
			State::Created { pubnonces, .. } => Ok(pubnonces),
			State::Signing | State::Signed { .. } | State::Aborted => Err(SessionError::Finished),
			State::Poisoned => Err(SessionError::Poisoned),
		}
	}

	/// The public nonces, for the answer to whoever opened the session, and out of the session.
	/// It has no use for them after that, and they take as much memory as the secret ones: 132
	/// bytes each, which is 2.9 MB for the 21845 a session has at most by default.
	pub fn take_nonces(&mut self) -> Result<Vec<PublicNonce>, SessionError> {
		match &mut self.state {
			State::Created { pubnonces, .. } => Ok(std::mem::take(pubnonces)),
			State::Signing | State::Signed { .. } | State::Aborted => Err(SessionError::Finished),
			State::Poisoned => Err(SessionError::Poisoned),
		}
	}

	/// How many nonces a session that has not signed yet holds, `None` once it signed or gave
	/// its key up to sign: the only answer left for a request then is a repeated one. What
	/// [PreparedCosign::new] needs to know of a session, so it can run without the session.
	pub fn unsigned_nonces(&self) -> Result<Option<usize>, SessionError> {
		match &self.state {
			State::Created { secrets, .. } => Ok(Some(secrets.nonces.len())),
			State::Signing | State::Signed { .. } => Ok(None),
			State::Aborted => Err(SessionError::Finished),
			State::Poisoned => Err(SessionError::Poisoned),
		}
	}

	/// Signs `sigs[i]` with nonce `i`, then deletes the key. Each entry names the whole signer
	/// set, in which this session's key must appear exactly once, and the aggregate nonce.
	///
	/// Checks the request and signs in one go. A caller that shares the session with others
	/// checks first with [PreparedCosign::new] and holds the session only for
	/// [Session::cosign_prepared].
	pub fn cosign(
		&mut self,
		req: &CosignRequest,
		identity: &Keypair,
	) -> Result<Vec<PartialSignature>, SessionError> {
		match self.unsigned_nonces()? {
			Some(nb_nonces) => {
				let prepared = PreparedCosign::new(&self.pubkey, nb_nonces, req)?;
				self.cosign_prepared(prepared, identity)
			},
			None => self.replay(&RequestDigest::of(req)),
		}
	}

	/// Signs a request that was already checked, then deletes the key. A session that signed
	/// meanwhile repeats its answer if it was to the same request and refuses otherwise.
	/// Nothing here depends on the size of the request but one partial signature per sig and one
	/// attestation per output key.
	///
	/// For a caller that has the session to itself. One that shares it holds it only for
	/// [Session::start_signing] and [Session::finish_signing], and signs in between.
	pub fn cosign_prepared(
		&mut self,
		prepared: PreparedCosign,
		identity: &Keypair,
	) -> Result<Vec<PartialSignature>, SessionError> {
		match self.start_signing(prepared)? {
			Start::Sign(signing) => {
				// Nobody else can look at the session meanwhile. Should the signing panic, the
				// session is left as one that lost its state, not as one with an answer to come.
				self.state = State::Poisoned;
				let signed = signing.sign(identity);
				let sigs = signed.partial_sigs.clone();
				self.state = State::Signed { signed };
				Ok(sigs)
			},
			Start::Replay(sigs) => Ok(sigs),
		}
	}

	/// Takes the key and nonces out of the session to sign a request that was already checked.
	/// From here on the session holds no key, signs for no other request and is not aborted:
	/// whoever got the [Signing] signs with it and brings the result to
	/// [Session::finish_signing]. A session that signed repeats its answer if it was to the same
	/// request and refuses otherwise.
	pub fn start_signing(&mut self, prepared: PreparedCosign) -> Result<Start, SessionError> {
		match std::mem::replace(&mut self.state, State::Poisoned) {
			State::Created { secrets, pubnonces } => {
				// Checked against another session: nothing is signed and this one stays open.
				if prepared.session != self.pubkey || prepared.sigs.len() > secrets.nonces.len() {
					self.state = State::Created { secrets, pubnonces };
					return Err(SessionError::InvalidCosign(
						"request was prepared for another session".into(),
					));
				}
				self.state = State::Signing;
				Ok(Start::Sign(Signing { secrets, prepared }))
			},
			state @ State::Signed { .. } => {
				let ret = match &state {
					State::Signed { signed, .. } => signed.replay(&prepared.request),
					_ => unreachable!(),
				};
				self.state = state;
				ret.map(Start::Replay)
			},
			// The key is with another request. A caller that wants its answer waits for it.
			State::Signing => {
				self.state = State::Signing;
				Err(SessionError::Finished)
			},
			State::Aborted => {
				self.state = State::Aborted;
				Err(SessionError::Finished)
			},
			State::Poisoned => Err(SessionError::Poisoned),
		}
	}

	/// Keeps the answer the [Signing] of this session made. Only a session that is signing takes
	/// one: there is one `Signing` for a session, so nothing else can be the case.
	pub fn finish_signing(&mut self, signed: Signed) -> Result<(), SessionError> {
		match self.state {
			State::Signing => {
				self.state = State::Signed { signed };
				Ok(())
			},
			_ => Err(SessionError::Poisoned),
		}
	}

	/// The [Signing] of this session was dropped without an answer, in a panic. Its key went
	/// with it, so the session is left with nothing, like any other that lost its state.
	/// Does nothing to a session that is not signing.
	pub fn signing_lost(&mut self) {
		if self.is_signing() {
			self.state = State::Poisoned;
		}
	}

	/// The answer a signed session gave, if `request` is the one it answered.
	pub fn replay(&self, request: &RequestDigest) -> Result<Vec<PartialSignature>, SessionError> {
		match &self.state {
			State::Signed { signed } => signed.replay(request),
			State::Poisoned => Err(SessionError::Poisoned),
			// A session that has not signed has no answer to repeat.
			State::Created { .. } | State::Signing | State::Aborted => Err(SessionError::Finished),
		}
	}

	pub fn abort(&mut self) -> bool {
		match std::mem::replace(&mut self.state, State::Poisoned) {
			State::Created { .. } => {
				self.state = State::Aborted;
				true
			},
			// A session that is signing has no key to delete: the request that signs has it,
			// and deletes it when it is done.
			state @ (State::Signing | State::Signed { .. } | State::Aborted) => {
				self.state = state;
				false
			},
			State::Poisoned => false,
		}
	}
}

type Prepared = (Signable, KeyAggCache, AggregatedNonce);

/// A cosign request checked against one session and ready to be signed: the sighash and the
/// aggregate key of every sig. Working these out is nearly all of the cost of a cosign, grows
/// with the size of the request and needs no secret, so it is done before the session is
/// touched. Only [PreparedCosign::new] makes one, which is what lets
/// [Session::cosign_prepared] sign without looking at the request again.
pub struct PreparedCosign {
	session: PublicKey,
	request: RequestDigest,
	sigs: Vec<Prepared>,
}

impl PreparedCosign {
	/// `session` is the session's ephemeral key and `nb_nonces` how many nonces it returned.
	/// The cosign request uses nonce `i` for `sigs[i]`. For every i in 0..sigs.len() we require:
	///
	/// 1. sigs.len() <= nb_nonces; unused nonces at the tail are never signed with
	/// 2. exactly one j with sigs[i].pubkeys[j] == session
	/// 3. the prevout of the signed input is the taproot output of the tweaked aggregate of
	///    sigs[i].pubkeys, the key the signature is for
	///
	/// and then sign sighash i with secret nonce i against sigs[i].agg_nonce. Whether that
	/// aggregate contains nonce i is not checkable; if it doesn't, the signature won't verify.
	///
	/// Rule 3 costs the caller nothing: a key-path signature under one key for an output of
	/// another is not valid anywhere, since the sighash commits to the script of the output.
	/// It makes the outpoint bookkeeping exact, an outpoint counted as signed is one this key
	/// can spend, and it turns a wrong key order or tweak into an error instead of a dead
	/// signature and an attestation for a key nobody meant.
	pub fn new(
		session: &PublicKey,
		nb_nonces: usize,
		req: &CosignRequest,
	) -> Result<PreparedCosign, SessionError> {
		// 1., before anything that costs.
		if req.sigs.len() > nb_nonces {
			return Err(SessionError::InvalidCosign(format!(
				"{} sigs requested but the session has {} nonces",
				req.sigs.len(),
				nb_nonces,
			)));
		}
		let signables = sighash::compute(req)?;
		let mut sigs = Vec::with_capacity(req.sigs.len());
		for (i, (spec, s)) in req.sigs.iter().zip(signables).enumerate() {
			// 2.
			match spec.pubkeys.iter().filter(|pk| *pk == session).count() {
				1 => {},
				0 => return Err(SessionError::InvalidCosign(
					format!("sig {}: our pubkey missing", i),
				)),
				_ => return Err(SessionError::InvalidCosign(
					format!("sig {}: our pubkey listed twice", i),
				)),
			}
			let keys = spec.pubkeys.iter().collect::<Vec<_>>();
			let mut cache = KeyAggCache::new(&keys);
			apply_tweak(&mut cache, &s.tweak)
				.map_err(|e| SessionError::InvalidCosign(format!("sig {}: {}", i, e)))?;
			// 3. validate made sure the prevout is there.
			let spent = &spec.prevouts[spec.input_index].script_pubkey;
			if !is_taproot_output_of(spent, &cache.agg_pk()) {
				return Err(SessionError::InvalidCosign(format!(
					"sig {}: input {} does not spend a taproot output of the aggregate key {}",
					i,
					spec.input_index,
					cache.agg_pk(),
				)));
			}
			sigs.push((s, cache, spec.agg_nonce));
		}
		Ok(PreparedCosign { session: *session, request: RequestDigest::of(req), sigs })
	}
}

/// `OP_1 <32 byte key>`, the script of a taproot output with this output key.
fn is_taproot_output_of(script: &bitcoin::Script, output_key: &XOnlyPublicKey) -> bool {
	const OP_1: u8 = 0x51;
	const PUSH_32: u8 = 0x20;
	let bytes = script.as_bytes();
	bytes.len() == 34
		&& bytes[0] == OP_1
		&& bytes[1] == PUSH_32
		&& bytes[2..] == output_key.to_byte_array()
}

#[cfg(test)]
mod test {
	use bitcoin::hashes::Hash;
	use bitcoin::{Amount, OutPoint, ScriptBuf, TxIn, TxOut, Txid};

	use super::*;
	use snot_protocol::sighash::{SigSpec, SighashType, Tweak};

	fn other() -> Keypair {
		Keypair::from_secret_bytes([4u8; 32]).unwrap()
	}

	fn owner() -> PublicKey {
		Keypair::from_secret_bytes([4u8; 32]).unwrap().public_key()
	}

	fn identity() -> Keypair {
		Keypair::from_secret_bytes([3u8; 32]).unwrap()
	}

	fn p2tr(output_key: &XOnlyPublicKey) -> ScriptBuf {
		let mut script = vec![0x51, 0x20];
		script.extend_from_slice(&output_key.to_byte_array());
		ScriptBuf::from_bytes(script)
	}

	/// Two inputs signed by a two-of-two of `other` and the session, aggregating the session's
	/// nonces `which[0]` and `which[1]`. The other signer's nonces are fresh. Both inputs spend
	/// outputs of that two-of-two, tweaked for key-path only.
	fn request(s: &Session, which: [usize; 2]) -> CosignRequest {
		let keys = vec![other().public_key(), s.pubkey()];
		let tweak = Tweak::Bip341 { merkle_root: None };
		let mut cache = KeyAggCache::new(&keys.iter().collect::<Vec<_>>());
		apply_tweak(&mut cache, &tweak).unwrap();
		let spk = p2tr(&cache.agg_pk());
		let tx = bitcoin::Transaction {
			version: bitcoin::transaction::Version::TWO,
			lock_time: bitcoin::absolute::LockTime::ZERO,
			input: vec![
				TxIn::default(),
				TxIn {
					previous_output: OutPoint::new(Txid::from_byte_array([1; 32]), 1),
					..Default::default()
				},
			],
			output: vec![TxOut { value: Amount::from_sat(1), script_pubkey: spk.clone() }],
		};
		let prevouts = vec![
			TxOut { value: Amount::from_sat(10), script_pubkey: spk.clone() },
			TxOut { value: Amount::from_sat(20), script_pubkey: spk },
		];
		let ours = s.nonces().unwrap();
		let spec = |input: usize, nonce: usize| {
			let rand = SessionSecretRand::assume_uniformly_random(rand::random());
			let (_, theirs) = new_nonce_pair(
				rand,
				Some(&cache),
				Some(other().secret_key()),
				other().public_key(),
				None,
				None,
			);
			SigSpec {
				tx_index: 0,
				input_index: input,
				prevouts: prevouts.clone(),
				sighash_type: SighashType::Default,
				tweak,
				pubkeys: keys.clone(),
				agg_nonce: AggregatedNonce::new(&[&theirs, &ours[nonce]]),
			}
		};
		CosignRequest { transactions: vec![tx], sigs: vec![spec(0, which[0]), spec(1, which[1])] }
	}

	#[test]
	fn happy_path_signs_once_and_attests() {
		let mut s = Session::new(3, 1024, owner()).unwrap();
		assert_eq!(s.nonces().unwrap().len(), 3);
		let req = request(&s, [0, 1]);
		let other_req = request(&s, [0, 1]);
		let ours = s.nonces().unwrap().to_vec();
		let sigs = s.cosign(&req, &identity()).unwrap();
		assert_eq!(sigs.len(), 2);
		assert_eq!(s.state_name(), StateName::Signed);
		for (i, (sig, spec)) in sigs.iter().zip(&req.sigs).enumerate() {
			let mut cache = KeyAggCache::new(&spec.pubkeys.iter().collect::<Vec<_>>());
			apply_tweak(&mut cache, &spec.tweak).unwrap();
			let msg = sighash::compute(&req).unwrap()[i].sighash.0;
			let session = MusigSession::new(&cache, spec.agg_nonce, &msg);
			assert!(
				session.partial_verify(&cache, sig, &ours[i], s.pubkey()),
				"sig {} was made with nonce {}",
				i,
				i
			);
		}

		let a = s.attestations().unwrap();
		assert_eq!(a.len(), 1, "both inputs share one output key");
		assert!(a[0].verify());

		assert_eq!(s.cosign(&req, &identity()).unwrap(), sigs, "the answered request replays");
		assert!(matches!(s.cosign(&other_req, &identity()), Err(SessionError::Finished)));
		let signed = s.signed().unwrap();
		let digest = RequestDigest::of(&req);
		assert_eq!(signed.replay(&digest).unwrap(), sigs, "the kept record replays too");
		let other_digest = RequestDigest::of(&other_req);
		assert!(matches!(signed.replay(&other_digest), Err(SessionError::Finished)));
		assert!(matches!(s.nonces(), Err(SessionError::Finished)));
	}

	/// A signed session keeps only the digest, so the digest must tell apart every request that
	/// would have been signed differently.
	#[test]
	fn the_digest_changes_with_every_part_of_a_request() {
		let s = Session::new(2, 1024, owner()).unwrap();
		let req = request(&s, [0, 1]);
		let digest = RequestDigest::of(&req);
		assert_eq!(RequestDigest::of(&req.clone()), digest);
		let reparsed: CosignRequest =
			serde_json::from_str(&serde_json::to_string_pretty(&req).unwrap()).unwrap();
		assert_eq!(RequestDigest::of(&reparsed), digest, "spelling does not matter");

		type Change = fn(&mut CosignRequest);
		let changed: [(&str, Change); 9] = [
			("transaction", |r| r.transactions[0].output[0].value = Amount::from_sat(2)),
			("extra transaction", |r| r.transactions.push(r.transactions[0].clone())),
			("input", |r| r.sigs[0].input_index = 1),
			("prevout", |r| r.sigs[1].prevouts[0].value = Amount::from_sat(11)),
			("sighash type", |r| r.sigs[0].sighash_type = SighashType::All),
			("tweak", |r| r.sigs[0].tweak = Tweak::None),
			("signer order", |r| r.sigs[0].pubkeys.reverse()),
			("aggregate nonce", |r| r.sigs[0].agg_nonce = r.sigs[1].agg_nonce),
			("sig order", |r| r.sigs.reverse()),
		];
		for (what, change) in changed {
			let mut other = req.clone();
			change(&mut other);
			assert_ne!(other, req, "{} changed the request", what);
			assert_ne!(RequestDigest::of(&other), digest, "{} changed the digest", what);
		}
	}

	#[test]
	fn nonce_count_is_bounded() {
		assert!(matches!(
			Session::new(0, 5, owner()),
			Err(SessionError::NonceCount { got: 0, max: 5 })
		));
		assert!(matches!(
			Session::new(6, 5, owner()),
			Err(SessionError::NonceCount { got: 6, max: 5 })
		));
		assert!(Session::new(5, 5, owner()).is_ok());
	}

	#[test]
	fn malformed_cosign_is_rejected_without_state_change() {
		let mut s = Session::new(2, 1024, owner()).unwrap();
		let req = request(&s, [0, 1]);

		let mut missing = req.clone();
		missing.sigs[0].pubkeys[1] = other().public_key();
		assert!(matches!(s.cosign(&missing, &identity()), Err(SessionError::InvalidCosign(_))));

		let mut twice = req.clone();
		twice.sigs[0].pubkeys[0] = s.pubkey();
		assert!(matches!(s.cosign(&twice, &identity()), Err(SessionError::InvalidCosign(_))));

		assert_eq!(s.state_name(), StateName::Created);
		assert!(s.cosign(&req, &identity()).is_ok(), "the session still signs a good request");
	}

	/// Requests are checked before the session is locked, so two can be ready for one session.
	/// Whichever comes first signs; the key is gone for the other.
	#[test]
	fn two_prepared_requests_sign_once() {
		let mut s = Session::new(2, 1024, owner()).unwrap();
		let nonces = s.unsigned_nonces().unwrap().unwrap();
		let (first, second) = (request(&s, [0, 1]), request(&s, [0, 1]));
		let prepare = |req| PreparedCosign::new(&s.pubkey(), nonces, req).unwrap();
		let (a, b, a_again) = (prepare(&first), prepare(&second), prepare(&first));

		let sigs = s.cosign_prepared(a, &identity()).unwrap();
		assert_eq!(s.unsigned_nonces().unwrap(), None);
		assert!(matches!(s.cosign_prepared(b, &identity()), Err(SessionError::Finished)));
		assert_eq!(s.cosign_prepared(a_again, &identity()).unwrap(), sigs, "the same one replays");
		assert_eq!(s.replay(&RequestDigest::of(&first)).unwrap(), sigs);
		assert!(matches!(s.replay(&RequestDigest::of(&second)), Err(SessionError::Finished)));
		assert_eq!(s.signed().unwrap().partial_sigs, sigs, "the refused request changed nothing");
	}

	/// A session that is shared gives its key to the request that signs, which then signs
	/// without it. Until the answer is back the session signs for nothing else, and it is
	/// neither aborted nor forgotten: the key is no longer its own to delete.
	#[test]
	fn a_session_gives_its_key_to_one_request() {
		let mut s = Session::new(2, 1024, owner()).unwrap();
		let (first, second) = (request(&s, [0, 1]), request(&s, [0, 1]));
		let prepare = |req| PreparedCosign::new(&s.pubkey(), 2, req).unwrap();
		let (a, a_again, b) = (prepare(&first), prepare(&first), prepare(&second));
		let ttl = Duration::from_secs(60);

		let Start::Sign(signing) = s.start_signing(a).unwrap() else {
			panic!("an open session signs");
		};
		assert!(s.is_signing());
		assert_eq!(s.state_name(), StateName::Created, "it has no answer yet");
		assert_eq!(s.unsigned_nonces().unwrap(), None, "and no nonce to check a request against");
		assert!(matches!(s.nonces(), Err(SessionError::Finished)));
		for other in [a_again, b] {
			assert!(matches!(s.start_signing(other), Err(SessionError::Finished)));
		}
		assert!(matches!(s.replay(&RequestDigest::of(&first)), Err(SessionError::Finished)));
		assert!(!s.abort());
		assert!(s.is_signing(), "abort left it alone");
		assert!(!s.evictable(s.created_at + ttl, ttl));

		let signed = signing.sign(&identity());
		let sigs = signed.partial_sigs.clone();
		s.finish_signing(signed.clone()).unwrap();
		assert_eq!(s.state_name(), StateName::Signed);
		assert_eq!(s.replay(&RequestDigest::of(&first)).unwrap(), sigs);
		assert!(matches!(s.replay(&RequestDigest::of(&second)), Err(SessionError::Finished)));
		assert!(matches!(s.finish_signing(signed), Err(SessionError::Poisoned)), "one answer");
		s.signing_lost();
		assert_eq!(s.signed().unwrap().partial_sigs, sigs, "neither changed what it signed");
	}

	#[test]
	fn a_signing_that_is_lost_leaves_a_session_without_a_key() {
		let mut s = Session::new(2, 1024, owner()).unwrap();
		let req = request(&s, [0, 1]);
		let prepare = || PreparedCosign::new(&s.pubkey(), 2, &req).unwrap();
		let (a, a_again) = (prepare(), prepare());
		let ttl = Duration::from_secs(60);

		let Start::Sign(signing) = s.start_signing(a).unwrap() else {
			panic!("an open session signs");
		};
		drop(signing);
		s.signing_lost();
		assert_eq!(s.state_name(), StateName::Poisoned);
		assert!(matches!(s.start_signing(a_again), Err(SessionError::Poisoned)));
		assert!(matches!(s.unsigned_nonces(), Err(SessionError::Poisoned)));
		assert!(s.evictable(s.created_at + ttl, ttl), "it is forgotten like any other");

		let mut open = Session::new(1, 1024, owner()).unwrap();
		open.signing_lost();
		assert_eq!(open.state_name(), StateName::Created, "only a session that is signing");
	}

	/// A session is held in memory for up to its ttl, and the public nonces are half of it.
	#[test]
	fn the_public_nonces_leave_with_the_answer() {
		let mut s = Session::new(2, 1024, owner()).unwrap();
		let req = request(&s, [0, 1]);
		let nonces = s.nonces().unwrap().to_vec();
		assert_eq!(s.take_nonces().unwrap(), nonces);
		assert!(s.nonces().unwrap().is_empty());
		assert!(s.take_nonces().unwrap().is_empty());
		assert_eq!(s.unsigned_nonces().unwrap(), Some(2), "it still knows how many it has");
		assert!(s.cosign(&req, &identity()).is_ok(), "and signs with them");
		assert!(matches!(s.take_nonces(), Err(SessionError::Finished)));
	}

	#[test]
	fn a_request_prepared_for_another_session_is_not_signed() {
		let mut ours = Session::new(2, 1024, owner()).unwrap();
		let theirs = Session::new(2, 1024, owner()).unwrap();
		let for_theirs =
			PreparedCosign::new(&theirs.pubkey(), 2, &request(&theirs, [0, 1])).unwrap();
		assert!(matches!(
			ours.cosign_prepared(for_theirs, &identity()),
			Err(SessionError::InvalidCosign(_))
		));
		assert_eq!(ours.state_name(), StateName::Created);

		// Prepared for the same key, but for more nonces than the session has.
		let key = || Keypair::from_secret_bytes([5u8; 32]).unwrap();
		let mut small = Session::from_keypair(key(), 1, 1024, owner()).unwrap();
		let wide = Session::from_keypair(key(), 2, 1024, owner()).unwrap();
		let two = PreparedCosign::new(&wide.pubkey(), 2, &request(&wide, [0, 1])).unwrap();
		assert!(matches!(
			small.cosign_prepared(two, &identity()),
			Err(SessionError::InvalidCosign(_))
		));
		assert_eq!(small.state_name(), StateName::Created);

		assert!(ours.cosign(&request(&ours, [0, 1]), &identity()).is_ok(), "still signs its own");
	}

	#[test]
	fn a_session_that_did_not_sign_has_nothing_to_replay() {
		let mut s = Session::new(1, 1024, owner()).unwrap();
		let digest = RequestDigest::of(&request(&s, [0, 0]));
		assert!(matches!(s.replay(&digest), Err(SessionError::Finished)));
		assert_eq!(s.state_name(), StateName::Created, "asking changes nothing");
		s.abort();
		assert!(matches!(s.replay(&digest), Err(SessionError::Finished)));
		assert!(matches!(s.unsigned_nonces(), Err(SessionError::Finished)));
	}

	/// A signature is only made for an input that spends an output of the key it is made under.
	#[test]
	fn only_outputs_of_the_aggregate_key_are_signed_for() {
		let mut s = Session::new(2, 1024, owner()).unwrap();
		let good = request(&s, [0, 1]);
		let refused = |s: &mut Session, req: &CosignRequest, what: &str| {
			match s.cosign(req, &identity()) {
				Err(SessionError::InvalidCosign(e)) => {
					assert!(e.contains("does not spend a taproot output"), "{}: {}", what, e)
				},
				other => panic!("{}: {:?}", what, other.map(|_| ())),
			}
			assert_eq!(s.state_name(), StateName::Created, "{}: nothing was signed", what);
		};

		// The output was made for the tweaked key, the request names the untweaked one.
		let mut untweaked = good.clone();
		untweaked.sigs.iter_mut().for_each(|sig| sig.tweak = Tweak::None);
		refused(&mut s, &untweaked, "wrong tweak");

		let mut other_root = good.clone();
		let root = snot_protocol::crypto::Hex32([9; 32]);
		other_root.sigs[1].tweak = Tweak::Bip341 { merkle_root: Some(root) };
		refused(&mut s, &other_root, "wrong merkle root");

		// The order of the keys is part of the aggregate.
		let mut reordered = good.clone();
		reordered.sigs[0].pubkeys.reverse();
		refused(&mut s, &reordered, "wrong key order");

		let mut extra_signer = good.clone();
		extra_signer.sigs[0].pubkeys.push(identity().public_key());
		refused(&mut s, &extra_signer, "another signer set");

		let with_spk = |spk: ScriptBuf| {
			let mut req = good.clone();
			req.sigs.iter_mut().for_each(|sig| sig.prevouts[0].script_pubkey = spk.clone());
			req
		};
		let key = good.sigs[0].prevouts[0].script_pubkey.as_bytes()[2..].to_vec();
		let mut segwit_v0 = vec![0x00, 0x20];
		segwit_v0.extend_from_slice(&key);
		let mut future_version = vec![0x52, 0x20];
		future_version.extend_from_slice(&key);
		let mut trailing = good.sigs[0].prevouts[0].script_pubkey.to_bytes();
		trailing.push(0x51);
		for (what, spk) in [
			("no script", ScriptBuf::new()),
			("not an output script", ScriptBuf::new_op_return([1])),
			("segwit v0", ScriptBuf::from_bytes(segwit_v0)),
			("witness v2", ScriptBuf::from_bytes(future_version)),
			("trailing opcode", ScriptBuf::from_bytes(trailing)),
			("another key", p2tr(&identity().x_only_public_key().0)),
		] {
			refused(&mut s, &with_spk(spk), what);
		}

		// Inputs the request does not sign for are someone else's and may be anything.
		let mut one_of_two = good.clone();
		one_of_two.sigs.truncate(1);
		one_of_two.sigs[0].prevouts[1].script_pubkey = ScriptBuf::new_op_return([1]);
		assert_eq!(s.cosign(&one_of_two, &identity()).unwrap().len(), 1);
	}

	#[test]
	fn more_sigs_than_nonces_is_refused() {
		let mut s = Session::new(1, 1024, owner()).unwrap();
		let req = request(&s, [0, 0]);
		assert!(matches!(s.cosign(&req, &identity()), Err(SessionError::InvalidCosign(_))));
		assert_eq!(s.state_name(), StateName::Created);
	}

	#[test]
	fn a_prefix_of_the_nonces_is_enough() {
		let mut s = Session::new(5, 1024, owner()).unwrap();
		let mut req = request(&s, [0, 1]);
		req.sigs.truncate(1);
		assert_eq!(s.cosign(&req, &identity()).unwrap().len(), 1);
	}

	#[test]
	fn abort_deletes_the_key_and_attests_nothing() {
		let mut s = Session::new(1, 1024, owner()).unwrap();
		let req = request(&s, [0, 0]);
		assert!(s.abort());
		assert_eq!(s.state_name(), StateName::Aborted);
		assert!(s.attestations().is_none());
		assert!(matches!(s.nonces(), Err(SessionError::Finished)));
		assert!(matches!(s.cosign(&req, &identity()), Err(SessionError::Finished)));
		assert!(!s.abort(), "abort is idempotent");
	}

	#[test]
	fn abort_after_signing_changes_nothing() {
		let mut s = Session::new(2, 1024, owner()).unwrap();
		let req = request(&s, [0, 1]);
		s.cosign(&req, &identity()).unwrap();
		assert!(!s.abort());
		assert_eq!(s.state_name(), StateName::Signed);
		assert!(s.attestations().is_some());
	}

	#[test]
	fn only_a_session_with_nothing_left_to_give_is_evictable() {
		let ttl = Duration::from_secs(60);
		let mut s = Session::new(2, 1024, owner()).unwrap();
		let (young, old) = (s.created_at + ttl / 2, s.created_at + ttl);

		assert!(!s.evictable(old, ttl), "an open session is aborted first, it holds a key");
		let req = request(&s, [0, 1]);
		s.cosign(&req, &identity()).unwrap();
		assert!(!s.evictable(old, ttl), "signed, but its attestations are not stored yet");
		s.persisted = true;
		assert!(!s.evictable(young, ttl), "still replays its answer");
		assert!(s.evictable(old, ttl));

		let mut aborted = Session::new(1, 1024, owner()).unwrap();
		aborted.abort();
		assert!(!aborted.evictable(aborted.created_at + ttl / 2, ttl));
		assert!(aborted.evictable(aborted.created_at + ttl, ttl));

		// What a panic while signing leaves behind. It must not hold its slot forever.
		let mut poisoned = Session::new(1, 1024, owner()).unwrap();
		poisoned.state = State::Poisoned;
		assert!(!poisoned.abort(), "nothing left to abort");
		assert_eq!(poisoned.state_name(), StateName::Poisoned);
		assert!(!poisoned.evictable(poisoned.created_at + ttl / 2, ttl));
		assert!(poisoned.evictable(poisoned.created_at + ttl, ttl));
	}

	#[test]
	fn a_taken_nonce_leaves_zeros() {
		let rand = SessionSecretRand::assume_uniformly_random(rand::random());
		let other = other();
		let (mut n, _) =
			new_nonce_pair(rand, None, Some(other.secret_key()), other.public_key(), None, None);
		assert_ne!(take_nonce(&mut n).dangerous_into_bytes(), [0; MUSIG_SECNONCE_SIZE]);
		assert_eq!(n.dangerous_into_bytes(), [0; MUSIG_SECNONCE_SIZE]);
	}

	#[test]
	fn wipe_overwrites_the_key_and_every_nonce() {
		let s = Session::new(3, 1024, owner()).unwrap();
		let State::Created { mut secrets, .. } = s.state else { unreachable!() };
		secrets.wipe();
		assert_eq!(secrets.key.to_secret_bytes(), [1; 32], "secp256k1's placeholder key");
		for n in &mut secrets.nonces {
			assert_eq!(take_nonce(n).dangerous_into_bytes(), [0; MUSIG_SECNONCE_SIZE]);
		}
	}

	#[test]
	fn rejects_data_that_spends_one_outpoint_twice() {
		let mut s = Session::new(2, 1024, owner()).unwrap();
		let mut bad = request(&s, [0, 1]);
		bad.transactions[0].input[1].previous_output = bad.transactions[0].input[0].previous_output;
		let r = s.cosign(&bad, &identity());
		assert!(matches!(r, Err(SessionError::InvalidData(DataError::DuplicateOutpoint(1, 0, _)))));
		assert_eq!(s.state_name(), StateName::Created,
			"bad data is refused, the session stays open",
		);
		assert!(s.cosign(&request(&s, [0, 1]), &identity()).is_ok(),
			"good data still goes through",
		);
	}
}

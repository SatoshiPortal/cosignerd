use std::collections::HashMap;
use std::time::{Duration, Instant};

use snot_protocol::attestation::SnotOutputKeyAttestation;
use snot_protocol::challenge::ChallengeResponse;
use snot_protocol::crypto::Hex32;
use snot_protocol::refresh::RefreshAttempt;
use snot_protocol::protocol::{
	CosignRequest, SessionCreated, SessionLimits, SessionStatus, StateName,
};
use snot_protocol::secp::musig::PartialSignature;
use snot_protocol::secp::{Keypair, PublicKey};

use crate::auth::Coordinators;
use crate::db::{Db, DbError};
use crate::session::{PreparedCosign, RequestDigest, Session, SessionError, Signing, Start};

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
	#[error("unknown session")]
	NotFound,
	#[error("session limit reached, retry later")]
	Full,
	#[error(transparent)]
	Session(#[from] SessionError),
	#[error("database: {0}")]
	Db(#[from] DbError),
}

/// What one cosigner is willing to hold in memory and read from a caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
	pub session_ttl: Duration,
	pub max_sessions: usize,
	/// Every nonce is a secret of 132 bytes held in memory until the session ends.
	pub max_nonces: usize,
	/// Every sig of a cosign request carries its signer set and the prevouts of its transaction.
	pub max_cosign_body_bytes: usize,
}

impl Limits {
	/// The part a coordinator needs to know.
	pub fn session_limits(&self) -> SessionLimits {
		SessionLimits {
			session_ttl_secs: self.session_ttl.as_secs(),
			max_nonces: self.max_nonces,
			max_cosign_body_bytes: self.max_cosign_body_bytes,
		}
	}
}

impl Default for Limits {
	fn default() -> Self {
		Limits {
			session_ttl: Duration::from_secs(60),
			max_sessions: 1000,
			// Enough for a full round of captaind at its default nb_round_nonces of 8: a
			// tree of 4^8 outputs has 21845 internal nodes, and the request to sign them
			// all fits in 64 MiB.
			max_nonces: 21845,
			max_cosign_body_bytes: 64 * 1024 * 1024,
		}
	}
}

/// How long storing the attestations of one session may take before it is left to the sweeper,
/// and how long one pass of the sweeper spends on storing what is left.
const PERSIST_TIMEOUT: Duration = Duration::from_secs(5);

/// What a cosign answered.
pub struct Cosigned {
	pub partial_sigs: Vec<PartialSignature>,
	pub attestations: Vec<SnotOutputKeyAttestation>,
	/// This call signed, so the attestations are not stored yet. False for a repeated answer.
	pub fresh: bool,
}

/// What is left to do with a session once the request was looked at.
enum Work {
	Sign(PreparedCosign),
	Replay(RequestDigest),
}

/// The session, if it is there and `caller` opened it. Someone else's session is answered like
/// one that does not exist: session keys are not secret, every signer of the aggregate sees
/// them, so knowing one must not be enough to spend its one signature or to learn who opened it.
fn owned<S: std::borrow::Borrow<Session>>(
	session: Option<S>,
	caller: &PublicKey,
) -> Result<S, StoreError> {
	match session {
		Some(s) if s.borrow().owner == *caller => Ok(s),
		_ => Err(StoreError::NotFound),
	}
}

/// How far [Store::start_cosign] got with a request.
pub enum Started<'a> {
	/// The session signed this request before. Its answer again.
	Answered(Cosigned),
	/// The session gave its key to this request, which signs with [PendingCosign::sign].
	Signing(PendingCosign<'a>),
}

/// A cosign request that was checked and has its session's key, with the signatures still to
/// make. No lock is held: the key is here and nowhere else, and the session is marked as
/// signing until this has signed or is dropped.
pub struct PendingCosign<'a> {
	signing: Signing,
	guard: SigningGuard<'a>,
}

impl PendingCosign<'_> {
	/// Makes the signatures, deletes the key and gives the session its answer.
	pub fn sign(self) -> Result<Cosigned, StoreError> {
		let PendingCosign { signing, guard } = self;
		let (store, pk) = (guard.store, guard.session);
		let signing_started = Instant::now();
		let signed = signing.sign(&store.identity);
		let signing_time = signing_started.elapsed();
		let cosigned = Cosigned {
			partial_sigs: signed.partial_sigs.clone(),
			attestations: signed.attestations.clone(),
			fresh: true,
		};
		let kept = match store.sessions.lock().get_mut(&pk) {
			Some(s) => s.finish_signing(signed).map(|()| (s.owner, s.created_at)),
			None => Err(SessionError::Poisoned),
		};
		drop(guard);
		// Not to happen: nothing ends or forgets a session that is signing. An answer the
		// session does not have could not be repeated nor its attestations stored, so it is not
		// given out.
		let (owner, created_at) = kept
			.inspect_err(|_| tracing::error!(session = %pk, "signed, and the session is gone"))?;
		// The one line at info for a round this cosigner signed.
		tracing::info!(session = %pk, coordinator = %owner, sigs = cosigned.partial_sigs.len(),
			output_keys = cosigned.attestations.len(),
			since_open_ms = created_at.elapsed().as_millis(), signing_ms = signing_time.as_millis(),
			"cosigned, ephemeral key deleted",
		);
		Ok(cosigned)
	}
}

/// Held from the moment a session gives up its key until it has its answer. Should the request
/// that signs be lost before that, in a panic, the session would stay marked as signing and
/// every later request for it would wait for an answer that never comes.
struct SigningGuard<'a> {
	store: &'a Store,
	session: PublicKey,
}

impl Drop for SigningGuard<'_> {
	fn drop(&mut self) {
		if let Some(s) = self.store.sessions.lock().get_mut(&self.session) {
			// Does nothing to a session that has its answer.
			s.signing_lost();
		}
		self.store.signing_done.notify_all();
	}
}

/// Sessions and keys live in memory behind one mutex that is never held across an await, nor
/// while a request is checked or signed.
/// Attestations go to the database; a signed session stays in memory until that write succeeded and
/// its lifetime is over, so the exact cosign request can be replayed meanwhile.
pub struct Store {
	sessions: parking_lot::Mutex<HashMap<PublicKey, Session>>,
	/// Told whenever a session that was signing no longer is.
	signing_done: parking_lot::Condvar,
	db: Db,
	identity: Keypair,
	pub domain: String,
	limits: Limits,
	coordinators: Coordinators,
}

impl Store {
	pub async fn connect(
		database: &std::path::Path,
		identity: Keypair,
		domain: String,
		limits: Limits,
		coordinators: Coordinators,
	) -> Result<Store, StoreError> {
		let db = Db::connect(database).await?;
		Ok(Store {
			sessions: parking_lot::Mutex::new(HashMap::new()),
			signing_done: parking_lot::Condvar::new(),
			db,
			identity,
			domain,
			limits,
			coordinators,
		})
	}

	pub fn identity_pubkey(&self) -> PublicKey {
		self.identity.public_key()
	}

	pub fn limits(&self) -> &Limits {
		&self.limits
	}

	pub fn coordinators(&self) -> &Coordinators {
		&self.coordinators
	}

	pub fn challenge(&self, challenge: Hex32) -> ChallengeResponse {
		ChallengeResponse::sign(&self.identity, &self.domain, challenge)
	}

	/// Making the nonces is the costly part, so a full store refuses before it, and again after
	/// since the lock is not held while they are made.
	///
	/// `owner` is the coordinator that asked, as authenticated. Only the owner can cosign with
	/// the session.
	pub fn create_session(
		&self,
		nb_nonces: usize,
		owner: PublicKey,
	) -> Result<SessionCreated, StoreError> {
		self.create_session_for_attempt(nb_nonces, owner, None)
	}

	pub fn create_session_for_attempt(
		&self, nb_nonces: usize, owner: PublicKey, attempt: Option<RefreshAttempt>,
	) -> Result<SessionCreated, StoreError> {
		Session::check_nonce_count(nb_nonces, self.limits.max_nonces)?;
		if self.sessions.lock().len() >= self.limits.max_sessions {
			return Err(StoreError::Full);
		}
		let mut s = Session::new(nb_nonces, self.limits.max_nonces, owner)?;
		let refresh_v1 = attempt.map(|a| s.refresh_commitment(a, &self.identity)).transpose()?;
		// The caller gets the public nonces and the session keeps none: half the memory of a
		// session that waits to sign.
		let created = SessionCreated {
			session_pubkey: s.pubkey(), nonces: s.take_nonces()?, refresh_v1,
		};
		let mut map = self.sessions.lock();
		if map.len() >= self.limits.max_sessions {
			return Err(StoreError::Full);
		}
		map.insert(created.session_pubkey, s);
		tracing::debug!(session = %created.session_pubkey, coordinator = %owner, nonces = nb_nonces,
			"session created",
		);
		Ok(created)
	}

	/// Whether a cosign for `pk` by `caller` can succeed, cheap enough to ask before its body is
	/// read: the session is in memory, `caller` opened it, and it either still holds its key or
	/// can replay its answer.
	///
	/// `caller` is who the request says it is from; nothing is verified before the body. That
	/// is enough to turn away everyone who does not name the owner.
	pub fn check_cosign(
		&self,
		pk: &PublicKey,
		caller: &PublicKey,
	) -> Result<(), StoreError> {
		let mut map = self.sessions.lock();
		let s = owned(map.get_mut(pk), caller)?;
		self.abort_if_expired(s);
		match s.state_name() {
			StateName::Created | StateName::Signed => Ok(()),
			StateName::Aborted => Err(SessionError::Finished.into()),
			StateName::Poisoned => Err(SessionError::Poisoned.into()),
		}
	}

	/// Partial signatures and the attestations over the output keys signed under. `caller` is
	/// the authenticated coordinator; a session only signs for the one that opened it.
	pub async fn cosign(
		&self,
		pk: &PublicKey,
		caller: &PublicKey,
		req: &CosignRequest,
	) -> Result<(Vec<PartialSignature>, Vec<SnotOutputKeyAttestation>), StoreError> {
		let cosigned = self.cosign_blocking(pk, caller, req)?;
		if cosigned.fresh {
			self.persist(pk).await;
		}
		Ok((cosigned.partial_sigs, cosigned.attestations))
	}

	/// The part of [Store::cosign] that computes, for a caller that runs it off the async
	/// threads and stores the attestations itself with [Store::persist] when `fresh`.
	///
	/// Checking a request costs time that grows with its size, seconds for the largest, and so
	/// does signing it, a second and a half for a session's default most nonces. Both are done
	/// with the session lock released: the lock is held to look the session up, to take its key
	/// out, and to put its answer in. Two requests racing for one session are both checked, one
	/// gets the key and signs, and the other waits for what that one signed.
	pub fn cosign_blocking(
		&self,
		pk: &PublicKey,
		caller: &PublicKey,
		req: &CosignRequest,
	) -> Result<Cosigned, StoreError> {
		match self.start_cosign(pk, caller, req)? {
			Started::Answered(cosigned) => Ok(cosigned),
			Started::Signing(pending) => pending.sign(),
		}
	}

	/// [Store::cosign_blocking] up to the signing: checks the request, and takes the key out of
	/// the session if it is to be signed.
	pub fn start_cosign(
		&self,
		pk: &PublicKey,
		caller: &PublicKey,
		req: &CosignRequest,
	) -> Result<Started<'_>, StoreError> {
		let unsigned_nonces = {
			let mut map = self.sessions.lock();
			let s = owned(map.get_mut(pk), caller)?;
			self.abort_if_expired(s);
			s.unsigned_nonces()?
		};
		let work = match unsigned_nonces {
			Some(nb_nonces) => match PreparedCosign::new(pk, nb_nonces, req) {
				Ok(prepared) => Work::Sign(prepared),
				Err(e) => {
					tracing::warn!(session = %pk, "cosign request refused: {}", e);
					return Err(e.into());
				},
			},
			None => Work::Replay(RequestDigest::of(req)),
		};

		let mut map = self.sessions.lock();
		// Another request has the key and is signing. What it signs is the one answer the
		// session gives, and whether this request gets it too is known once it is there.
		while owned(map.get(pk), caller)?.is_signing() {
			self.signing_done.wait(&mut map);
		}
		let s = owned(map.get_mut(pk), caller)?;
		// Again: checking a large request takes time, and the ttl may have run out in it, or the
		// coordinator may have ended the session, which is then gone.
		self.abort_if_expired(s);
		let start = match work {
			Work::Sign(prepared) => s.start_signing(prepared)?,
			Work::Replay(request) => Start::Replay(s.replay(&request)?),
		};
		match start {
			Start::Sign(signing) => {
				let guard = SigningGuard { store: self, session: *pk };
				Ok(Started::Signing(PendingCosign { signing, guard }))
			},
			Start::Replay(partial_sigs) => {
				tracing::debug!(session = %pk, "cosign request repeated, answered again");
				let attestations = s.attestations().expect("signed").to_vec();
				Ok(Started::Answered(Cosigned { partial_sigs, attestations, fresh: false }))
			},
		}
	}

	/// Ends a session its coordinator gave up on. One that has not signed is forgotten now,
	/// with its key and nonces, rather than when its ttl runs out, and no longer counts toward
	/// `max_sessions`; a signed one keeps its answer. Whether this call deleted a key.
	///
	/// Ending a session that is not there succeeds, so does ending someone else's, which is left
	/// as it is: the caller is told the same as for a session that is not there. A request takes
	/// the key to sign under the same lock, so none starts to sign once this returned. One that
	/// had started is left to finish, and its session is signed a moment later.
	pub fn abort(&self, pk: &PublicKey, caller: &PublicKey) -> bool {
		let mut map = self.sessions.lock();
		let s = match owned(map.get(pk), caller) {
			Ok(s) => s,
			Err(_) => return false,
		};
		if s.is_signing() || s.state_name() == StateName::Signed {
			return false;
		}
		let held_key = s.state_name() == StateName::Created;
		map.remove(pk);
		if held_key {
			tracing::warn!(session = %pk,
				"session ended by its coordinator before cosign, ephemeral key deleted",
			);
		} else {
			// Aborted when its ttl ran out, which was warned about then, or poisoned.
			tracing::debug!(session = %pk, "session ended by its coordinator, it held no key");
		}
		held_key
	}

	/// A session past its ttl gives up its key the moment it is asked to sign. The sweeper
	/// comes by every ten seconds; left to it, a key would sign for up to that much longer
	/// than `session_ttl` says. A session that signed in time still replays its answer.
	fn abort_if_expired(&self, s: &mut Session) {
		let expired = Instant::now().duration_since(s.created_at) >= self.limits.session_ttl;
		if expired && s.abort() {
			tracing::warn!(session = %s.pubkey(),
				"session expired before cosign, ephemeral key deleted",
			);
		}
	}

	/// Stores the attestations of a signed session. Best effort: on failure the session stays in
	/// memory and the sweeper retries.
	pub async fn persist(&self, pk: &PublicKey) {
		let att = match self.sessions.lock().get(pk) {
			Some(s) if !s.persisted => s.attestations().map(|a| a.to_vec()),
			_ => None,
		};
		let Some(att) = att else { return };
		// A cosign answer waits for this. The signatures are made and the key is gone, so a
		// database that hangs must not keep them from the caller.
		match tokio::time::timeout(PERSIST_TIMEOUT, self.db.insert(pk, &att)).await {
			Ok(Ok(())) => {
				if let Some(s) = self.sessions.lock().get_mut(pk) {
					s.persisted = true;
				}
			},
			Ok(Err(e)) => tracing::error!(session = %pk, "persisting attestations failed: {}", e),
			Err(_) => tracing::error!(session = %pk, "persisting attestations timed out"),
		}
	}

	pub async fn status(&self, pk: &PublicKey) -> Result<SessionStatus, StoreError> {
		let in_memory = self.sessions.lock().get(pk)
			.map(|s| (s.state_name(), s.attestations().map(|a| a.to_vec())));
		if let Some((state, attestations)) = in_memory {
			return Ok(SessionStatus { session_pubkey: *pk, state, attestations });
		}
		match self.db.get(pk).await? {
			Some(att) => Ok(SessionStatus {
				session_pubkey: *pk,
				state: StateName::Signed,
				attestations: Some(att),
			}),
			None => Err(StoreError::NotFound),
		}
	}

	pub async fn expire(&self, now: Instant) -> usize {
		let (aborted, to_persist) = {
			let mut map = self.sessions.lock();
			let mut aborted = 0;
			let mut to_persist = Vec::new();
			for s in map.values_mut() {
				let expired = now.duration_since(s.created_at) >= self.limits.session_ttl;
				if expired && s.abort() {
					aborted += 1;
					tracing::warn!(session = %s.pubkey(),
						"session expired before cosign, ephemeral key deleted",
					);
				}
				if s.signed().is_some() && !s.persisted {
					to_persist.push(s.pubkey());
				}
			}
			(aborted, to_persist)
		};
		// One budget for all of them. With the database gone every attempt takes its whole
		// timeout to fail, and a pass that tried each session in turn would not be back to
		// delete the keys of expired sessions until it had been through them all.
		let stored = async {
			for pk in to_persist {
				self.persist(&pk).await;
			}
		};
		if tokio::time::timeout(PERSIST_TIMEOUT, stored).await.is_err() {
			tracing::warn!("signed sessions are left to store, the next pass tries again");
		}
		self.sessions.lock().retain(|_, s| !s.evictable(now, self.limits.session_ttl));
		aborted
	}

	pub fn session_count(&self) -> usize {
		self.sessions.lock().len()
	}
}

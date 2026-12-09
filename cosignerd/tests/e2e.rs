use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bitcoin::absolute::LockTime;
use bitcoin::hashes::Hash;
use bitcoin::sighash::{Prevouts, SighashCache};
use bitcoin::transaction::Version;
use bitcoin::{
	Amount, OutPoint, ScriptBuf, Sequence, TapSighashType, Transaction, TxIn, TxOut, Txid, Witness,
};

use snot_cosignerd::auth::Coordinators;
use snot_cosignerd::session::SessionError;
use snot_cosignerd::store::{Limits, Started, Store, StoreError};
use snot_protocol::coordinator::{CoordinatorSignature, HEADER};
use snot_protocol::crypto::Hex32;
use snot_protocol::protocol::StateName;
use snot_protocol::secp::musig::{
	new_nonce_pair, AggregatedNonce, KeyAggCache, Session as MusigSession, SessionSecretRand,
};
use snot_protocol::secp::{Keypair, PublicKey};
use snot_protocol::sighash::{apply_tweak, CosignRequest, SigSpec, SighashType, Tweak};

use snot_testing::TempDb;

/// The coordinator these tests open their sessions as. Every session has one.
fn coordinator_key() -> Keypair {
	Keypair::from_secret_bytes([5u8; 32]).unwrap()
}

fn owner() -> PublicKey {
	coordinator_key().public_key()
}

/// Each test gets its own database; the TempDb must outlive the store.
async fn store() -> (TempDb, Arc<Store>) {
	store_with(Limits { max_sessions: 3, ..Limits::default() }, Coordinators::default()).await
}

async fn store_with(limits: Limits, coordinators: Coordinators) -> (TempDb, Arc<Store>) {
	let db = TempDb::new();
	let id = Keypair::from_secret_bytes([42u8; 32]).unwrap();
	let store = Store::connect(&db.path, id, "test.example".into(), limits, coordinators)
		.await.unwrap();
	(db, Arc::new(store))
}

fn bt_xonly(pk: snot_protocol::secp::XOnlyPublicKey) -> bitcoin::XOnlyPublicKey {
	bitcoin::XOnlyPublicKey::from_slice(&pk.to_byte_array()).unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn two_party_keyspend_round_trip() {
	let (_db, store) = store().await;
	let other = Keypair::from_secret_bytes([9u8; 32]).unwrap();

	let created = store.create_session(1, owner()).unwrap();
	let eph = created.session_pubkey;
	let their_nonce = created.nonces[0];
	let pubkeys: Vec<PublicKey> = vec![other.public_key(), eph];
	let refs: Vec<&PublicKey> = pubkeys.iter().collect();
	let mut cache = KeyAggCache::new(&refs);
	let tweak = Tweak::Bip341 { merkle_root: None };
	apply_tweak(&mut cache, &tweak).unwrap();
	let output_key = bt_xonly(cache.agg_pk());
	let tweaked = bitcoin::key::TweakedPublicKey::dangerous_assume_tweaked(output_key);
	let spk = ScriptBuf::new_p2tr_tweaked(tweaked);

	let funding = TxOut { value: Amount::from_sat(100_000), script_pubkey: spk.clone() };
	let spend = Transaction {
		version: Version::TWO,
		lock_time: LockTime::ZERO,
		input: vec![TxIn {
			previous_output: OutPoint::new(Txid::all_zeros(), 0),
			script_sig: ScriptBuf::new(),
			sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
			witness: Witness::new(),
		}],
		output: vec![TxOut { value: Amount::from_sat(99_000), script_pubkey: spk.clone() }],
	};
	let msg = SighashCache::new(&spend)
		.taproot_key_spend_signature_hash(
			0,
			&Prevouts::All(std::slice::from_ref(&funding)),
			TapSighashType::Default,
		)
		.unwrap()
		.to_byte_array();

	let (my_sec, my_pub) = new_nonce_pair(
		SessionSecretRand::assume_uniformly_random(rand::random()),
		Some(&cache),
		Some(other.secret_key()),
		other.public_key(),
		Some(&msg),
		None,
	);
	let req = CosignRequest {
		transactions: vec![spend.clone()],
		sigs: vec![SigSpec {
			tx_index: 0,
			input_index: 0,
			prevouts: vec![funding.clone()],
			sighash_type: SighashType::Default,
			tweak,
			pubkeys: pubkeys.clone(),
			agg_nonce: AggregatedNonce::new(&[&my_pub, &their_nonce]),
		}],
	};

	let mut bad = req.clone();
	bad.sigs[0].pubkeys[1] = other.public_key();
	assert!(
		matches!(
			store.cosign(&eph, &owner(), &bad).await,
			Err(StoreError::Session(SessionError::InvalidCosign(_)))
		),
		"a signer set without our key is refused"
	);
	assert_eq!(store.status(&eph).await.unwrap().state, StateName::Created);

	let (partials, att) = store.cosign(&eph, &owner(), &req).await.unwrap();
	assert_eq!(partials.len(), 1);
	let same = |p: &[snot_protocol::secp::musig::PartialSignature]| {
		p[0].serialize() == partials[0].serialize()
	};

	let session = MusigSession::new(&cache, req.sigs[0].agg_nonce, &msg);
	assert!(session.partial_verify(&cache, &partials[0], &their_nonce, eph));
	let mine = session.partial_sign(my_sec, &other, &cache);
	let sig = session.partial_sig_agg(&[&mine, &partials[0]]).assume_valid();
	sig.verify(&msg, &cache.agg_pk()).expect("aggregate sig valid for the output key");

	assert_eq!(att.len(), 1);
	assert!(att[0].verify());
	assert_eq!(att[0].cosigner_pubkey, store.identity_pubkey());
	assert_eq!(att[0].taproot_output_key, cache.agg_pk());
	let status = store.status(&eph).await.unwrap();
	assert_eq!(status.state, StateName::Signed);
	assert_eq!(status.attestations.as_deref(), Some(att.as_slice()));

	// Ten cosigns answer the same partial signature for as long as the session lives.
	for _ in 0..10 {
		let (again, att_again) = store.cosign(&eph, &owner(), &req).await.unwrap();
		assert!(same(&again), "replay from memory");
		assert_eq!(att_again, att);
	}
	let mut other_req = req.clone();
	other_req.sigs[0].agg_nonce = AggregatedNonce::new(&[&my_pub]);
	assert!(
		matches!(
			store.cosign(&eph, &owner(), &other_req).await,
			Err(StoreError::Session(SessionError::Finished))
		),
		"only the answered request replays"
	);
	store.expire(Instant::now() + Duration::from_secs(120)).await;
	assert_eq!(store.session_count(), 0);
	assert!(
		matches!(store.cosign(&eph, &owner(), &req).await, Err(StoreError::NotFound)),
		"signatures leave with the session"
	);
	let after = store.status(&eph).await.unwrap();
	assert_eq!(after.attestations.unwrap(), att, "attestation survives eviction");
}

/// A one-input spend of an output of `[other, session]`, tweaked for key-path only. Every call
/// aggregates a fresh nonce for the other signer, so no two requests are the same.
fn keyspend(
	session: PublicKey,
	our_nonce: &snot_protocol::secp::musig::PublicNonce,
) -> CosignRequest {
	let other = Keypair::from_secret_bytes([9u8; 32]).unwrap();
	let pubkeys = vec![other.public_key(), session];
	let mut cache = KeyAggCache::new(&pubkeys.iter().collect::<Vec<_>>());
	let tweak = Tweak::Bip341 { merkle_root: None };
	apply_tweak(&mut cache, &tweak).unwrap();
	let output_key =
		bitcoin::key::TweakedPublicKey::dangerous_assume_tweaked(bt_xonly(cache.agg_pk()));
	let spk = ScriptBuf::new_p2tr_tweaked(output_key);
	let (_, their_nonce) = new_nonce_pair(
		SessionSecretRand::assume_uniformly_random(rand::random()),
		Some(&cache),
		Some(other.secret_key()),
		other.public_key(),
		None,
		None,
	);
	CosignRequest {
		transactions: vec![Transaction {
			version: Version::TWO,
			lock_time: LockTime::ZERO,
			input: vec![TxIn {
				previous_output: OutPoint::new(Txid::all_zeros(), 0),
				script_sig: ScriptBuf::new(),
				sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
				witness: Witness::new(),
			}],
			output: vec![TxOut { value: Amount::from_sat(99_000), script_pubkey: spk.clone() }],
		}],
		sigs: vec![SigSpec {
			tx_index: 0,
			input_index: 0,
			prevouts: vec![TxOut { value: Amount::from_sat(100_000), script_pubkey: spk }],
			sighash_type: SighashType::Default,
			tweak,
			pubkeys,
			agg_nonce: AggregatedNonce::new(&[&their_nonce, our_nonce]),
		}],
	}
}

/// Requests are checked with the session lock released, so many can be ready to sign at once.
/// The key signs for exactly one of them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn racing_cosigns_sign_once() {
	let (_db, store) = store().await;
	let created = store.create_session(1, owner()).unwrap();
	let pk = created.session_pubkey;

	let mut tasks = Vec::new();
	for _ in 0..16 {
		let (store, req) = (store.clone(), keyspend(pk, &created.nonces[0]));
		tasks.push(tokio::spawn(async move {
			let answer = store.cosign(&pk, &owner(), &req).await;
			(req, answer)
		}));
	}
	let mut winners = Vec::new();
	for task in tasks {
		match task.await.unwrap() {
			(req, Ok((sigs, _))) => winners.push((req, sigs)),
			(_, Err(StoreError::Session(SessionError::Finished))) => {},
			(_, Err(e)) => panic!("unexpected refusal: {}", e),
		}
	}
	assert_eq!(winners.len(), 1, "one request was signed, the others found the key gone");
	assert_eq!(store.status(&pk).await.unwrap().state, StateName::Signed);

	// The same request in a race with itself is signed once and answered the same every time.
	let (req, sigs) = winners.pop().unwrap();
	let again = (0..8).map(|_| {
		let (store, req) = (store.clone(), req.clone());
		tokio::spawn(async move { store.cosign(&pk, &owner(), &req).await.unwrap().0 })
	});
	for task in again.collect::<Vec<_>>() {
		assert_eq!(task.await.unwrap(), sigs);
	}
}

/// Signing takes a second and a half for the most sigs a session signs by default. The key is
/// taken out of the session for it and no lock is held, so the cosigner goes on serving. The
/// session that is signing keeps to its one answer: it is not ended, aborted or forgotten, and
/// another request for it waits for that answer.
#[tokio::test(flavor = "multi_thread")]
async fn while_a_session_signs_the_others_are_served() {
	let (_db, store) = store().await;
	let created = store.create_session(1, owner()).unwrap();
	let pk = created.session_pubkey;
	let (request, another) = (keyspend(pk, &created.nonces[0]), keyspend(pk, &created.nonces[0]));
	let Started::Signing(pending) = store.start_cosign(&pk, &owner(), &request).unwrap() else {
		panic!("an open session signs");
	};

	// Every one of these takes the lock on all sessions.
	assert_eq!(store.status(&pk).await.unwrap().state, StateName::Created, "no answer yet");
	store.check_cosign(&pk, &owner()).unwrap();
	let other = store.create_session(1, owner()).unwrap();
	let other_request = keyspend(other.session_pubkey, &other.nonces[0]);
	store.cosign(&other.session_pubkey, &owner(), &other_request).await.unwrap();

	assert!(!store.abort(&pk, &owner()), "its key is with the request, which finishes");
	let late = Instant::now() + store.limits().session_ttl * 2;
	assert_eq!(store.expire(late).await, 0, "nor is it the sweeper's to delete");
	assert_eq!(store.status(&pk).await.unwrap().state, StateName::Created, "or to forget");

	let waiting = {
		let (store, request) = (store.clone(), request.clone());
		std::thread::spawn(move || {
			let same = store.cosign_blocking(&pk, &owner(), &request);
			(same, store.cosign_blocking(&pk, &owner(), &another))
		})
	};
	std::thread::sleep(Duration::from_millis(100));
	assert!(!waiting.is_finished(), "there is no answer to give or refuse yet");

	let cosigned = pending.sign().unwrap();
	assert!(cosigned.fresh);
	let (same, another) = waiting.join().unwrap();
	let same = same.unwrap();
	assert_eq!(same.partial_sigs, cosigned.partial_sigs, "the same request gets the answer");
	assert!(!same.fresh);
	assert!(matches!(another, Err(StoreError::Session(SessionError::Finished))));
	assert_eq!(store.status(&pk).await.unwrap().state, StateName::Signed);
}

/// A request that has the key and is lost before it signed, as in a panic, takes the key with
/// it. The session is left with nothing, and whoever waited for its answer is told so.
#[tokio::test(flavor = "multi_thread")]
async fn a_cosign_that_is_lost_leaves_nobody_waiting() {
	let (_db, store) = store().await;
	let created = store.create_session(1, owner()).unwrap();
	let pk = created.session_pubkey;
	let request = keyspend(pk, &created.nonces[0]);
	let Started::Signing(pending) = store.start_cosign(&pk, &owner(), &request).unwrap() else {
		panic!("an open session signs");
	};
	let waiting = {
		let (store, request) = (store.clone(), request.clone());
		std::thread::spawn(move || store.cosign_blocking(&pk, &owner(), &request))
	};
	std::thread::sleep(Duration::from_millis(100));
	assert!(!waiting.is_finished());

	drop(pending);
	let told = waiting.join().unwrap();
	assert!(matches!(told, Err(StoreError::Session(SessionError::Poisoned))));
	assert_eq!(store.status(&pk).await.unwrap().state, StateName::Poisoned);
	assert!(matches!(
		store.cosign(&pk, &owner(), &request).await,
		Err(StoreError::Session(SessionError::Poisoned)),
	));
	store.expire(Instant::now() + store.limits().session_ttl).await;
	assert_eq!(store.session_count(), 0, "and is forgotten when its time is up");
}

#[tokio::test(flavor = "multi_thread")]
async fn nonce_count_is_checked_before_the_session_limit() {
	let (_db, store) = store().await;
	assert!(matches!(
		store.create_session(0, owner()),
		Err(StoreError::Session(SessionError::NonceCount { got: 0, .. }))
	));
	assert_eq!(store.create_session(7, owner()).unwrap().nonces.len(), 7);
	assert_eq!(store.session_count(), 1);

	store.create_session(1, owner()).unwrap();
	store.create_session(1, owner()).unwrap();
	assert!(matches!(
		store.create_session(0, owner()),
		Err(StoreError::Session(SessionError::NonceCount { got: 0, .. }))
	));
	assert!(matches!(store.create_session(1024, owner()), Err(StoreError::Full)));
	assert_eq!(store.session_count(), 3);
}

#[tokio::test(flavor = "multi_thread")]
async fn abandoned_session_is_aborted_and_forgotten() {
	let (_db, store) = store().await;
	let eph = store.create_session(1, owner()).unwrap().session_pubkey;
	assert_eq!(store.expire(Instant::now() + Duration::from_secs(120)).await, 1);
	assert_eq!(store.session_count(), 0,
		"an aborted session has nothing to persist and is evicted",
	);
	assert!(matches!(store.status(&eph).await, Err(StoreError::NotFound)));
	let empty = CosignRequest { transactions: vec![], sigs: vec![] };
	assert!(store.cosign(&eph, &owner(), &empty).await.is_err());
}

/// A coordinator that gives up on a session ends it, and the session and its key go at once.
/// Only the coordinator that opened it can, and ending it again changes nothing.
#[tokio::test(flavor = "multi_thread")]
async fn an_aborted_session_signs_nothing() {
	let (_db, store) = store().await;
	let other = Keypair::from_secret_bytes([7u8; 32]).unwrap().public_key();
	let created = store.create_session(1, owner()).unwrap();
	let pk = created.session_pubkey;
	let request = keyspend(pk, &created.nonces[0]);

	assert!(!store.abort(&pk, &other));
	assert_eq!(store.status(&pk).await.unwrap().state, StateName::Created,
		"another coordinator can't end it",
	);

	assert!(store.abort(&pk, &owner()));
	assert_eq!(store.session_count(), 0, "it no longer counts toward max_sessions");
	assert!(matches!(store.status(&pk).await, Err(StoreError::NotFound)));
	assert!(matches!(store.cosign(&pk, &owner(), &request).await, Err(StoreError::NotFound)));
	assert!(matches!(store.check_cosign(&pk, &owner()), Err(StoreError::NotFound)));
	assert!(!store.abort(&pk, &owner()), "nothing left to end");
	assert!(!store.abort(&store.identity_pubkey(), &owner()), "no such session");

	// A signed session keeps its answer.
	let signed = store.create_session(1, owner()).unwrap();
	let request = keyspend(signed.session_pubkey, &signed.nonces[0]);
	let (sigs, _) = store.cosign(&signed.session_pubkey, &owner(), &request).await.unwrap();
	assert!(!store.abort(&signed.session_pubkey, &owner()));
	assert_eq!(store.status(&signed.session_pubkey).await.unwrap().state, StateName::Signed);
	let (again, _) = store.cosign(&signed.session_pubkey, &owner(), &request).await.unwrap();
	assert_eq!(again, sigs);
}

/// A cosign racing an abort for the same session: one of them wins. Once the abort deleted the
/// key, nothing signs with it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cosign_racing_an_abort_signs_only_if_it_comes_first() {
	let (_db, store) = store_with(Limits::default(), Coordinators::default()).await;
	for _ in 0..32 {
		let created = store.create_session(1, owner()).unwrap();
		let pk = created.session_pubkey;
		let cosigns = (0..4).map(|_| {
			let (store, req) = (store.clone(), keyspend(pk, &created.nonces[0]));
			tokio::spawn(async move { store.cosign(&pk, &owner(), &req).await })
		}).collect::<Vec<_>>();
		let aborted = {
			let store = store.clone();
			tokio::spawn(async move { store.abort(&pk, &owner()) }).await.unwrap()
		};
		let mut signed = 0;
		for task in cosigns {
			match task.await.unwrap() {
				Ok(_) => signed += 1,
				// Another cosign signed first, or the abort came first and the session is gone.
				Err(StoreError::Session(SessionError::Finished) | StoreError::NotFound) => {},
				Err(e) => panic!("unexpected refusal: {}", e),
			}
		}
		let state = store.status(&pk).await.ok().map(|s| s.state);
		if aborted {
			assert_eq!((signed, state), (0, None), "signed after the abort");
		} else {
			assert_eq!((signed, state), (1, Some(StateName::Signed)), "the abort found it signed");
		}
	}
}

#[tokio::test(flavor = "multi_thread")]
async fn challenge_round_trip() {
	let (_db, store) = store().await;
	let c = Hex32([5u8; 32]);
	let r = store.challenge(c);
	assert!(r.verify(&store.identity_pubkey(), "test.example", c));
	assert!(!r.verify(&store.identity_pubkey(), "other.example", c));
}

mod http {
	use super::*;
	use axum::body::Body;
	use axum::http::{Request, StatusCode};
	use http_body_util::BodyExt;
	use tower::ServiceExt;

	fn signed(key: &Keypair, method: &str, path: &str, body: &str) -> Option<CoordinatorSignature> {
		let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
		Some(CoordinatorSignature::sign(key, now, "test.example", method, path, body.as_bytes()))
	}

	/// A request as the tests' coordinator makes it, signed. What asks for no signature takes
	/// no notice of it.
	async fn call(
		app: &axum::Router,
		method: &str,
		uri: &str,
		body: Option<serde_json::Value>,
	) -> (StatusCode, serde_json::Value) {
		let body = body.map(|b| b.to_string()).unwrap_or_default();
		let signature = signed(&coordinator_key(), method, uri, &body).unwrap();
		let req = Request::builder()
			.method(method)
			.uri(uri)
			.header("content-type", "application/json")
			.header(HEADER, signature.to_string())
			.body(Body::from(body))
			.unwrap();
		let resp = app.clone().oneshot(req).await.unwrap();
		let status = resp.status();
		let bytes = resp.into_body().collect().await.unwrap().to_bytes();
		let json = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
		(status, json)
	}

	#[tokio::test(flavor = "multi_thread")]
	async fn routes_and_status_codes() {
		let (_db, store) = store().await;
		let app = snot_cosignerd::api::router(store.clone());
		let (s, info) = call(&app, "GET", "/api/v1/info", None).await;
		assert_eq!(s, StatusCode::OK);
		assert_eq!(info["domain"], "test.example");
		assert_eq!(info["cosigner_pubkey"], store.identity_pubkey().to_string());
		let (s, wk) = call(&app, "GET", "/.well-known/snot", None).await;
		assert_eq!(s, StatusCode::OK);
		assert_eq!(wk, info, "well-known file equals info");
		let (s, spec) = call(&app, "GET", "/api-docs/openapi.json", None).await;
		assert_eq!(s, StatusCode::OK);
		assert_eq!(spec, serde_json::to_value(snot_cosignerd::api::api_doc()).unwrap());
		for route in [
			"/.well-known/snot",
			"/api/v1/info",
			"/api/v1/challenge",
			"/api/v1/session",
			"/api/v1/session/{session_pubkey}",
			"/api/v1/session/{session_pubkey}/cosign",
		] {
			assert!(spec["paths"].get(route).is_some(), "{} missing from the spec", route);
		}
		// The spec asks for the header where the cosigner does, with no way around it.
		let header = serde_json::json!([{ "coordinator": [] }]);
		for (route, method, asks) in [
			("/api/v1/limits", "get", true),
			("/api/v1/session", "post", true),
			("/api/v1/session/{session_pubkey}/cosign", "post", true),
			("/api/v1/session/{session_pubkey}", "get", false),
			("/api/v1/session/{session_pubkey}", "delete", true),
			("/api/v1/challenge", "post", false),
			("/api/v1/info", "get", false),
		] {
			let operation = &spec["paths"][route][method];
			let security = operation.get("security");
			assert_eq!(security, asks.then_some(&header), "{} {}", method, route);
			assert_eq!(operation["responses"].get("401").is_some(), asks, "{} {}", method, route);
		}
		for uri in [
			"/swagger-ui",
			"/swagger-ui/swagger-ui-bundle.js",
			"/swagger-ui/swagger-ui.css",
		] {
			let req = Request::builder().uri(uri).body(Body::empty()).unwrap();
			let resp = app.clone().oneshot(req).await.unwrap();
			assert_eq!(resp.status(), StatusCode::OK, "{}", uri);
		}

		let body = serde_json::json!({"challenge": "11".repeat(32)});
		let (s, c) = call(&app, "POST", "/api/v1/challenge", Some(body)).await;
		assert_eq!(s, StatusCode::OK);
		let c: snot_protocol::challenge::ChallengeResponse = serde_json::from_value(c).unwrap();
		let challenge = snot_protocol::crypto::Hex32([0x11; 32]);
		assert!(c.verify(&store.identity_pubkey(), "test.example", challenge));

		let (s, created) = call(&app, "POST", "/api/v1/session", None).await;
		assert_eq!(s, StatusCode::OK, "an empty body means one nonce");
		let pk = created["session_pubkey"].as_str().unwrap().to_owned();
		assert_eq!(created["nonces"].as_array().unwrap().len(), 1);
		let (s, created) =
			call(&app, "POST", "/api/v1/session", Some(serde_json::json!({"nb_nonces": 3}))).await;
		assert_eq!(s, StatusCode::OK);
		assert_eq!(created["nonces"].as_array().unwrap().len(), 3);
		let (s, err) =
			call(&app, "POST", "/api/v1/session", Some(serde_json::json!({"nb_nonces": 0}))).await;
		assert_eq!(s, StatusCode::BAD_REQUEST);
		assert!(err["message"].as_str().unwrap().contains("nb_nonces"), "{}", err);
		let not_a_number = serde_json::json!({"nb_nonces": "x"});
		let (s, _) = call(&app, "POST", "/api/v1/session", Some(not_a_number)).await;
		assert_eq!(s, StatusCode::BAD_REQUEST);
		let misspelt = serde_json::json!({"nb_nonce": 3});
		let (s, err) = call(&app, "POST", "/api/v1/session", Some(misspelt)).await;
		assert_eq!(s, StatusCode::BAD_REQUEST, "not a session with one nonce: {}", err);
		assert!(err["message"].as_str().unwrap().contains("nb_nonce"), "{}", err);

		let (s, err) = call(&app, "GET", "/api/v1/session/02", None).await;
		assert_eq!(s, StatusCode::BAD_REQUEST);
		assert_eq!(err, serde_json::json!({"message": "invalid pubkey"}));
		let unknown = format!("/api/v1/session/{}", store.identity_pubkey());
		let (s, _) = call(&app, "GET", &unknown, None).await;
		assert_eq!(s, StatusCode::NOT_FOUND);

		let bad = serde_json::json!({"transactions": ["00"], "sigs": []});
		let (s, _) = call(&app, "POST", &format!("/api/v1/session/{}/cosign", pk), Some(bad)).await;
		assert_eq!(s, StatusCode::BAD_REQUEST);
		let empty = serde_json::json!({"transactions": [], "sigs": []});
		let cosign = format!("/api/v1/session/{}/cosign", pk);
		let (s, err) = call(&app, "POST", &cosign, Some(empty)).await;
		assert_eq!(s, StatusCode::BAD_REQUEST);
		assert_eq!(err["message"], "invalid data: no sigs requested");
		let (s, err) =
			call(&app, "GET", &format!("/api/v1/session/{}", store.identity_pubkey()), None).await;
		assert_eq!(s, StatusCode::NOT_FOUND);
		assert_eq!(err["message"], "unknown session");

		let (s, st) = call(&app, "GET", &format!("/api/v1/session/{}", pk), None).await;
		assert_eq!(s, StatusCode::OK);
		assert_eq!(st["state"], "created");
		assert!(st["attestations"].is_null());

		let session = format!("/api/v1/session/{}", pk);
		let (s, body) = call(&app, "DELETE", &session, None).await;
		assert_eq!((s, body), (StatusCode::OK, serde_json::Value::Null));
		let (s, _) = call(&app, "GET", &session, None).await;
		assert_eq!(s, StatusCode::NOT_FOUND, "the session is gone");
		let empty = serde_json::json!({"transactions": [], "sigs": []});
		let (s, _) = call(&app, "POST", &cosign, Some(empty)).await;
		assert_eq!(s, StatusCode::NOT_FOUND, "refused before the body is looked at");
		let (s, _) = call(&app, "DELETE", &session, None).await;
		assert_eq!(s, StatusCode::OK, "ending it again changes nothing");
		let (s, _) = call(&app, "DELETE", &unknown, None).await;
		assert_eq!(s, StatusCode::OK, "nor does ending a session that is not there");
		let (s, err) = call(&app, "DELETE", "/api/v1/session/02", None).await;
		assert_eq!(s, StatusCode::BAD_REQUEST);
		assert_eq!(err, serde_json::json!({"message": "invalid pubkey"}));
	}

	/// Making nonces takes time, most of a second for the 21845 a session may ask for by
	/// default, too long for a thread that serves every other request. On a runtime with one
	/// thread, another request is answered while they are made.
	#[tokio::test]
	async fn opening_a_session_holds_up_nobody_else() {
		use futures_util::future::{Either, select};

		let (_db, store) = store().await;
		let app = snot_cosignerd::api::router(store.clone());
		let many = serde_json::json!({"nb_nonces": 1024});
		let open = std::pin::pin!(call(&app, "POST", "/api/v1/session", Some(many)));
		let info = std::pin::pin!(call(&app, "GET", "/api/v1/info", None));
		// `open` is polled first. Made in place, its nonces are done before `info` gets a turn.
		match select(open, info).await {
			Either::Left(_) => panic!("the nonces were made on the thread that serves requests"),
			Either::Right(((s, _), open)) => {
				assert_eq!(s, StatusCode::OK);
				let (s, created) = open.await;
				assert_eq!(s, StatusCode::OK);
				assert_eq!(created["nonces"].as_array().unwrap().len(), 1024);
			},
		}
	}

	/// The whole ceremony over HTTP, as a coordinator runs it.
	#[tokio::test(flavor = "multi_thread")]
	async fn cosign_signs_replays_and_attests() {
		let (_db, store) = store().await;
		let app = snot_cosignerd::api::router(store.clone());

		let (s, created) = call(&app, "POST", "/api/v1/session", None).await;
		assert_eq!(s, StatusCode::OK);
		let created: snot_protocol::protocol::SessionCreated =
			serde_json::from_value(created).unwrap();
		let pk = created.session_pubkey;
		let req = keyspend(pk, &created.nonces[0]);
		let cosign = format!("/api/v1/session/{}/cosign", pk);
		let body = serde_json::to_value(&req).unwrap();

		let (s, answer) = call(&app, "POST", &cosign, Some(body.clone())).await;
		assert_eq!(s, StatusCode::OK, "{}", answer);
		let answer: snot_protocol::protocol::CosignResponse =
			serde_json::from_value(answer).unwrap();
		assert_eq!(answer.partial_sigs.len(), 1);

		// The partial signature is ours, over the sighash of the request, with nonce 0.
		let spec = &req.sigs[0];
		let mut cache = KeyAggCache::new(&spec.pubkeys.iter().collect::<Vec<_>>());
		apply_tweak(&mut cache, &spec.tweak).unwrap();
		let msg = snot_protocol::sighash::compute(&req).unwrap()[0].sighash.0;
		let session = MusigSession::new(&cache, spec.agg_nonce, &msg);
		assert!(session.partial_verify(&cache, &answer.partial_sigs[0], &created.nonces[0], pk));

		assert_eq!(answer.attestations.len(), 1);
		assert!(answer.attestations[0].verify());
		assert_eq!(answer.attestations[0].cosigner_pubkey, store.identity_pubkey());
		assert_eq!(answer.attestations[0].taproot_output_key, cache.agg_pk());

		let (s, again) = call(&app, "POST", &cosign, Some(body)).await;
		assert_eq!(s, StatusCode::OK);
		assert_eq!(again, serde_json::to_value(&answer).unwrap(), "the same request replays");
		let other = serde_json::to_value(keyspend(pk, &created.nonces[0])).unwrap();
		let (s, err) = call(&app, "POST", &cosign, Some(other)).await;
		assert_eq!(s, StatusCode::CONFLICT, "the key signs once: {}", err);

		let (s, st) = call(&app, "GET", &format!("/api/v1/session/{}", pk), None).await;
		assert_eq!(s, StatusCode::OK);
		assert_eq!(st["state"], "signed");
		assert_eq!(st["attestations"][0], answer.attestations[0].to_string());

		// Once the session is gone the attestations are still served, the signatures are not.
		store.expire(Instant::now() + Duration::from_secs(120)).await;
		let (s, st) = call(&app, "GET", &format!("/api/v1/session/{}", pk), None).await;
		assert_eq!(s, StatusCode::OK);
		assert_eq!(st["attestations"][0], answer.attestations[0].to_string());
		let late = serde_json::to_value(&req).unwrap();
		assert_eq!(call(&app, "POST", &cosign, Some(late)).await.0, StatusCode::NOT_FOUND);
	}

	/// Only a cosign request is large. Everything else is read up to a few kilobytes.
	#[tokio::test(flavor = "multi_thread")]
	async fn small_requests_have_a_small_body_limit() {
		let (_db, store) = store().await;
		let app = snot_cosignerd::api::router(store.clone());
		let padding = " ".repeat(5000);

		let padded = format!("{{\"nb_nonces\": 1}}{}", padding);
		let (s, err) = post_signed(&app, "/api/v1/session", &padded, None).await;
		assert_eq!(s, StatusCode::PAYLOAD_TOO_LARGE);
		assert!(err["message"].is_string(), "the API's error body: {}", err);
		assert_eq!(store.session_count(), 0);

		let padded = format!("{{\"challenge\": \"{}\"}}{}", "11".repeat(32), padding);
		let (s, err) = post_signed(&app, "/api/v1/challenge", &padded, None).await;
		assert_eq!(s, StatusCode::PAYLOAD_TOO_LARGE);
		assert!(err["message"].is_string(), "the API's error body: {}", err);

		// A cosign request of the same size is read: its limit is the configured one.
		let (_, created) = call(&app, "POST", "/api/v1/session", None).await;
		let created: snot_protocol::protocol::SessionCreated =
			serde_json::from_value(created).unwrap();
		let cosign = format!("/api/v1/session/{}/cosign", created.session_pubkey);
		let req = keyspend(created.session_pubkey, &created.nonces[0]);
		let padded = format!("{}{}", serde_json::to_string(&req).unwrap(), padding);
		let signature = signed(&coordinator_key(), "POST", &cosign, &padded);
		let (s, answer) = post_signed(&app, &cosign, &padded, signature).await;
		assert_eq!(s, StatusCode::OK, "{}", answer);
	}

	#[tokio::test(flavor = "multi_thread")]
	async fn configured_limits() {
		let limits = Limits { max_nonces: 2, max_cosign_body_bytes: 1024, ..Limits::default() };
		let (_db, store) = store_with(limits, Coordinators::default()).await;
		let app = snot_cosignerd::api::router(store.clone());

		let (_, limits) = call(&app, "GET", "/api/v1/limits", None).await;
		assert_eq!(
			limits,
			serde_json::json!({
				"session_ttl_secs": 60, "max_nonces": 2, "max_cosign_body_bytes": 1024,
			})
		);

		let (s, err) =
			call(&app, "POST", "/api/v1/session", Some(serde_json::json!({"nb_nonces": 3}))).await;
		assert_eq!(s, StatusCode::BAD_REQUEST);
		assert_eq!(err["message"], "nb_nonces must be between 1 and 2, got 3");
		let (s, created) =
			call(&app, "POST", "/api/v1/session", Some(serde_json::json!({"nb_nonces": 2}))).await;
		assert_eq!(s, StatusCode::OK);
		let pk = created["session_pubkey"].as_str().unwrap().to_owned();

		let big = serde_json::json!({"transactions": ["00".repeat(1024)], "sigs": []});
		let (s, _) =
			call(&app, "POST", &format!("/api/v1/session/{}/cosign", pk), Some(big.clone())).await;
		assert_eq!(s, StatusCode::PAYLOAD_TOO_LARGE);
		let unknown = format!("/api/v1/session/{}/cosign", store.identity_pubkey());
		let (s, err) = call(&app, "POST", &unknown, Some(big)).await;
		assert_eq!(s, StatusCode::NOT_FOUND, "the session is checked before the body is read");
		assert_eq!(err["message"], "unknown session");

		let (s, st) = call(&app, "GET", &format!("/api/v1/session/{}", pk), None).await;
		assert_eq!(s, StatusCode::OK);
		assert_eq!(st["state"], "created", "a refused body leaves the session open");
	}

	async fn post_signed(
		app: &axum::Router,
		uri: &str,
		body: &str,
		auth: Option<CoordinatorSignature>,
	) -> (StatusCode, serde_json::Value) {
		let mut req = Request::builder().method("POST").uri(uri)
			.header("content-type", "application/json");
		if let Some(a) = auth {
			req = req.header(HEADER, a.to_string());
		}
		let req = req.body(Body::from(body.to_owned())).unwrap();
		let resp = app.clone().oneshot(req).await.unwrap();
		let status = resp.status();
		let bytes = resp.into_body().collect().await.unwrap().to_bytes();
		(status, serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null))
	}

	async fn get_signed(
		app: &axum::Router,
		uri: &str,
		auth: Option<CoordinatorSignature>,
	) -> (StatusCode, serde_json::Value) {
		without_body(app, "GET", uri, auth).await
	}

	async fn delete_signed(
		app: &axum::Router,
		uri: &str,
		auth: Option<CoordinatorSignature>,
	) -> (StatusCode, serde_json::Value) {
		without_body(app, "DELETE", uri, auth).await
	}

	async fn without_body(
		app: &axum::Router,
		method: &str,
		uri: &str,
		auth: Option<CoordinatorSignature>,
	) -> (StatusCode, serde_json::Value) {
		let mut req = Request::builder().method(method).uri(uri);
		if let Some(a) = auth {
			req = req.header(HEADER, a.to_string());
		}
		let resp = app.clone().oneshot(req.body(Body::empty()).unwrap()).await.unwrap();
		let status = resp.status();
		let bytes = resp.into_body().collect().await.unwrap().to_bytes();
		(status, serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null))
	}

	#[tokio::test(flavor = "multi_thread")]
	async fn only_listed_coordinators() {
		let coordinator = Keypair::from_secret_bytes([5u8; 32]).unwrap();
		let stranger = Keypair::from_secret_bytes([6u8; 32]).unwrap();
		let second = Keypair::from_secret_bytes([7u8; 32]).unwrap();
		let listed = Coordinators {
			allowed: vec![coordinator.public_key(), second.public_key()],
			..Coordinators::default()
		};
		let (_db, store) = store_with(Limits::default(), listed).await;
		let app = snot_cosignerd::api::router(store.clone());
		let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
		let sign = |key: &Keypair, path: &str, body: &str| {
			Some(CoordinatorSignature::sign(
				key, now, "test.example", "POST", path, body.as_bytes(),
			))
		};

		let (_, info) = call(&app, "GET", "/api/v1/info", None).await;
		assert!(info.get("coordinators").is_none(), "the list is not published: {}", info);

		let limits = "/api/v1/limits";
		let sign_get = |key: &Keypair| {
			Some(CoordinatorSignature::sign(key, now, "test.example", "GET", limits, b""))
		};
		assert_eq!(get_signed(&app, limits, None).await.0, StatusCode::UNAUTHORIZED);
		assert_eq!(get_signed(&app, limits, sign_get(&stranger)).await.0, StatusCode::FORBIDDEN);
		let (s, l) = get_signed(&app, limits, sign_get(&coordinator)).await;
		assert_eq!(s, StatusCode::OK);
		assert_eq!(l["max_nonces"], 21845);

		let open = "/api/v1/session";
		let body = r#"{"nb_nonces": 1}"#;
		let (s, err) = post_signed(&app, open, body, None).await;
		assert_eq!(s, StatusCode::UNAUTHORIZED);
		assert_eq!(err["message"], "missing snot-coordinator header");
		let (s, err) = post_signed(&app, open, body, sign(&stranger, open, body)).await;
		assert_eq!(s, StatusCode::FORBIDDEN);
		assert!(err["message"].as_str().unwrap().contains("not allowed"), "{}", err);
		let other_body = sign(&coordinator, open, r#"{"nb_nonces": 9}"#);
		let (s, _) = post_signed(&app, open, body, other_body).await;
		assert_eq!(s, StatusCode::UNAUTHORIZED, "the signature commits to the body");
		let (s, created) = post_signed(&app, open, body, sign(&coordinator, open, body)).await;
		assert_eq!(s, StatusCode::OK);
		let pk = created["session_pubkey"].as_str().unwrap().to_owned();
		let session = format!("/api/v1/session/{}", pk);
		let sign_delete = |key: &Keypair| {
			Some(CoordinatorSignature::sign(key, now, "test.example", "DELETE", &session, b""))
		};
		let (s, _) = delete_signed(&app, &session, None).await;
		assert_eq!(s, StatusCode::UNAUTHORIZED);
		let (s, _) = delete_signed(&app, &session, sign_delete(&stranger)).await;
		assert_eq!(s, StatusCode::FORBIDDEN);
		assert_eq!(store.status(&pk.parse().unwrap()).await.unwrap().state, StateName::Created);

		let unknown = format!("/api/v1/session/{}/cosign", store.identity_pubkey());
		let (s, _) = post_signed(&app, &unknown, "{}", None).await;
		assert_eq!(s, StatusCode::UNAUTHORIZED, "the coordinator is checked before the session");
		let cosign = format!("/api/v1/session/{}/cosign", pk);
		let empty = r#"{"transactions": [], "sigs": []}"#;
		let (s, _) = post_signed(&app, &cosign, empty, sign(&coordinator, open, empty)).await;
		assert_eq!(s, StatusCode::UNAUTHORIZED, "the signature commits to the path");
		let right_path = sign(&coordinator, &cosign, empty);
		let (s, err) = post_signed(&app, &cosign, empty, right_path).await;
		assert_eq!(s, StatusCode::BAD_REQUEST, "past the coordinator check: {}", err);
		assert_eq!(err["message"], "invalid data: no sigs requested");

		// The list is private: naming a key without being able to sign for it gets the same
		// answer whether the key is listed or not.
		let forged = |named: &Keypair| {
			let by_stranger = CoordinatorSignature::sign(
				&stranger, now, "test.example", "GET", "/somewhere/else", b"",
			);
			Some(CoordinatorSignature { coordinator_pubkey: named.public_key(), ..by_stranger })
		};
		let for_listed = get_signed(&app, limits, forged(&coordinator)).await;
		let for_stranger = get_signed(&app, limits, forged(&stranger)).await;
		assert_eq!(for_listed.0, StatusCode::UNAUTHORIZED);
		assert_eq!(for_listed, for_stranger);
		let for_listed = post_signed(&app, open, body, forged(&coordinator)).await;
		let for_stranger = post_signed(&app, open, body, forged(&stranger)).await;
		assert_eq!(for_listed.0, StatusCode::UNAUTHORIZED);
		assert_eq!(for_listed, for_stranger);
	}

	/// A cosigner without a list serves any key, and nobody without one. The key is who a
	/// session belongs to, so there is no session to open, or to sign with, without it.
	#[tokio::test(flavor = "multi_thread")]
	async fn an_open_cosigner_serves_any_key_and_nobody_without_one() {
		let (_db, store) = store().await;
		let app = snot_cosignerd::api::router(store.clone());
		let owner = Keypair::from_secret_bytes([8u8; 32]).unwrap();
		let other = Keypair::from_secret_bytes([7u8; 32]).unwrap();
		let open = "/api/v1/session";
		let limits = "/api/v1/limits";

		// No header, or one that is not right, opens nothing and is told nothing.
		let (s, err) = post_signed(&app, open, "", None).await;
		assert_eq!(s, StatusCode::UNAUTHORIZED);
		assert_eq!(err["message"], "missing snot-coordinator header");
		assert_eq!(get_signed(&app, limits, None).await.0, StatusCode::UNAUTHORIZED);
		let (s, _) =
			post_signed(&app, open, "", signed(&owner, "POST", open, "another body")).await;
		assert_eq!(s, StatusCode::UNAUTHORIZED);
		let (s, _) = post_signed(&app, open, "", signed(&owner, "GET", limits, "")).await;
		assert_eq!(s, StatusCode::UNAUTHORIZED, "a signature for another request");
		assert_eq!(store.session_count(), 0);

		// Any key that signs is served. Neither of these is on a list; there is none.
		for key in [&owner, &other] {
			let (s, l) = get_signed(&app, limits, signed(key, "GET", limits, "")).await;
			assert_eq!(s, StatusCode::OK);
			assert_eq!(l["max_nonces"], 21845);
		}
		let (s, created) = post_signed(&app, open, "", signed(&owner, "POST", open, "")).await;
		assert_eq!(s, StatusCode::OK);
		let created: snot_protocol::protocol::SessionCreated =
			serde_json::from_value(created).unwrap();
		let pk = created.session_pubkey;
		let cosign = format!("/api/v1/session/{}/cosign", pk);
		let body = serde_json::to_string(&keyspend(pk, &created.nonces[0])).unwrap();

		// The session signs for the key that opened it and for nobody else.
		let (s, _) = post_signed(&app, &cosign, &body, None).await;
		assert_eq!(s, StatusCode::UNAUTHORIZED, "by whoever learned the session key");
		let (s, _) =
			post_signed(&app, &cosign, &body, signed(&other, "POST", &cosign, &body)).await;
		assert_eq!(s, StatusCode::NOT_FOUND, "signed, but by someone else");
		assert_eq!(store.status(&pk).await.unwrap().state, StateName::Created, "nothing signed");
		let (s, _) =
			post_signed(&app, &cosign, &body, signed(&owner, "POST", &cosign, &body)).await;
		assert_eq!(s, StatusCode::OK);

		// What is public stays public: the state of a session, the identity, a challenge.
		let unsigned = Request::builder()
			.uri(format!("/api/v1/session/{}", pk))
			.body(Body::empty())
			.unwrap();
		assert_eq!(app.clone().oneshot(unsigned).await.unwrap().status(), StatusCode::OK);
		assert_eq!(get_signed(&app, "/api/v1/info", None).await.0, StatusCode::OK);
		let challenge = format!("{{\"challenge\": \"{}\"}}", "11".repeat(32));
		let (s, _) = post_signed(&app, "/api/v1/challenge", &challenge, None).await;
		assert_eq!(s, StatusCode::OK);
	}

	/// A session key is no secret: every signer of the aggregate sees it. Knowing it must not
	/// be enough to use up the one signature of someone else's session.
	#[tokio::test(flavor = "multi_thread")]
	async fn a_session_signs_only_for_the_coordinator_that_opened_it() {
		let owner = Keypair::from_secret_bytes([5u8; 32]).unwrap();
		let other = Keypair::from_secret_bytes([7u8; 32]).unwrap();
		let listed = Coordinators {
			allowed: vec![owner.public_key(), other.public_key()],
			..Coordinators::default()
		};
		let (_db, store) = store_with(Limits::default(), listed).await;
		let app = snot_cosignerd::api::router(store.clone());
		let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
		let sign = |key: &Keypair, path: &str, body: &str| {
			Some(CoordinatorSignature::sign(
				key, now, "test.example", "POST", path, body.as_bytes(),
			))
		};

		let open = "/api/v1/session";
		let (s, created) = post_signed(&app, open, "", sign(&owner, open, "")).await;
		assert_eq!(s, StatusCode::OK);
		let created: snot_protocol::protocol::SessionCreated =
			serde_json::from_value(created).unwrap();
		let pk = created.session_pubkey;
		let cosign = format!("/api/v1/session/{}/cosign", pk);
		let theirs = serde_json::to_string(&keyspend(pk, &created.nonces[0])).unwrap();
		let ours = serde_json::to_string(&keyspend(pk, &created.nonces[0])).unwrap();

		// Another listed coordinator, signing its own request correctly, is told the same as
		// for a session that does not exist, and before its body is read.
		let (s, err) = post_signed(&app, &cosign, &theirs, sign(&other, &cosign, &theirs)).await;
		assert_eq!(s, StatusCode::NOT_FOUND);
		let nowhere = format!("/api/v1/session/{}/cosign", store.identity_pubkey());
		let missing = post_signed(&app, &nowhere, &theirs, sign(&other, &nowhere, &theirs)).await;
		assert_eq!((s, err), missing, "not told apart from a session that is not there");
		let huge = "x".repeat(Limits::default().max_cosign_body_bytes + 1);
		let (s, _) = post_signed(&app, &cosign, &huge, sign(&other, &cosign, "")).await;
		assert_eq!(s, StatusCode::NOT_FOUND, "refused on the header, not 413 on the body");

		// Naming the owner without its signature gets the body read, and no further.
		let forged = sign(&other, &cosign, &theirs)
			.map(|s| CoordinatorSignature { coordinator_pubkey: owner.public_key(), ..s });
		let (s, _) = post_signed(&app, &cosign, &theirs, forged).await;
		assert_eq!(s, StatusCode::UNAUTHORIZED);

		// Nor can it end the session, and it is told the same as for one that is not there.
		let sign_delete = |key: &Keypair, path: &str| {
			Some(CoordinatorSignature::sign(key, now, "test.example", "DELETE", path, b""))
		};
		let session = format!("/api/v1/session/{}", pk);
		let gone = format!("/api/v1/session/{}", store.identity_pubkey());
		let ended = delete_signed(&app, &session, sign_delete(&other, &session)).await;
		assert_eq!(ended, delete_signed(&app, &gone, sign_delete(&other, &gone)).await);
		assert_eq!(ended.0, StatusCode::OK);
		let (s, _) = delete_signed(&app, &session, sign_delete(&owner, &gone)).await;
		assert_eq!(s, StatusCode::UNAUTHORIZED, "the signature commits to the path");
		assert_eq!(store.status(&pk).await.unwrap().state, StateName::Created, "still open");

		// Below the API the rule is the same.
		let req: CosignRequest = serde_json::from_str(&theirs).unwrap();
		assert!(matches!(
			store.cosign(&pk, &other.public_key(), &req).await,
			Err(StoreError::NotFound)
		));
		assert_eq!(store.status(&pk).await.unwrap().state, StateName::Created, "nothing signed");

		let (s, answer) = post_signed(&app, &cosign, &ours, sign(&owner, &cosign, &ours)).await;
		assert_eq!(s, StatusCode::OK, "{}", answer);
		assert_eq!(answer["partial_sigs"].as_array().unwrap().len(), 1);

		// Nor does the other coordinator get the answer by asking again with the same request.
		let (s, _) = post_signed(&app, &cosign, &ours, sign(&other, &cosign, &ours)).await;
		assert_eq!(s, StatusCode::NOT_FOUND);
		let (s, again) = post_signed(&app, &cosign, &ours, sign(&owner, &cosign, &ours)).await;
		assert_eq!((s, again), (StatusCode::OK, answer));
	}
}

#[tokio::test(flavor = "multi_thread")]
async fn session_limit() {
	let (_db, store) = store().await;
	let pk = store.create_session(1, owner()).unwrap().session_pubkey;
	store.create_session(1, owner()).unwrap();
	store.create_session(1, owner()).unwrap();
	assert!(matches!(store.create_session(1, owner()), Err(StoreError::Full)));
	store.expire(Instant::now() + Duration::from_secs(120)).await;
	assert_eq!(store.session_count(), 0, "expired sessions are aborted and evicted");
	assert!(matches!(store.status(&pk).await, Err(StoreError::NotFound)));
	store.create_session(1, owner()).unwrap();
}

/// The sweeper runs every ten seconds. A session does not sign in the time between its ttl
/// and the sweeper's next visit.
#[tokio::test(flavor = "multi_thread")]
async fn a_session_past_its_ttl_does_not_sign() {
	let ttl = Duration::from_millis(400);
	let limits = Limits { session_ttl: ttl, ..Limits::default() };
	let (_db, store) = store_with(limits, Coordinators::default()).await;
	let late = store.create_session(1, owner()).unwrap();
	let asked = store.create_session(1, owner()).unwrap();
	let in_time = store.create_session(1, owner()).unwrap();
	let request = keyspend(in_time.session_pubkey, &in_time.nonces[0]);
	let (sigs, _) = store.cosign(&in_time.session_pubkey, &owner(), &request).await.unwrap();

	tokio::time::sleep(ttl + Duration::from_millis(100)).await;
	// No sweeper in this test: all three sessions are still in memory.
	assert_eq!(store.session_count(), 3);

	let refused = store
		.cosign(&late.session_pubkey, &owner(), &keyspend(late.session_pubkey, &late.nonces[0]))
		.await;
	assert!(matches!(refused, Err(StoreError::Session(SessionError::Finished))));
	assert_eq!(store.status(&late.session_pubkey).await.unwrap().state, StateName::Aborted);
	assert!(!store.abort(&late.session_pubkey, &owner()), "it expired, nothing left to end");

	// The check a handler makes before it reads a body says the same, and deletes the key.
	let refused = store.check_cosign(&asked.session_pubkey, &owner());
	assert!(matches!(refused, Err(StoreError::Session(SessionError::Finished))));
	assert_eq!(store.status(&asked.session_pubkey).await.unwrap().state, StateName::Aborted);

	// A session that signed in time has no key left to protect and still answers.
	let (again, _) = store.cosign(&in_time.session_pubkey, &owner(), &request).await.unwrap();
	assert_eq!(again, sigs);
}

/// With the database locked by another writer, storing a signed session takes five seconds to
/// fail. The sweeper must not spend that on every signed session in turn: the keys of sessions
/// that expire meanwhile wait for its next pass to be deleted.
#[tokio::test(flavor = "multi_thread")]
async fn a_database_that_is_locked_does_not_hold_up_the_sweeper() {
	use diesel::connection::SimpleConnection;
	use diesel::{Connection, SqliteConnection};

	let (db, store) = store_with(Limits::default(), Coordinators::default()).await;
	for _ in 0..3 {
		let s = store.create_session(1, owner()).unwrap();
		let request = keyspend(s.session_pubkey, &s.nonces[0]);
		// Signed and not stored, as after a cosign that could not reach the database.
		store.cosign_blocking(&s.session_pubkey, &owner(), &request).unwrap();
	}
	store.create_session(1, owner()).unwrap();
	let mut locker = SqliteConnection::establish(db.path.to_str().unwrap()).unwrap();
	locker.batch_execute("BEGIN IMMEDIATE").unwrap();

	let started = Instant::now();
	let aborted = store.expire(started + store.limits().session_ttl).await;
	let took = started.elapsed();
	assert_eq!(aborted, 1, "the abandoned session's key is deleted");
	assert!(took < Duration::from_secs(9), "one wait for the database, not three: {:?}", took);
	assert_eq!(store.session_count(), 3, "it is forgotten, what signed is kept until stored");

	locker.batch_execute("ROLLBACK").unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn expire_respects_the_ttl_and_the_state() {
	let (_db, store) = store().await;
	let ttl = store.limits().session_ttl;
	let young = store.create_session(1, owner()).unwrap().session_pubkey;
	let old = store.create_session(1, owner()).unwrap().session_pubkey;
	let t0 = Instant::now();

	// Nothing is old enough yet: no session aborted, none evicted.
	assert_eq!(store.expire(t0 + ttl / 2).await, 0);
	assert_eq!(store.session_count(), 2);
	assert_eq!(store.status(&young).await.unwrap().state, StateName::Created);

	// Past the TTL every live session is aborted, counted once, and gone from memory.
	assert_eq!(store.expire(t0 + ttl).await, 2);
	assert_eq!(store.session_count(), 0);
	assert!(matches!(store.status(&old).await, Err(StoreError::NotFound)));
	assert_eq!(store.expire(t0 + ttl * 2).await, 0, "nothing left to abort");
}

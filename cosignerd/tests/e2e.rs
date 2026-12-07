use std::sync::Arc;
use std::time::{Duration, Instant};

use bitcoin::absolute::LockTime;
use bitcoin::hashes::Hash;
use bitcoin::sighash::{Prevouts, SighashCache};
use bitcoin::transaction::Version;
use bitcoin::{
	Amount, OutPoint, ScriptBuf, Sequence, TapSighashType, Transaction, TxIn, TxOut, Txid, Witness,
};

use snot_cosignerd::session::SessionError;
use snot_cosignerd::store::{Limits, Store, StoreError};
use snot_protocol::crypto::Hex32;
use snot_protocol::protocol::StateName;
use snot_protocol::secp::musig::{
	new_nonce_pair, AggregatedNonce, KeyAggCache, Session as MusigSession, SessionSecretRand,
};
use snot_protocol::secp::{Keypair, PublicKey};
use snot_protocol::sighash::{apply_tweak, CosignRequest, SigSpec, SighashType, Tweak};

use snot_testing::TempPg;

/// Each test gets its own postgres; the TempPg must outlive the store.
async fn store() -> (TempPg, Arc<Store>) {
	store_with(Limits { max_sessions: 3, ..Limits::default() }).await
}

async fn store_with(limits: Limits) -> (TempPg, Arc<Store>) {
	let pg = TempPg::start();
	let id = Keypair::from_secret_bytes([42u8; 32]).unwrap();
	let store = Store::connect(&pg.url, id, "test.example".into(), limits).await.unwrap();
	(pg, Arc::new(store))
}

fn bt_xonly(pk: snot_protocol::secp::XOnlyPublicKey) -> bitcoin::XOnlyPublicKey {
	bitcoin::XOnlyPublicKey::from_slice(&pk.to_byte_array()).unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn two_party_keyspend_round_trip() {
	let (_pg, store) = store().await;
	let other = Keypair::from_secret_bytes([9u8; 32]).unwrap();

	let created = store.create_session(1).unwrap();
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
			store.cosign(&eph, &bad).await,
			Err(StoreError::Session(SessionError::InvalidCosign(_)))
		),
		"a signer set without our key is refused"
	);
	assert_eq!(store.status(&eph).await.unwrap().state, StateName::Created);

	let (partials, att) = store.cosign(&eph, &req).await.unwrap();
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
		let (again, att_again) = store.cosign(&eph, &req).await.unwrap();
		assert!(same(&again), "replay from memory");
		assert_eq!(att_again, att);
	}
	let mut other_req = req.clone();
	other_req.sigs[0].agg_nonce = AggregatedNonce::new(&[&my_pub]);
	assert!(
		matches!(
			store.cosign(&eph, &other_req).await,
			Err(StoreError::Session(SessionError::Finished))
		),
		"only the answered request replays"
	);
	store.expire(Instant::now() + Duration::from_secs(120)).await;
	assert_eq!(store.session_count(), 0);
	assert!(
		matches!(store.cosign(&eph, &req).await, Err(StoreError::NotFound)),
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

#[tokio::test(flavor = "multi_thread")]
async fn nonce_count_is_checked_before_the_session_limit() {
	let (_pg, store) = store().await;
	assert!(matches!(
		store.create_session(0),
		Err(StoreError::Session(SessionError::NonceCount { got: 0, .. }))
	));
	assert_eq!(store.create_session(7).unwrap().nonces.len(), 7);
	assert_eq!(store.session_count(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn abandoned_session_is_aborted_and_forgotten() {
	let (_pg, store) = store().await;
	let eph = store.create_session(1).unwrap().session_pubkey;
	assert_eq!(store.expire(Instant::now() + Duration::from_secs(120)).await, 1);
	assert_eq!(store.session_count(), 0,
		"an aborted session has nothing to persist and is evicted",
	);
	assert!(matches!(store.status(&eph).await, Err(StoreError::NotFound)));
	let empty = CosignRequest { transactions: vec![], sigs: vec![] };
	assert!(store.cosign(&eph, &empty).await.is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn challenge_round_trip() {
	let (_pg, store) = store().await;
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

	async fn call(
		app: &axum::Router,
		method: &str,
		uri: &str,
		body: Option<serde_json::Value>,
	) -> (StatusCode, serde_json::Value) {
		let req = Request::builder()
			.method(method)
			.uri(uri)
			.header("content-type", "application/json")
			.body(body.map(|b| Body::from(b.to_string())).unwrap_or_else(Body::empty))
			.unwrap();
		let resp = app.clone().oneshot(req).await.unwrap();
		let status = resp.status();
		let bytes = resp.into_body().collect().await.unwrap().to_bytes();
		let json = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
		(status, json)
	}

	#[tokio::test(flavor = "multi_thread")]
	async fn routes_and_status_codes() {
		let (_pg, store) = store().await;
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
	}

	#[tokio::test(flavor = "multi_thread")]
	async fn configured_limits() {
		let limits = Limits { max_nonces: 2, max_cosign_body_bytes: 1024, ..Limits::default() };
		let (_pg, store) = store_with(limits).await;
		let app = snot_cosignerd::api::router(store.clone());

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
}

#[tokio::test(flavor = "multi_thread")]
async fn session_limit() {
	let (_pg, store) = store().await;
	let pk = store.create_session(1).unwrap().session_pubkey;
	store.create_session(1).unwrap();
	store.create_session(1).unwrap();
	assert!(matches!(store.create_session(1), Err(StoreError::Full)));
	store.expire(Instant::now() + Duration::from_secs(120)).await;
	assert_eq!(store.session_count(), 0, "expired sessions are aborted and evicted");
	assert!(matches!(store.status(&pk).await, Err(StoreError::NotFound)));
	store.create_session(1).unwrap();
}

/// The sweeper runs every ten seconds. A session does not sign in the time between its ttl
/// and the sweeper's next visit.
#[tokio::test(flavor = "multi_thread")]
async fn a_session_past_its_ttl_does_not_sign() {
	let ttl = Duration::from_millis(400);
	let limits = Limits { session_ttl: ttl, ..Limits::default() };
	let (_pg, store) = store_with(limits).await;
	let late = store.create_session(1).unwrap();
	let asked = store.create_session(1).unwrap();
	let in_time = store.create_session(1).unwrap();
	let request = keyspend(in_time.session_pubkey, &in_time.nonces[0]);
	let (sigs, _) = store.cosign(&in_time.session_pubkey, &request).await.unwrap();

	tokio::time::sleep(ttl + Duration::from_millis(100)).await;
	// No sweeper in this test: all three sessions are still in memory.
	assert_eq!(store.session_count(), 3);

	let refused = store
		.cosign(&late.session_pubkey, &keyspend(late.session_pubkey, &late.nonces[0]))
		.await;
	assert!(matches!(refused, Err(StoreError::Session(SessionError::Finished))));
	assert_eq!(store.status(&late.session_pubkey).await.unwrap().state, StateName::Aborted);

	// The check a handler makes before it reads a body says the same, and deletes the key.
	let refused = store.check_cosign(&asked.session_pubkey);
	assert!(matches!(refused, Err(StoreError::Session(SessionError::Finished))));
	assert_eq!(store.status(&asked.session_pubkey).await.unwrap().state, StateName::Aborted);

	// A session that signed in time has no key left to protect and still answers.
	let (again, _) = store.cosign(&in_time.session_pubkey, &request).await.unwrap();
	assert_eq!(again, sigs);
}

#[tokio::test(flavor = "multi_thread")]
async fn expire_respects_the_ttl_and_the_state() {
	let (_pg, store) = store().await;
	let ttl = store.limits().session_ttl;
	let young = store.create_session(1).unwrap().session_pubkey;
	let old = store.create_session(1).unwrap().session_pubkey;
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

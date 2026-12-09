//! The generated client against a running cosigner.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::http::{StatusCode, header};
use axum::routing::post;
use reqwest_middleware::ClientBuilder;

use snot_cosignerd::auth::Coordinators;
use snot_cosignerd::store::{Limits, Store};
use snot_cosignerd_client::apis::configuration::Configuration;
use snot_cosignerd_client::apis::{identity_api, session_api, Error};
use snot_cosignerd_client::coordinator::{CoordinatorAuth, MAX_ANSWER_BYTES};
use snot_cosignerd_client::models::{CosignRequest, CreateSession, StateName};
use snot_protocol::crypto::Hex32;
use snot_protocol::refresh::{RefreshAttempt, RefreshCommitment};
use snot_protocol::secp::Keypair;

use snot_testing::TempPg;

/// A cosigner on a local port that serves only `coordinator`.
async fn cosigner(coordinator: &Keypair) -> (TempPg, Arc<Store>, String) {
	let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
	let domain = listener.local_addr().unwrap().to_string();
	let pg = TempPg::start();
	let id = Keypair::from_secret_bytes([42u8; 32]).unwrap();
	let coordinators = Coordinators {
		allowed: vec![coordinator.public_key()],
		..Coordinators::default()
	};
	let store = Store::connect(&pg.url, id, domain.clone(), Limits::default(), coordinators)
		.await.unwrap();
	let store = Arc::new(store);
	let app = snot_cosignerd::api::router(store.clone());
	tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
	(pg, store, domain)
}

fn config(domain: &str, coordinator: Option<&Keypair>) -> Configuration {
	let client = match coordinator {
		Some(key) => CoordinatorAuth::client(*key, Duration::from_secs(10)).unwrap(),
		None => ClientBuilder::new(reqwest_middleware::reqwest::Client::new()).build(),
	};
	Configuration { base_path: format!("http://{}", domain), client, ..Configuration::default() }
}

/// Something that answers on a local port, and the `host:port` it answers at.
async fn serve(app: Router) -> String {
	let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
	let addr = listener.local_addr().unwrap().to_string();
	tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
	addr
}

fn status<T>(e: Error<T>) -> u16 {
	match e {
		Error::ResponseError(r) => r.status.as_u16(),
		e => panic!("not an error answer: {}", e),
	}
}

#[tokio::test(flavor = "multi_thread")]
async fn generated_client_signs_as_a_coordinator() {
	let coordinator = Keypair::from_secret_bytes([5u8; 32]).unwrap();
	let stranger = Keypair::from_secret_bytes([6u8; 32]).unwrap();
	let (_pg, store, domain) = cosigner(&coordinator).await;
	let signed = config(&domain, Some(&coordinator));

	let info = identity_api::info(&config(&domain, None)).await.unwrap();
	assert_eq!(info.domain, domain);
	assert_eq!(info.cosigner_pubkey, store.identity_pubkey());

	let limits = session_api::limits(&signed).await.unwrap();
	assert_eq!(limits.max_nonces, Limits::default().max_nonces);
	let unsigned = session_api::limits(&config(&domain, None)).await.unwrap_err();
	assert_eq!(status(unsigned), 401);
	let unlisted = session_api::limits(&config(&domain, Some(&stranger))).await.unwrap_err();
	assert_eq!(status(unlisted), 403);

	let created = session_api::create_session(&signed, Some(CreateSession { nb_nonces: 2, refresh_v1: None }))
		.await.unwrap();
	assert_eq!(created.nonces.len(), 2);
	assert!(created.refresh_v1.is_none());
	let session = created.session_pubkey.to_string();
	// Without a body the client sends `null`.
	let one = session_api::create_session(&signed, None).await.unwrap();
	assert_eq!(one.nonces.len(), 1);

	// The cosigner checks the signature over the body before it refuses the body itself.
	let empty = CosignRequest { transactions: vec![], sigs: vec![] };
	let refused = session_api::cosign(&signed, &session, empty).await.unwrap_err();
	assert_eq!(status(refused), 400);
	let state = session_api::status(&signed, &session).await.unwrap().state;
	assert_eq!(state, StateName::Created);

	let unsigned = session_api::abort(&config(&domain, None), &session).await.unwrap_err();
	assert_eq!(status(unsigned), 401);
	session_api::abort(&signed, &session).await.unwrap();
	let gone = session_api::status(&signed, &session).await.unwrap_err();
	assert_eq!(status(gone), 404);
}

/// A cosigner is somebody else's server. One that answers with a redirect would otherwise have
/// the coordinator send its signed request to any address the coordinator can reach.
#[tokio::test(flavor = "multi_thread")]
async fn a_redirect_from_a_cosigner_is_not_followed() {
	let key = Keypair::from_secret_bytes([5u8; 32]).unwrap();
	let hits = Arc::new(AtomicUsize::new(0));
	let count = hits.clone();
	let internal = serve(Router::new().route(
		"/internal",
		post(move || {
			count.fetch_add(1, Ordering::SeqCst);
			async {}
		}),
	))
	.await;
	let location = format!("http://{}/internal", internal);
	let cosigner = serve(Router::new().route(
		"/api/v1/session",
		post(move || {
			let location = location.clone();
			async move { (StatusCode::TEMPORARY_REDIRECT, [(header::LOCATION, location)]) }
		}),
	))
	.await;

	let refused = session_api::create_session(&config(&cosigner, Some(&key)), None).await;
	assert!(refused.is_err(), "a redirect is not a session");
	assert_eq!(hits.load(Ordering::SeqCst), 0, "the signed request went nowhere else");

	// A client built another way follows, and is told.
	let client = ClientBuilder::new(reqwest_middleware::reqwest::Client::new())
		.with(CoordinatorAuth::new(key))
		.build();
	let base_path = format!("http://{}", cosigner);
	let following = Configuration { base_path, client, ..Configuration::default() };
	let told = session_api::create_session(&following, None).await.unwrap_err();
	assert!(told.to_string().contains("redirected to"), "{}", told);
	assert_eq!(hits.load(Ordering::SeqCst), 1);
}

/// Everything an error was caused by, in one line.
fn causes(e: &dyn std::error::Error) -> String {
	let mut said = e.to_string();
	let mut cause = e.source();
	while let Some(c) = cause {
		said = format!("{}: {}", said, c);
		cause = c.source();
	}
	said
}

/// The generated calls read an answer to its end before they look at it.
#[tokio::test(flavor = "multi_thread")]
async fn an_answer_too_large_is_not_read() {
	const JSON: [(header::HeaderName, &str); 1] = [(header::CONTENT_TYPE, "application/json")];
	let key = Keypair::from_secret_bytes([5u8; 32]).unwrap();
	let open = |cosigner: String| async move {
		let refused = session_api::create_session(&config(&cosigner, Some(&key)), None).await;
		causes(&refused.unwrap_err())
	};

	// With a length, one byte over.
	let large = Router::new().route(
		"/api/v1/session",
		post(|| async { (JSON, vec![b' '; MAX_ANSWER_BYTES + 1]) }),
	);
	let said = open(serve(large).await).await;
	assert!(said.contains("length limit exceeded"), "{}", said);

	// Without a length and without an end. Unbounded, this runs into the client's timeout.
	let endless = Router::new().route(
		"/api/v1/session",
		post(|| async {
			let chunk = || Ok::<_, std::io::Error>(vec![b' '; 64 * 1024]);
			(JSON, Body::from_stream(futures_util::stream::repeat_with(chunk)))
		}),
	);
	let said = open(serve(endless).await).await;
	assert!(said.contains("length limit exceeded"), "{}", said);
}

#[tokio::test(flavor = "multi_thread")]
async fn refresh_session_binds_both_keys_to_the_attempt_and_nonce_order() {
	let coordinator = Keypair::from_secret_bytes([5; 32]).unwrap();
	let (_pg, store, domain) = cosigner(&coordinator).await;
	let client = config(&domain, Some(&coordinator));
	let attempt = RefreshAttempt { genesis_hash: Hex32([1; 32]), attempt_id: Hex32([2; 32]) };
	let request = CreateSession { nb_nonces: 2, refresh_v1: Some(attempt) };
	let first = session_api::create_session(&client, Some(request.clone())).await.unwrap();
	let other = session_api::create_session(&client, Some(request)).await.unwrap();
	let receipt = first.refresh_v1.unwrap();
	let owner = coordinator.public_key();
	let identity = store.identity_pubkey();
	assert_eq!(receipt.nonce_digest, RefreshCommitment::nonce_digest(&first.nonces));
	let mut reversed = first.nonces;
	reversed.reverse();
	assert_ne!(receipt.nonce_digest, RefreshCommitment::nonce_digest(&reversed));

	assert!(receipt.verify(attempt, owner, identity, first.session_pubkey));
	assert!(!receipt.verify(attempt, owner, identity, other.session_pubkey));
	assert!(!receipt.verify(attempt, identity, owner, first.session_pubkey));
	assert!(!receipt.verify(RefreshAttempt { genesis_hash: Hex32([4; 32]), ..attempt },
		owner, identity, first.session_pubkey));
	assert!(!receipt.verify(RefreshAttempt { attempt_id: Hex32([3; 32]), ..attempt },
		owner, identity, first.session_pubkey));
	let mut corrupt = receipt.clone();
	corrupt.nonce_digest = RefreshCommitment::nonce_digest(&other.nonces);
	assert!(!corrupt.verify(attempt, owner, identity, first.session_pubkey));
	corrupt = receipt;
	corrupt.session_signature = other.refresh_v1.unwrap().session_signature;
	assert!(!corrupt.verify(attempt, owner, identity, first.session_pubkey));
}

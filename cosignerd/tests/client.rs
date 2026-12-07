//! The generated client against a running cosigner.

use std::sync::Arc;

use reqwest_middleware::ClientBuilder;

use snot_cosignerd::auth::Coordinators;
use snot_cosignerd::store::{Limits, Store};
use snot_cosignerd_client::apis::configuration::Configuration;
use snot_cosignerd_client::apis::{identity_api, session_api, Error};
use snot_cosignerd_client::coordinator::CoordinatorAuth;
use snot_cosignerd_client::models::{CosignRequest, CreateSession, StateName};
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
	let mut client = ClientBuilder::new(reqwest_middleware::reqwest::Client::new());
	if let Some(key) = coordinator {
		client = client.with(CoordinatorAuth::new(*key));
	}
	Configuration {
		base_path: format!("http://{}", domain),
		client: client.build(),
		..Configuration::default()
	}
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

	let created = session_api::create_session(&signed, Some(CreateSession { nb_nonces: 2 }))
		.await.unwrap();
	assert_eq!(created.nonces.len(), 2);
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

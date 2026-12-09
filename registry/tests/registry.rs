use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use axum::response::IntoResponse;
use axum::routing::get;
use axum::{Json, Router};
use reqwest::StatusCode;

use snot_cosignerd::auth::Coordinators;
use snot_cosignerd::store::{Limits, Store};
use snot_protocol::secp::Keypair;
use snot_registry::api::{router, Registry};
use snot_registry::db::Db;
use snot_registry::health::{check_all, Watch};
use snot_registry::verify::Verifier;
use snot_registry::{AttestationVerdict, Cosigner, CosignerPage, RegisterRequest};

use snot_testing::{TempDb, TempPg};

/// The databases of one test: postgres for the registry, SQLite for the cosigners it checks.
struct Dbs {
	pg: TempPg,
	cosigners: TempDb,
}

impl Dbs {
	fn new() -> Dbs {
		Dbs { pg: TempPg::start(), cosigners: TempDb::new() }
	}
}

async fn serve(app: Router) -> SocketAddr {
	let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
	let addr = listener.local_addr().unwrap();
	tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
	addr
}

/// A domain: cosignerd at /api/v1 plus the well-known file, which may advertise any key.
/// `claimed_domain` lets a test serve a well-known file that names another domain.
async fn domain_with(
	store: Arc<Store>,
	well_known: snot_protocol::secp::PublicKey,
	claimed_domain: Option<String>,
) -> String {
	let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
	let addr = listener.local_addr().unwrap();
	let claimed = claimed_domain.unwrap_or_else(|| addr.to_string());
	let app = Router::new().fallback_service(snot_cosignerd::api::router(store)).route(
		"/.well-known/snot",
		get(move || async move {
			Json(serde_json::json!({ "domain": claimed, "cosigner_pubkey": well_known }))
		}),
	);
	tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
	addr.to_string()
}

/// A valid registrable domain: binds first so the store can sign for its own address.
async fn domain_for_store(dbs: &Dbs, seed: u8) -> (String, snot_protocol::secp::PublicKey) {
	let probe = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
	let addr = probe.local_addr().unwrap();
	drop(probe);
	let s = store(dbs, seed, &addr.to_string()).await;
	let pk = s.identity_pubkey();
	let app = Router::new().fallback_service(snot_cosignerd::api::router(s)).route(
		"/.well-known/snot",
		get(move || async move {
			Json(serde_json::json!({ "domain": addr.to_string(), "cosigner_pubkey": pk }))
		}),
	);
	let listener = tokio::net::TcpListener::bind(addr).await.unwrap();
	tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
	(addr.to_string(), pk)
}

async fn domain(store: Arc<Store>, well_known: snot_protocol::secp::PublicKey) -> String {
	domain_with(store, well_known, None).await
}

/// Cosigner stores share one SQLite database; the registry has its own postgres.
async fn store(dbs: &Dbs, seed: u8, domain: &str) -> Arc<Store> {
	let id = Keypair::from_secret_bytes([seed; 32]).unwrap();
	Arc::new(
		Store::connect(
			&dbs.cosigners.path,
			id,
			domain.into(),
			Limits { max_sessions: 100, ..Limits::default() },
			Coordinators::default(),
		)
		.await
		.unwrap(),
	)
}

async fn registry(dbs: &Dbs, allow_insecure: bool) -> String {
	let db = Db::connect(&dbs.pg.url).await.expect("connect and migrate");
	let reg = Arc::new(Registry { db, verifier: Verifier::new(allow_insecure) });
	format!("http://{}/api/v1/cosigner", serve(router(reg)).await)
}

#[tokio::test(flavor = "multi_thread")]
async fn register_and_query() {
	let dbs = Dbs::new();
	let http = reqwest::Client::new();

	// The domain is only known after binding, and the store signs challenges for its
	// domain, so bind first with a placeholder and rebuild the store with the real one.
	let probe = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
	let addr = probe.local_addr().unwrap();
	drop(probe);
	let good = store(&dbs, 1, &addr.to_string()).await;
	let app = Router::new().fallback_service(snot_cosignerd::api::router(good.clone())).route(
		"/.well-known/snot",
		get({
			let pk = good.identity_pubkey();
			move || async move {
				Json(serde_json::json!({ "domain": addr.to_string(), "cosigner_pubkey": pk }))
			}
		}),
	);
	let listener = tokio::net::TcpListener::bind(addr).await.unwrap();
	tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
	let good_domain = addr.to_string();

	let reg = registry(&dbs, true).await;

	let root = reg.trim_end_matches("/api/v1/cosigner").to_owned();
	for path in [
		"/api-docs/openapi.json",
		"/swagger-ui",
		"/swagger-ui/swagger-ui-bundle.js",
		"/swagger-ui/swagger-ui.css",
	] {
		let r = http.get(format!("{}{}", root, path)).send().await.unwrap();
		assert_eq!(r.status(), StatusCode::OK, "{}", path);
	}

	// Happy path.
	let req = RegisterRequest { pubkey: good.identity_pubkey(), domain: good_domain.clone() };
	let resp = http.post(&reg).json(&req).send().await.unwrap();
	assert_eq!(resp.status(), StatusCode::OK, "{}", resp.text().await.unwrap());
	let c: Cosigner = resp.json().await.unwrap();
	assert_eq!(c.pubkey, good.identity_pubkey());
	assert_eq!(c.domain, good_domain);
	assert_eq!(c.registered_at, c.updated_at);
	assert_eq!(c.healthy, Some(true), "registration counts as a health check");
	assert_eq!(c.checked_at, Some(c.registered_at));

	// An attestation by the registered identity at its domain verifies; a wrong domain,
	// a tampered list or an unknown identity each fail their own check.
	let verify_url = format!("{}/api/v1/attestation/verify", root);
	let verdict = |att: snot_protocol::attestation::SnotOutputKeyAttestation| {
		let http = http.clone();
		let url = verify_url.clone();
		async move {
			let body = serde_json::json!({ "attestation": att });
			let r = http.post(&url).json(&body).send().await.unwrap();
			assert_eq!(r.status(), StatusCode::OK);
			r.json::<AttestationVerdict>().await.unwrap()
		}
	};
	let q = Keypair::from_secret_bytes([5u8; 32]).unwrap().x_only_public_key().0;
	let identity = Keypair::from_secret_bytes([1u8; 32]).unwrap();
	let good_att = snot_protocol::attestation::SnotOutputKeyAttestation::sign(&identity, q);
	let v = verdict(good_att.clone()).await;
	assert!(v.valid && v.signature_valid && v.registered, "{:?}", v);
	assert_eq!(v.cosigner.as_ref().map(|c| c.pubkey), Some(good.identity_pubkey()));
	let mut tampered = good_att.clone();
	tampered.taproot_output_key =
		Keypair::from_secret_bytes([6u8; 32]).unwrap().x_only_public_key().0;
	let v = verdict(tampered).await;
	assert!(!v.valid && !v.signature_valid && v.registered, "{:?}", v);
	let stranger = Keypair::from_secret_bytes([9u8; 32]).unwrap();
	let v = verdict(snot_protocol::attestation::SnotOutputKeyAttestation::sign(&stranger, q)).await;
	assert!(!v.valid && v.signature_valid && !v.registered && v.cosigner.is_none(), "{:?}", v);

	// Re-registering keeps registered_at and bumps updated_at.
	tokio::time::sleep(Duration::from_millis(20)).await;
	let again: Cosigner = http.post(&reg).json(&req).send().await.unwrap().json().await.unwrap();
	assert_eq!(again.registered_at, c.registered_at);
	assert!(again.updated_at > c.updated_at);

	// Query by domain, by pubkey, and a miss.
	let by_domain: CosignerPage = http.get(&reg).query(&[("domain", &good_domain)])
		.send().await.unwrap().json().await.unwrap();
	assert_eq!(by_domain.cosigners.len(), 1);
	assert_eq!(by_domain.cosigners[0].pubkey, c.pubkey);
	assert!(by_domain.next_cursor.is_none());
	let by_pk: CosignerPage = http.get(&reg).query(&[("pubkey", c.pubkey.to_string())])
		.send().await.unwrap().json().await.unwrap();
	assert_eq!(by_pk.cosigners.len(), 1);
	let miss: CosignerPage = http.get(&reg).query(&[("domain", "nobody.example")])
		.send().await.unwrap().json().await.unwrap();
	assert!(miss.cosigners.is_empty());

	// Well-known advertises a key the domain does not control.
	let other = store(&dbs, 2, "other").await;
	let bad = RegisterRequest { pubkey: other.identity_pubkey(), domain: good_domain.clone() };
	let resp = http.post(&reg).json(&bad).send().await.unwrap();
	assert_eq!(resp.status(), StatusCode::FORBIDDEN);
	assert!(resp.text().await.unwrap().contains("well-known pubkey"));

	// Well-known claims the other key, but the cosigner answers with its own key.
	let liar_domain = domain(good.clone(), other.identity_pubkey()).await;
	let bad = RegisterRequest { pubkey: other.identity_pubkey(), domain: liar_domain };
	let resp = http.post(&reg).json(&bad).send().await.unwrap();
	assert_eq!(resp.status(), StatusCode::FORBIDDEN);
	assert!(resp.text().await.unwrap().contains("challenge signature"));

	// The cosigner signs for a different domain than the one being registered.
	let wrong_domain_store = store(&dbs, 3, "someone-else.example").await;
	let d = domain(wrong_domain_store.clone(), wrong_domain_store.identity_pubkey()).await;
	let bad = RegisterRequest { pubkey: wrong_domain_store.identity_pubkey(), domain: d };
	let resp = http.post(&reg).json(&bad).send().await.unwrap();
	assert_eq!(resp.status(), StatusCode::FORBIDDEN);
	assert!(resp.text().await.unwrap().contains("signature invalid"));

	// Well-known file names a different domain than the one being registered.
	let claimer = store(&dbs, 4, "claimer").await;
	let d = domain_with(claimer.clone(), claimer.identity_pubkey(), Some("other.example".into()))
		.await;
	let bad = RegisterRequest { pubkey: claimer.identity_pubkey(), domain: d };
	let resp = http.post(&reg).json(&bad).send().await.unwrap();
	assert_eq!(resp.status(), StatusCode::FORBIDDEN);
	assert!(resp.text().await.unwrap().contains("names domain other.example"));

	// Nothing listening.
	let bad = RegisterRequest { pubkey: good.identity_pubkey(), domain: "127.0.0.1:1".into() };
	assert_eq!(http.post(&reg).json(&bad).send().await.unwrap().status(), StatusCode::FORBIDDEN);

	// Malformed domain.
	let bad = RegisterRequest {
		pubkey: good.identity_pubkey(),
		domain: "https://x.example".into(),
	};
	assert_eq!(http.post(&reg).json(&bad).send().await.unwrap().status(), StatusCode::BAD_REQUEST);

	// Only the good registration made it into the table.
	let all: CosignerPage = http.get(&reg).send().await.unwrap().json().await.unwrap();
	assert_eq!(all.cosigners.len(), 1);

	// Pagination: two more valid cosigners, then walk pages of one.
	for seed in [10u8, 11] {
		let (d, pk) = domain_for_store(&dbs, seed).await;
		let req = RegisterRequest { pubkey: pk, domain: d };
		let resp = http.post(&reg).json(&req).send().await.unwrap();
		assert_eq!(resp.status(), StatusCode::OK, "{}", resp.text().await.unwrap());
	}
	let mut seen = Vec::new();
	let mut cursor: Option<String> = None;
	let mut pages = 0;
	loop {
		let mut q = vec![("limit", "1".to_owned())];
		if let Some(c) = &cursor {
			q.push(("cursor", c.clone()));
		}
		let page: CosignerPage = http.get(&reg).query(&q)
			.send().await.unwrap().json().await.unwrap();
		assert!(page.cosigners.len() <= 1);
		seen.extend(page.cosigners.into_iter().map(|c| (c.domain, c.pubkey)));
		pages += 1;
		match page.next_cursor {
			Some(c) => cursor = Some(c),
			None => break,
		}
	}
	assert_eq!(pages, 3);
	assert_eq!(seen.len(), 3);
	let mut sorted = seen.clone();
	sorted.sort();
	sorted.dedup();
	assert_eq!(sorted, seen, "pages are ordered and disjoint");
	let resp = http.get(&reg).query(&[("cursor", "not-base64!")]).send().await.unwrap();
	assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

	// A strict registry refuses loopback before touching the network.
	let strict = registry(&dbs, false).await;
	let resp = http.post(&strict).json(&req).send().await.unwrap();
	assert_eq!(resp.status(), StatusCode::FORBIDDEN);
	assert!(resp.text().await.unwrap().contains("private or loopback"));
}

#[tokio::test(flavor = "multi_thread")]
async fn create_and_start_read_the_config_file() {
	let dbs = Dbs::new();
	let dir = std::env::temp_dir().join(format!("snot-registry-{}", rand::random::<u32>()));
	std::fs::create_dir_all(&dir).unwrap();
	let config = dir.join("registryd.toml");
	let toml = format!("listen = \"127.0.0.1:3595\"\ndatabase_url = {:?}\n", dbs.pg.url);
	std::fs::write(&config, toml).unwrap();
	let bin = env!("CARGO_BIN_EXE_registryd");

	let out = std::process::Command::new(bin)
		.arg("-C").arg(&config).arg("create")
		.output()
		.unwrap();
	assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));

	let mut child = std::process::Command::new(bin)
		.arg("-C").arg(&config).arg("start")
		.stdout(std::process::Stdio::piped())
		.stderr(std::process::Stdio::piped())
		.spawn()
		.unwrap();
	tokio::time::sleep(Duration::from_millis(1500)).await;
	child.kill().unwrap();
	let out = child.wait_with_output().unwrap();
	let log = format!("{}{}",
		String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr),
	);
	assert!(log.contains("listening on 127.0.0.1:3595"), "{}", log);
	std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn health_job_marks_live_and_dead_cosigners() {
	let dbs = Dbs::new();
	let db = Db::connect(&dbs.pg.url).await.expect("connect and migrate");
	let reg = Registry { db: db.clone(), verifier: Verifier::new(true) };

	// Inserted directly: the health job does not care how a row got there.
	let (live_domain, live_pk) = domain_for_store(&dbs, 21).await;
	let dead_pk = store(&dbs, 22, "dead").await.identity_pubkey();
	for (domain, pubkey) in [(live_domain.clone(), live_pk), ("127.0.0.1:1".to_string(), dead_pk)] {
		db.upsert(&snot_registry::db::NewCosigner { pubkey, domain }).await.unwrap();
	}
	let before = db.all().await.unwrap();
	assert!(before.iter().all(|c| c.healthy == Some(true)),
		"an upsert is optimistic; the job corrects it",
	);

	let day = Duration::from_secs(24 * 60 * 60);
	let mut watch = Watch::default();
	let (total, healthy) = check_all(&reg, day, &mut watch).await.unwrap();
	assert_eq!((total, healthy), (2, 1));
	for c in db.all().await.unwrap() {
		assert_eq!(c.healthy, Some(c.domain == live_domain), "{}", c.domain);
		assert!(c.checked_at.is_some());
	}

	// The cutoff is taken when the pass starts, so a cosigner that passes during it stays.
	let (total, healthy) = check_all(&reg, Duration::ZERO, &mut watch).await.unwrap();
	assert_eq!((total, healthy), (2, 1));
	let left = db.all().await.unwrap().into_iter().map(|c| c.pubkey).collect::<Vec<_>>();
	assert_eq!(left, vec![live_pk], "the dead cosigner is removed");
}

const WEEK: Duration = Duration::from_secs(7 * 24 * 60 * 60);

/// A registry with its database, and no API: the health job is called by the test.
async fn watched(dbs: &Dbs) -> (Db, Registry) {
	let db = Db::connect(&dbs.pg.url).await.expect("connect and migrate");
	(db.clone(), Registry { db, verifier: Verifier::new(true) })
}

/// A cosigner as `domain_for_store` makes one, that fails its checks while the switch is set.
async fn domain_with_switch(
	dbs: &Dbs,
	seed: u8,
) -> (String, snot_protocol::secp::PublicKey, Arc<AtomicBool>) {
	let probe = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
	let addr = probe.local_addr().unwrap();
	drop(probe);
	let s = store(dbs, seed, &addr.to_string()).await;
	let pk = s.identity_pubkey();
	let down = Arc::new(AtomicBool::new(false));
	let switch = down.clone();
	let app = Router::new().fallback_service(snot_cosignerd::api::router(s)).route(
		"/.well-known/snot",
		get(move || async move {
			if switch.load(Ordering::SeqCst) {
				return StatusCode::SERVICE_UNAVAILABLE.into_response();
			}
			Json(serde_json::json!({ "domain": addr.to_string(), "cosigner_pubkey": pk }))
				.into_response()
		}),
	);
	let listener = tokio::net::TcpListener::bind(addr).await.unwrap();
	tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
	(addr.to_string(), pk, down)
}

/// A cosigner nobody answers for, registered all the same.
async fn dead_cosigner(dbs: &Dbs, db: &Db, seed: u8) -> snot_protocol::secp::PublicKey {
	let pubkey = store(dbs, seed, "dead").await.identity_pubkey();
	let domain = "127.0.0.1:1".to_string();
	db.upsert(&snot_registry::db::NewCosigner { pubkey, domain }).await.unwrap();
	pubkey
}

/// As if `days` had gone by: every date the registry keeps of a cosigner is that much older.
/// Only the database ages. A `Watch` holds a date while no cosigner passes, so this is for
/// after a pass in which one passed, or before a new `Watch`.
async fn days_pass(dbs: &Dbs, days: u32) {
	let (client, connection) =
		tokio_postgres::connect(&dbs.pg.url, tokio_postgres::NoTls).await.unwrap();
	tokio::spawn(connection);
	let older = |column: &str| format!("{column} = {column} - interval '{days} days'");
	let dates = ["registered_at", "updated_at", "checked_at", "healthy_at", "unhealthy_since"];
	let set = dates.map(older).join(", ");
	client.batch_execute(&format!("UPDATE cosigners SET {set}")).await.unwrap();
}

async fn listed(db: &Db) -> Vec<snot_protocol::secp::PublicKey> {
	db.all().await.unwrap().into_iter().map(|c| c.pubkey).collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_cosigner_is_removed_for_the_time_it_was_seen_failing() {
	let dbs = Dbs::new();
	let (db, reg) = watched(&dbs).await;
	let (live_domain, live) = domain_for_store(&dbs, 41).await;
	db.upsert(&snot_registry::db::NewCosigner { pubkey: live, domain: live_domain }).await.unwrap();
	let dead = dead_cosigner(&dbs, &db, 42).await;
	let mut watch = Watch::default();

	assert_eq!(check_all(&reg, WEEK, &mut watch).await.unwrap(), (2, 1));
	days_pass(&dbs, 6).await;
	assert_eq!(check_all(&reg, WEEK, &mut watch).await.unwrap(), (2, 1));
	assert!(listed(&db).await.contains(&dead), "six days are not a week");

	days_pass(&dbs, 2).await;
	assert_eq!(check_all(&reg, WEEK, &mut watch).await.unwrap(), (2, 1));
	assert_eq!(listed(&db).await, vec![live]);
}

/// A registry that was stopped for longer than `max_unhealthy_duration`, or restored from a
/// backup that old, knows nothing of that time. It removed every cosigner that failed the one
/// check it ran when it came back.
#[tokio::test(flavor = "multi_thread")]
async fn the_time_a_registry_was_stopped_counts_against_nobody() {
	let dbs = Dbs::new();
	let (db, reg) = watched(&dbs).await;
	let (live_domain, live) = domain_for_store(&dbs, 43).await;
	db.upsert(&snot_registry::db::NewCosigner { pubkey: live, domain: live_domain }).await.unwrap();
	let (late_domain, late, late_is_down) = domain_with_switch(&dbs, 44).await;
	db.upsert(&snot_registry::db::NewCosigner { pubkey: late, domain: late_domain }).await.unwrap();
	let dead = dead_cosigner(&dbs, &db, 45).await;

	// The registry sees one cosigner fail for a day, and is stopped.
	let mut watch = Watch::default();
	assert_eq!(check_all(&reg, WEEK, &mut watch).await.unwrap(), (3, 2));
	days_pass(&dbs, 1).await;
	assert_eq!(check_all(&reg, WEEK, &mut watch).await.unwrap(), (3, 2));

	// Eight days later it is started, at a moment another cosigner does not answer.
	days_pass(&dbs, 8).await;
	late_is_down.store(true, Ordering::SeqCst);
	let mut watch = Watch::default();
	assert_eq!(check_all(&reg, WEEK, &mut watch).await.unwrap(), (3, 1));
	let all = listed(&db).await;
	assert!(all.contains(&late), "one failed check after eight days of not looking");
	assert!(all.contains(&dead), "seen failing for a day");
	late_is_down.store(false, Ordering::SeqCst);

	// The day it was seen failing before still counts: six more make a week.
	days_pass(&dbs, 5).await;
	assert_eq!(check_all(&reg, WEEK, &mut watch).await.unwrap(), (3, 2));
	assert!(listed(&db).await.contains(&dead), "six days seen failing");
	days_pass(&dbs, 2).await;
	assert_eq!(check_all(&reg, WEEK, &mut watch).await.unwrap(), (3, 2));
	let all = listed(&db).await;
	assert!(!all.contains(&dead) && all.contains(&live) && all.contains(&late), "{:?}", all);
}

/// A registry without a route out sees every check fail. It removed every cosigner there was
/// once that had lasted for `max_unhealthy_duration`.
#[tokio::test(flavor = "multi_thread")]
async fn a_registry_that_reaches_nobody_removes_nobody() {
	let dbs = Dbs::new();
	let (db, reg) = watched(&dbs).await;
	let (live_domain, live, live_is_down) = domain_with_switch(&dbs, 46).await;
	db.upsert(&snot_registry::db::NewCosigner { pubkey: live, domain: live_domain }).await.unwrap();
	let dead = dead_cosigner(&dbs, &db, 47).await;
	let mut watch = Watch::default();
	assert_eq!(check_all(&reg, WEEK, &mut watch).await.unwrap(), (2, 1));

	// Eight days in which nobody passed, as far as this registry can tell.
	days_pass(&dbs, 8).await;
	live_is_down.store(true, Ordering::SeqCst);
	for _ in 0..2 {
		assert_eq!(check_all(&reg, WEEK, &mut watch).await.unwrap(), (2, 0));
		assert_eq!(listed(&db).await.len(), 2, "nothing is removed while nobody passes");
	}
	for c in db.all().await.unwrap() {
		assert_eq!(c.healthy, Some(false), "what it saw is still what it lists");
	}

	// It sees again. The cosigner that was failing before is not removed for those days.
	live_is_down.store(false, Ordering::SeqCst);
	assert_eq!(check_all(&reg, WEEK, &mut watch).await.unwrap(), (2, 1));
	assert!(listed(&db).await.contains(&dead));

	// From here its days count again.
	days_pass(&dbs, 6).await;
	assert_eq!(check_all(&reg, WEEK, &mut watch).await.unwrap(), (2, 1));
	assert!(listed(&db).await.contains(&dead), "six days seen failing");
	days_pass(&dbs, 2).await;
	assert_eq!(check_all(&reg, WEEK, &mut watch).await.unwrap(), (2, 1));
	assert_eq!(listed(&db).await, vec![live]);
}

/// A registry that is restarted while it reaches nobody finds the same time unseen that it
/// had dealt with before it stopped. A cosigner is not failing since a time yet to come.
#[tokio::test(flavor = "multi_thread")]
async fn a_time_unseen_is_taken_off_once() {
	let dbs = Dbs::new();
	let (db, reg) = watched(&dbs).await;
	let (live_domain, live, live_is_down) = domain_with_switch(&dbs, 51).await;
	db.upsert(&snot_registry::db::NewCosigner { pubkey: live, domain: live_domain }).await.unwrap();
	let dead = dead_cosigner(&dbs, &db, 52).await;
	let mut watch = Watch::default();
	assert_eq!(check_all(&reg, WEEK, &mut watch).await.unwrap(), (2, 1));

	// Eight days of reaching nobody, and a restart in that state.
	days_pass(&dbs, 8).await;
	live_is_down.store(true, Ordering::SeqCst);
	for _ in 0..2 {
		assert_eq!(check_all(&reg, WEEK, &mut watch).await.unwrap(), (2, 0));
	}
	let mut watch = Watch::default();
	assert_eq!(check_all(&reg, WEEK, &mut watch).await.unwrap(), (2, 0));

	// It sees again, and from here a week of failing is a week.
	live_is_down.store(false, Ordering::SeqCst);
	assert_eq!(check_all(&reg, WEEK, &mut watch).await.unwrap(), (2, 1));
	days_pass(&dbs, 6).await;
	assert_eq!(check_all(&reg, WEEK, &mut watch).await.unwrap(), (2, 1));
	assert!(listed(&db).await.contains(&dead), "six days seen failing");
	days_pass(&dbs, 2).await;
	assert_eq!(check_all(&reg, WEEK, &mut watch).await.unwrap(), (2, 1));
	assert_eq!(listed(&db).await, vec![live]);
}

/// A check that passes ends what a cosigner was failing for, and a registration is such a
/// check.
#[tokio::test(flavor = "multi_thread")]
async fn a_check_that_passes_ends_the_failing() {
	let dbs = Dbs::new();
	let (db, reg) = watched(&dbs).await;
	let (live_domain, live) = domain_for_store(&dbs, 48).await;
	db.upsert(&snot_registry::db::NewCosigner { pubkey: live, domain: live_domain }).await.unwrap();
	let (flaky_domain, flaky, flaky_is_down) = domain_with_switch(&dbs, 49).await;
	let domain = flaky_domain;
	db.upsert(&snot_registry::db::NewCosigner { pubkey: flaky, domain }).await.unwrap();
	let dead = dead_cosigner(&dbs, &db, 50).await;

	// Two cosigners fail for six days.
	flaky_is_down.store(true, Ordering::SeqCst);
	let mut watch = Watch::default();
	assert_eq!(check_all(&reg, WEEK, &mut watch).await.unwrap(), (3, 1));
	days_pass(&dbs, 6).await;

	// One passes a check of the job. The other is inserted as a registration that passed
	// would insert it.
	flaky_is_down.store(false, Ordering::SeqCst);
	assert_eq!(check_all(&reg, WEEK, &mut watch).await.unwrap(), (3, 2));
	let domain = "127.0.0.1:1".to_string();
	db.upsert(&snot_registry::db::NewCosigner { pubkey: dead, domain }).await.unwrap();

	// Both fail again, and two days later neither has failed for eight.
	flaky_is_down.store(true, Ordering::SeqCst);
	days_pass(&dbs, 2).await;
	assert_eq!(check_all(&reg, WEEK, &mut watch).await.unwrap(), (3, 1));
	let all = listed(&db).await;
	assert!(all.contains(&flaky) && all.contains(&dead), "{:?}", all);
}

/// A domain answers with whatever its owner likes. The registry reads a bounded part of it.
#[tokio::test(flavor = "multi_thread")]
async fn an_answer_too_large_is_not_read() {
	let dbs = Dbs::new();
	let http = reqwest::Client::new();
	let reg = registry(&dbs, true).await;
	let pubkey = Keypair::from_secret_bytes([31u8; 32]).unwrap().public_key();

	// With a length that says so, and without one and without an end.
	let padded = Router::new().route(
		"/.well-known/snot",
		get(move || async move {
			Json(serde_json::json!({
				"domain": "x.example", "cosigner_pubkey": pubkey, "pad": "a".repeat(1 << 20),
			}))
		}),
	);
	let endless = Router::new().route(
		"/.well-known/snot",
		get(|| async {
			let chunks =
				futures_util::stream::repeat_with(|| Ok::<_, std::io::Error>(vec![b' '; 1024]));
			axum::body::Body::from_stream(chunks)
		}),
	);
	for (what, app) in [("padded", padded), ("endless", endless)] {
		let domain = serve(app).await.to_string();
		let started = std::time::Instant::now();
		let resp = http.post(&reg).json(&RegisterRequest { pubkey, domain }).send().await.unwrap();
		assert_eq!(resp.status(), StatusCode::FORBIDDEN, "{}", what);
		let said = resp.text().await.unwrap();
		assert!(said.contains("larger than 16384 bytes"), "{}: {}", what, said);
		assert!(started.elapsed() < Duration::from_secs(5), "{}: refused, not timed out", what);
	}

	// An answer that is small and is not what was asked for.
	let garbage = Router::new().route("/.well-known/snot", get(|| async { "<html>hello</html>" }));
	let domain = serve(garbage).await.to_string();
	let resp = http.post(&reg).json(&RegisterRequest { pubkey, domain }).send().await.unwrap();
	assert_eq!(resp.status(), StatusCode::FORBIDDEN);
	assert!(resp.text().await.unwrap().contains("does not parse"));

	let all: CosignerPage = http.get(&reg).send().await.unwrap().json().await.unwrap();
	assert!(all.cosigners.is_empty());
}

/// A domain can answer with a redirect to anywhere, the registry's own network included. The
/// address check looks at the domain that was registered, so a redirect is never followed.
#[tokio::test(flavor = "multi_thread")]
async fn a_redirect_is_not_followed() {
	use std::sync::atomic::{AtomicUsize, Ordering};

	let dbs = Dbs::new();
	let http = reqwest::Client::new();
	let reg = registry(&dbs, true).await;
	let pubkey = Keypair::from_secret_bytes([33u8; 32]).unwrap().public_key();

	let visits = Arc::new(AtomicUsize::new(0));
	let target = Router::new().fallback({
		let visits = visits.clone();
		move || async move {
			visits.fetch_add(1, Ordering::SeqCst);
			"somewhere the registry was not asked to go"
		}
	});
	let target = serve(target).await;

	for status in [301u16, 302, 303, 307, 308] {
		let redirecting = Router::new().fallback(move || async move {
			let to = format!("http://{}/.well-known/snot", target);
			(axum::http::StatusCode::from_u16(status).unwrap(), [("location", to)])
		});
		let domain = serve(redirecting).await.to_string();
		let resp = http.post(&reg).json(&RegisterRequest { pubkey, domain }).send().await.unwrap();
		assert_eq!(resp.status(), StatusCode::FORBIDDEN, "{}", status);
	}
	assert_eq!(visits.load(Ordering::SeqCst), 0);
}

/// Every registration has the registry make requests of its own. It makes them for sixteen
/// registrations at a time and turns the others away.
#[tokio::test(flavor = "multi_thread")]
async fn registrations_in_flight_are_bounded() {
	use std::sync::atomic::{AtomicUsize, Ordering};

	let dbs = Dbs::new();
	let http = reqwest::Client::new();
	let reg = registry(&dbs, true).await;
	let pubkey = Keypair::from_secret_bytes([32u8; 32]).unwrap().public_key();

	// A domain that holds every request until the test lets go.
	let arrived = Arc::new(AtomicUsize::new(0));
	let gate = Arc::new(tokio::sync::Semaphore::new(0));
	let held = Router::new().route(
		"/.well-known/snot",
		get({
			let (arrived, gate) = (arrived.clone(), gate.clone());
			move || async move {
				arrived.fetch_add(1, Ordering::SeqCst);
				let _ = gate.acquire().await.unwrap();
				"not a well-known file"
			}
		}),
	);
	let domain = serve(held).await.to_string();
	let req = RegisterRequest { pubkey, domain };

	let waiting = (0..16)
		.map(|_| tokio::spawn(http.post(&reg).json(&req).send()))
		.collect::<Vec<_>>();
	for _ in 0..500 {
		if arrived.load(Ordering::SeqCst) == 16 {
			break;
		}
		tokio::time::sleep(Duration::from_millis(10)).await;
	}
	assert_eq!(arrived.load(Ordering::SeqCst), 16, "sixteen are being verified");

	let resp = http.post(&reg).json(&req).send().await.unwrap();
	assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
	let body: serde_json::Value = resp.json().await.unwrap();
	assert!(body["message"].as_str().unwrap().contains("try again"), "{}", body);
	assert_eq!(arrived.load(Ordering::SeqCst), 16, "the seventeenth made no request");

	// What needs no verification is answered meanwhile, a domain that is none included.
	assert_eq!(http.get(&reg).send().await.unwrap().status(), StatusCode::OK);
	let bad = RegisterRequest { pubkey, domain: "not a domain".into() };
	assert_eq!(http.post(&reg).json(&bad).send().await.unwrap().status(), StatusCode::BAD_REQUEST);

	gate.add_permits(1000);
	for w in waiting {
		assert_eq!(w.await.unwrap().unwrap().status(), StatusCode::FORBIDDEN);
	}
	let resp = http.post(&reg).json(&req).send().await.unwrap();
	assert_eq!(resp.status(), StatusCode::FORBIDDEN, "there is room again");
}

/// A request that does not parse gets the API's error body, not axum's plain-text rejection.
#[tokio::test(flavor = "multi_thread")]
async fn bad_requests_get_an_error_body() {
	let dbs = Dbs::new();
	let http = reqwest::Client::new();
	let reg = registry(&dbs, true).await;
	let verify = reg.replace("/api/v1/cosigner", "/api/v1/attestation/verify");

	let requests = [
		("bad attestation", http.post(&verify).json(&serde_json::json!({ "attestation": "00" }))),
		("bad pubkey", http.post(&reg).json(&serde_json::json!({ "pubkey": "02", "domain": "x" }))),
		("not json", http.post(&reg).header("content-type", "application/json").body("{")),
		("unknown field", http.post(&reg).json(&serde_json::json!({
			"pubkey": "02bbaeff9dc50394a21886a2cf2018fce2e3a215032ba4f0ff9bb7b37c52614605",
			"domain": "x.example",
			"domian": "y.example",
		}))),
		("no content type", http.post(&reg).body("{}")),
		("bad pubkey query", http.get(&reg).query(&[("pubkey", "nope")])),
		("bad limit query", http.get(&reg).query(&[("limit", "many")])),
	];
	for (what, req) in requests {
		let resp = req.send().await.unwrap();
		assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{}", what);
		let body: serde_json::Value = resp.json().await.unwrap();
		assert!(body["message"].is_string(), "{}: {}", what, body);
	}

	// A cursor that is base64 and no key of a row is the caller's mistake, not the database's.
	use base64::Engine;
	let nul = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode("a.example\0\n02");
	let resp = http.get(&reg).query(&[("cursor", &nul)]).send().await.unwrap();
	assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
	assert_eq!(resp.json::<serde_json::Value>().await.unwrap()["message"], "invalid cursor");

	// Both bodies are small. More than 4096 bytes are not read.
	let pubkey = "02bbaeff9dc50394a21886a2cf2018fce2e3a215032ba4f0ff9bb7b37c52614605";
	let fits = serde_json::json!({ "pubkey": pubkey, "domain": "a".repeat(3900) });
	let resp = http.post(&reg).json(&fits).send().await.unwrap();
	assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "read, and not a domain");
	for url in [&reg, &verify] {
		let large = serde_json::json!({ "pubkey": pubkey, "domain": "a".repeat(4096) });
		let resp = http.post(url).json(&large).send().await.unwrap();
		assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE, "{}", url);
		let body: serde_json::Value = resp.json().await.unwrap();
		assert!(body["message"].is_string(), "{}", body);
	}
}

#[tokio::test(flavor = "multi_thread")]
async fn generated_client_registers_lists_and_verifies() {
	use snot_protocol::attestation::SnotOutputKeyAttestation;
	use snot_registry::VerifyAttestation;
	use snot_registry_client::apis::configuration::Configuration;
	use snot_registry_client::apis::{default_api, Error};
	use snot_registry_client::apis::default_api::ListCosignersError;

	let dbs = Dbs::new();
	let reg = registry(&dbs, true).await;
	let config = Configuration {
		base_path: reg.trim_end_matches("/api/v1/cosigner").to_owned(),
		..Configuration::default()
	};

	let (domain, pubkey) = domain_for_store(&dbs, 20).await;
	let req = RegisterRequest { pubkey, domain: domain.clone() };
	let cosigner = default_api::register_cosigner(&config, req).await.unwrap();
	assert_eq!(cosigner.domain, domain);
	let page = default_api::list_cosigners(&config, None, Some(&pubkey.to_string()), None, None)
		.await.unwrap();
	assert_eq!(page.cosigners, vec![cosigner]);

	let identity = Keypair::from_secret_bytes([20; 32]).unwrap();
	let attestation = SnotOutputKeyAttestation::sign(&identity, identity.x_only_public_key().0);
	let verdict = default_api::verify_attestation(&config, VerifyAttestation { attestation })
		.await.unwrap();
	assert!(verdict.valid && verdict.signature_valid && verdict.registered);

	let err = default_api::list_cosigners(&config, None, Some("nope"), None, None).await;
	match err {
		Err(Error::ResponseError(r)) => {
			assert_eq!(r.status, StatusCode::BAD_REQUEST);
			assert!(matches!(r.entity, Some(ListCosignersError::Status400(_))), "{}", r.content);
		},
		other => panic!("expected an error answer: {:?}", other.map(|_| ())),
	}
}

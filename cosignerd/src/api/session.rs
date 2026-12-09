use std::sync::Arc;
use std::time::SystemTime;

use axum::body::Bytes;
use axum::extract::rejection::BytesRejection;
use axum::extract::{FromRequest, Path, Request, State};
use axum::http::{HeaderMap, StatusCode};

use snot_protocol::protocol::{
	CosignRequest, CosignResponse, CreateSession, ErrorResponse, SessionCreated, SessionLimits,
	SessionStatus,
};
use snot_protocol::secp::PublicKey;

use crate::store::{Cosigned, Store};

use super::Json;
use super::error::Error;

/// Only for the coordinators this cosigner serves.
#[utoipa::path(
	get,
	path = "/api/v1/limits",
	tag = "session",
	security(("coordinator" = [])),
	summary = "What one session may ask of this cosigner",
	description = "Signed like the calls that open and use a session, so a coordinator learns \
		whether it is served and whether its requests fit before it opens one.",
	responses((status = 200, description = "OK", body = SessionLimits)),
)]
pub(super) async fn limits(
	State(store): State<Arc<Store>>,
	headers: HeaderMap,
) -> Result<Json<SessionLimits>, Error> {
	let coordinators = store.coordinators();
	let header = coordinators.read_header(&headers, SystemTime::now())?;
	coordinators.authenticate(&header, &store.domain, "GET", "/api/v1/limits", &[])?;
	Ok(Json(store.limits().session_limits()))
}

/// An empty body means one nonce, and so does `null`, which is how a generated client
/// spells no body.
#[utoipa::path(
	post,
	path = "/api/v1/session",
	tag = "session",
	security(("coordinator" = [])),
	summary = "Start a new cosigning session",
	description = "The cosigner returns `session_pubkey`, a fresh ephemeral key, and `nb_nonces` \
		MuSig2 public nonces.\n\n\
		The caller supplies `nb_nonces` and must make sure it has enough nonces for its \
		session: `sigs[i]` of the cosign request signs with nonce `i`, and a request with more \
		sigs than nonces is refused. Fewer is fine, the rest go unused. An empty body or `null` \
		means one nonce. The most nonces a session may ask for is the operator's `max_nonces` \
		(default 21845).\n\n\
		The session belongs to the coordinator key that signed this request. Only that key can \
		cosign with it.",
	request_body = CreateSession,
	responses(
		(status = 200, description = "The ephemeral public key that names the session, and its \
			nonces.", body = SessionCreated),
		(status = 400, description = "`nb_nonces` is 0 or above the maximum, or the body does not \
			parse.", body = ErrorResponse),
		(status = 413, description = "The body is above 4096 bytes.", body = ErrorResponse),
		(status = 503, description = "The cosigner holds its maximum number of sessions.",
			body = ErrorResponse),
	),
)]
pub(super) async fn create_session(
	State(store): State<Arc<Store>>,
	headers: HeaderMap,
	body: Result<Bytes, BytesRejection>,
) -> Result<Json<SessionCreated>, Error> {
	let body = body?;
	let coordinators = store.coordinators();
	let header = coordinators.read_header(&headers, SystemTime::now())?;
	let owner =
		coordinators.authenticate(&header, &store.domain, "POST", "/api/v1/session", &body)?;
	if !store.record_session_create_signature(&header.signature) {
		return Err(Error(StatusCode::UNAUTHORIZED, "replayed coordinator signature".into()));
	}
	let request = if body.iter().all(u8::is_ascii_whitespace) {
		CreateSession { nb_nonces: 1, refresh_v1: None }
	} else {
		serde_json::from_slice::<Option<CreateSession>>(&body)
			.map_err(|e| Error(StatusCode::BAD_REQUEST, e.to_string()))?
			.unwrap_or(CreateSession { nb_nonces: 1, refresh_v1: None })
	};
	// A nonce takes 40 microseconds to make, so the most a session may ask for by default take
	// most of a second, and this thread serves every other request meanwhile.
	let created = tokio::task::spawn_blocking(move || {
		store.create_session_for_attempt(request.nb_nonces, owner, request.refresh_v1)
	})
		.await
		.map_err(|e| {
			tracing::error!("opening a session did not finish: {}", e);
			Error(StatusCode::INTERNAL_SERVER_ERROR, "internal error".into())
		})??;
	Ok(Json(created))
}

fn parse_pubkey(s: &str) -> Result<PublicKey, Error> {
	s.parse().map_err(|_| Error(StatusCode::BAD_REQUEST, "invalid pubkey".into()))
}

/// Who the header names and whether that coordinator opened the session are checked before the
/// body is read, so a request that can't succeed costs its headers and not up to
/// `max_cosign_body_bytes`. The signature covers the body and is checked after.
#[utoipa::path(
	post,
	path = "/api/v1/session/{session_pubkey}/cosign",
	tag = "session",
	security(("coordinator" = [])),
	summary = "Produce the partial signatures, delete the key and attest",
	description = "Only taproot key-spend is supported. Every `sigs` entry names an input of one \
		of the `transactions`, its prevouts, and the complete MuSig2 signer set for it. The \
		cosigner computes the sighash and refuses a request in which one outpoint is spent by two \
		signatures, or which carries a transaction no entry signs for.\n\n\
		MuSig2 partial signing needs the aggregate key and the aggregate nonce. Both depend on \
		every participant and the cosigner only knows itself, so each entry carries `pubkeys`, the \
		complete list of keys in the aggregate in aggregation order, and `agg_nonce`, the sum of \
		every signer's public nonce as the nonce aggregator of BIP327 computes it. The cosigner \
		does not sort. If the caller sorts keys before aggregating, it sends them sorted.\n\n\
		The session returned `nonces` at creation. `sigs[i]` signs with `nonces[i]`. For every \
		`i` in `0..sigs.len()` the cosigner requires:\n\n\
		1. `sigs.len() <= nonces.len()`; unused nonces at the tail are never signed with\n\
		2. exactly one `j` with `sigs[i].pubkeys[j] == session_pubkey`\n\
		3. the prevout of the signed input, `sigs[i].prevouts[sigs[i].input_index]`, is the \
		taproot output `OP_1 <key>` of the aggregate of `sigs[i].pubkeys` tweaked as \
		`sigs[i].tweak` says, which is the key the signature is for\n\n\
		and then signs sighash `i` with secret nonce `i` against `sigs[i].agg_nonce`. Any rule \
		broken gives 400. Rule 3 catches a signer set, a key order or a tweak other than the one \
		the output was made with; the prevouts of inputs the request does not sign for are not \
		looked at.\n\n\
		The cosigner cannot verify the aggregate nonce. An aggregate that leaves out nonce `i` \
		yields a partial signature that will not aggregate into a valid signature, so nothing \
		can be spent with it.\n\n\
		After this call the ephemeral secret is gone and the session is `signed`. The response \
		carries the partial signatures, in the order of `sigs`, and one attestation per distinct \
		taproot output key signed under. The same request returns the same answer again for as \
		long as the session lives, so a caller on a flaky network can keep asking. Any other \
		request gives 409; after the session expired, 404.\n\n\
		The header and the session are checked before the body is read: a missing or malformed \
		header or a time too far off gives 401, a session that does not exist or that the \
		coordinator named in the header did not open gives 404, one that ended gives 409. The \
		signature covers the body, so a bad one gives 401 once it is read. A body above the \
		operator's `max_cosign_body_bytes` (default 64 MiB) gives 413.",
	params(("session_pubkey" = snot_protocol::openapi::PublicKey, Path,
		description = "The session's ephemeral public key, from `SessionCreated`.")),
	request_body = CosignRequest,
	responses(
		(status = 200, description = "OK", body = CosignResponse),
		(status = 400, description = "Malformed transaction, prevout or sighash spec, an outpoint \
			spent twice, a transaction nothing signs for, a signer set without the session's key, \
			an input that does not spend an output of its signer set, or more sigs than the \
			session has nonces.",
			body = ErrorResponse),
		(status = 404, description = "No such session, it expired or its coordinator ended it, or \
			another coordinator opened it.", body = ErrorResponse),
		(status = 409, description = "The session has ended: it was aborted, or `session_ttl` \
			passed before this request could be signed.", body = ErrorResponse),
		(status = 413, description = "The body is above the cosigner's `max_cosign_body_bytes`.",
			body = ErrorResponse),
	),
)]
pub(super) async fn cosign(
	State(store): State<Arc<Store>>,
	Path(session_pubkey): Path<String>,
	request: Request,
) -> Result<Json<CosignResponse>, Error> {
	let pk = parse_pubkey(&session_pubkey)?;
	// Only check header syntax/clock skew and that the session exists before reading
	// the body — never check session ownership until the signature over the body verifies.
	let header = store.coordinators().read_header(request.headers(), SystemTime::now())?;
	store.check_cosign_session_exists(&pk)?;
	let _slot = store.acquire_cosign_slot().await?;
	let body = Bytes::from_request(request, &store).await?;
	let path = format!("/api/v1/session/{}/cosign", session_pubkey);
	// Hashing, parsing and checking megabytes takes far longer than an async thread should be
	// kept, and a few such requests at once would keep all of them.
	let worker = store.clone();
	let cosigned = tokio::task::spawn_blocking(move || -> Result<Cosigned, Error> {
		let caller =
			worker.coordinators().authenticate(&header, &worker.domain, "POST", &path, &body)?;
		let req: CosignRequest = serde_json::from_slice(&body)
			.map_err(|e| Error(StatusCode::BAD_REQUEST, e.to_string()))?;
		drop(body);
		Ok(worker.cosign_blocking(&pk, &caller, &req)?)
	})
	.await
	.map_err(|e| {
		tracing::error!(session = %pk, "cosign did not finish: {}", e);
		Error(StatusCode::INTERNAL_SERVER_ERROR, "internal error".into())
	})??;
	if cosigned.fresh {
		store.persist(&pk).await;
	}
	Ok(Json(CosignResponse {
		partial_sigs: cosigned.partial_sigs,
		attestations: cosigned.attestations,
	}))
}

#[utoipa::path(
	get,
	path = "/api/v1/session/{session_pubkey}",
	tag = "session",
	summary = "Session state and, once signed, the attestations",
	params(("session_pubkey" = snot_protocol::openapi::PublicKey, Path,
		description = "The session's ephemeral public key, from `SessionCreated`.")),
	responses(
		(status = 200, description = "OK", body = SessionStatus),
		(status = 400, description = "Invalid session pubkey.", body = ErrorResponse),
		(status = 404, description = "No such session, it expired, or its coordinator ended it.",
			body = ErrorResponse),
	),
)]
pub(super) async fn status(
	State(store): State<Arc<Store>>,
	Path(session_pubkey): Path<String>,
) -> Result<Json<SessionStatus>, Error> {
	let pk = parse_pubkey(&session_pubkey)?;
	Ok(Json(store.status(&pk).await?))
}

/// Signed like the calls that open and use a session, over an empty body.
#[utoipa::path(
	delete,
	path = "/api/v1/session/{session_pubkey}",
	tag = "session",
	security(("coordinator" = [])),
	summary = "End a session that is no longer needed",
	description = "A session that has not signed is forgotten now rather than when `session_ttl` \
		runs out: its ephemeral key and nonces are deleted, it no longer counts toward \
		`max_sessions`, and a cosign request or status for it is answered 404 like one for a \
		session that does not exist. A `signed` session stays signed and still answers its \
		cosign request again, and one that is signing a cosign request when this call arrives \
		finishes that.\n\n\
		Only the coordinator that opened the session can end it. Ending a session that already \
		ended, that does not exist, or that another coordinator opened succeeds and changes \
		nothing, so the call can be repeated.\n\n\
		The `snot-coordinator` header signs the request with an empty body.",
	params(("session_pubkey" = snot_protocol::openapi::PublicKey, Path,
		description = "The session's ephemeral public key, from `SessionCreated`.")),
	responses(
		(status = 200, description = "The session holds no key: it ended now or before, it \
			signed, or it is not there for this coordinator."),
		(status = 400, description = "Invalid session pubkey.", body = ErrorResponse),
	),
)]
pub(super) async fn abort(
	State(store): State<Arc<Store>>,
	Path(session_pubkey): Path<String>,
	headers: HeaderMap,
) -> Result<(), Error> {
	let pk = parse_pubkey(&session_pubkey)?;
	let coordinators = store.coordinators();
	let header = coordinators.read_header(&headers, SystemTime::now())?;
	let path = format!("/api/v1/session/{}", session_pubkey);
	let caller = coordinators.authenticate(&header, &store.domain, "DELETE", &path, &[])?;
	// Told the same either way: nothing to end looks like a session that is not there.
	store.abort(&pk, &caller);
	Ok(())
}

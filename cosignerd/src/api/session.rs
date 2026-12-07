use std::sync::Arc;

use axum::extract::{FromRequest, Path, Request, State};
use axum::http::StatusCode;

use snot_protocol::protocol::{
	CosignRequest, CosignResponse, CreateSession, ErrorResponse, SessionCreated, SessionStatus,
};
use snot_protocol::secp::PublicKey;

use crate::store::Store;

use super::Json;
use super::error::Error;

/// An empty body means one nonce.
#[utoipa::path(
	post,
	path = "/api/v1/session",
	tag = "session",
	summary = "Start a new cosigning session",
	description = "The cosigner returns `session_pubkey`, a fresh ephemeral key, and `nb_nonces` \
		MuSig2 public nonces.\n\n\
		The caller supplies `nb_nonces` and must make sure it has enough nonces for its \
		session: `sigs[i]` of the cosign request signs with nonce `i`, and a request with more \
		sigs than nonces is refused. Fewer is fine, the rest go unused. An empty body means one \
		nonce. The most nonces a session may ask for is the operator's `max_nonces` (default \
		21845).",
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
	body: axum::body::Bytes,
) -> Result<Json<SessionCreated>, Error> {
	let nb_nonces = if body.iter().all(u8::is_ascii_whitespace) {
		1
	} else {
		serde_json::from_slice::<CreateSession>(&body)
			.map_err(|e| Error(StatusCode::BAD_REQUEST, e.to_string()))?
			.nb_nonces
	};
	Ok(Json(store.create_session(nb_nonces)?))
}

fn parse_pubkey(s: &str) -> Result<PublicKey, Error> {
	s.parse().map_err(|_| Error(StatusCode::BAD_REQUEST, "invalid pubkey".into()))
}

/// The session is checked before the body is read, so a request no session can answer costs
/// its headers and not up to `max_cosign_body_bytes`.
#[utoipa::path(
	post,
	path = "/api/v1/session/{session_pubkey}/cosign",
	tag = "session",
	summary = "Produce the partial signatures, delete the key and attest",
	description = "Only taproot key-spend is supported. Every `sigs` entry names an input of one \
		of the `transactions`, its prevouts, and the complete MuSig2 signer set for it. The \
		cosigner computes the sighash and refuses a request in which one outpoint is spent by two \
		signatures.\n\n\
		MuSig2 partial signing needs the aggregate key and the aggregate nonce. Both depend on \
		every participant and the cosigner only knows itself, so each entry carries `pubkeys`, the \
		complete list of keys in the aggregate in aggregation order, and `agg_nonce`, the sum of \
		every signer's public nonce as the nonce aggregator of BIP327 computes it. The cosigner \
		does not sort. If the caller sorts keys before aggregating, it sends them sorted.\n\n\
		The session returned `nonces` at creation. `sigs[i]` signs with `nonces[i]`. For every \
		`i` in `0..sigs.len()` the cosigner requires:\n\n\
		1. `sigs.len() <= nonces.len()`; unused nonces at the tail are never signed with\n\
		2. exactly one `j` with `sigs[i].pubkeys[j] == session_pubkey`\n\n\
		and then signs sighash `i` with secret nonce `i` against `sigs[i].agg_nonce`. Any rule \
		broken gives 400.\n\n\
		The cosigner does not verify the other signers' keys or the aggregate nonce. A wrong \
		foreign key, or an aggregate that leaves out nonce `i`, yields a partial signature that \
		will not aggregate into a valid signature, so nothing can be spent with it.\n\n\
		After this call the ephemeral secret is gone and the session is `signed`. The response \
		carries the partial signatures, in the order of `sigs`, and one attestation per distinct \
		taproot output key signed under. The same request returns the same answer again for as \
		long as the session lives, so a caller on a flaky network can keep asking. Any other \
		request gives 409; after the session expired, 404.\n\n\
		The session is looked up before the body is read, so 404 and 409 come back without \
		reading it. A body above the operator's `max_cosign_body_bytes` (default 64 MiB) gives \
		413.",
	params(("session_pubkey" = snot_protocol::openapi::PublicKey, Path,
		description = "The session's ephemeral public key, from `SessionCreated`.")),
	request_body = CosignRequest,
	responses(
		(status = 200, description = "OK", body = CosignResponse),
		(status = 400, description = "Malformed transaction, prevout or sighash spec, an outpoint \
			spent twice, a signer set without the session's key, or more sigs than the session \
			has nonces.", body = ErrorResponse),
		(status = 404, description = "No such session, or it expired.", body = ErrorResponse),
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
	store.check_cosign(&pk)?;
	let Json(req) = Json::<CosignRequest>::from_request(request, &store).await?;
	let (partial_sigs, attestations) = store.cosign(&pk, &req).await?;
	Ok(Json(CosignResponse { partial_sigs, attestations }))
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
		(status = 404, description = "No such session, or it expired.", body = ErrorResponse),
	),
)]
pub(super) async fn status(
	State(store): State<Arc<Store>>,
	Path(session_pubkey): Path<String>,
) -> Result<Json<SessionStatus>, Error> {
	let pk = parse_pubkey(&session_pubkey)?;
	Ok(Json(store.status(&pk).await?))
}

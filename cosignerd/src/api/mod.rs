mod error;
mod identity;
mod session;

use std::sync::Arc;

use axum::extract::{DefaultBodyLimit, FromRequest};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use utoipa::openapi::{RefOr, Required};
use utoipa::OpenApi;

use crate::store::Store;

use self::error::Error;

const API_DESCRIPTION: &str = "\
Sign No Outpoint Twice. A cosigner hands out an ephemeral MuSig2 key per session, produces \
partial signatures for taproot key-spend sighashes exactly once, deletes the key and attests \
that the taproot output keys it signed under are SNOT.

Two calls sign: `POST /api/v1/session` opens a session and returns the ephemeral key with its \
nonces, `POST /api/v1/session/{session_pubkey}/cosign` sends what to sign and the signer sets and \
returns the partial signatures and the attestations. A session that has not signed within its \
lifetime is aborted and forgotten; a signed one is kept so its attestations can be fetched.

Tagged hashes are BIP340's, `SHA256(SHA256(tag) || SHA256(tag) || data)`. A string in one, such \
as the domain, the method or the path, is its UTF-8 bytes prefixed with their count as 8 bytes \
little endian.";

#[derive(OpenApi)]
#[openapi(
	paths(
		identity::well_known, identity::info, identity::challenge,
		session::create_session, session::status, session::cosign,
	),
	info(title = "SNOT cosigner", version = "1", description = API_DESCRIPTION),
	tags((name = "identity"), (name = "session")),
)]
pub struct ApiDoc;

pub fn api_doc() -> utoipa::openapi::OpenApi {
	let mut doc = ApiDoc::openapi();
	// An empty body means one nonce. `request_body = Option<_>` would also allow `null`, which
	// does not parse.
	let session = doc.paths.paths.get_mut("/api/v1/session");
	if let Some(RefOr::T(body)) = session.and_then(|p| p.post.as_mut()?.request_body.as_mut()) {
		body.required = Some(Required::False);
	}
	doc
}

/// The most any body but a cosign request may be. A challenge is 80 bytes and opening a session
/// takes fewer; axum would read 2 MiB of either.
const SMALL_BODY_BYTES: usize = 4096;

pub fn router(store: Arc<Store>) -> Router {
	let cosign_body_limit = DefaultBodyLimit::max(store.limits().max_cosign_body_bytes);
	Router::new()
		.merge(snot_swagger_ui::routes("SNOT cosigner API", api_doc()))
		.route("/.well-known/snot", get(identity::well_known))
		.route("/api/v1/info", get(identity::info))
		.route("/api/v1/challenge", post(identity::challenge))
		.route("/api/v1/session", post(session::create_session))
		.route(
			"/api/v1/session/{session_pubkey}/cosign",
			post(session::cosign).layer(cosign_body_limit),
		)
		.route("/api/v1/session/{session_pubkey}", get(session::status))
		// The limit a route sets itself, as cosign does, is the one that counts there.
		.layer(DefaultBodyLimit::max(SMALL_BODY_BYTES))
		.with_state(store)
}

/// `axum::Json` that answers 400 instead of 422 when the body does not parse.
#[derive(FromRequest)]
#[from_request(via(axum::Json), rejection(Error))]
struct Json<T>(T);

impl<T: serde::Serialize> IntoResponse for Json<T> {
	fn into_response(self) -> Response {
		axum::Json(self.0).into_response()
	}
}

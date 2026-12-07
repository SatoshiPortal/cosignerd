mod error;
mod identity;
mod session;

use std::sync::Arc;

use axum::extract::{DefaultBodyLimit, FromRequest};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use utoipa::openapi::security::{ApiKey, ApiKeyValue, SecurityScheme};
use utoipa::openapi::{Content, Ref, RefOr, Required, ResponseBuilder};
use utoipa::{Modify, OpenApi};

use crate::store::Store;

use self::error::Error;

const API_DESCRIPTION: &str = "\
Sign No Outpoint Twice. A cosigner hands out an ephemeral MuSig2 key per session, produces \
partial signatures for taproot key-spend sighashes exactly once, deletes the key and attests \
that the taproot output keys it signed under are SNOT.

Two calls sign: `POST /api/v1/session` opens a session and returns the ephemeral key with its \
nonces, `POST /api/v1/session/{session_pubkey}/cosign` sends what to sign and the signer sets and \
returns the partial signatures and the attestations. A session that has not signed within its \
lifetime is aborted and forgotten; a signed one is kept so its attestations can be fetched. A \
coordinator that gives up on a session ends it with `DELETE /api/v1/session/{session_pubkey}`, \
which forgets it and deletes its key at once.

Both calls, ending a session and `/api/v1/limits` carry a `snot-coordinator` header, \
`<coordinator_pubkey>:<timestamp>:<signature>`: \
the compressed coordinator key as hex, the time as decimal unix seconds, and a BIP340 signature \
as hex by the coordinator key over the tagged hash `snot/coordinator/v1` of the cosigner's \
`domain` as `/api/v1/info` reports it, the time as 8 bytes little endian, the method, the path \
without query and the SHA256 of the body, which may be empty. The time must be within the \
cosigner's `max_coordinator_clock_delta` (default 60 seconds) of its clock. A request without \
the header is answered 401.

A session belongs to the coordinator key that opened it. A cosign from any other key is \
answered 404, like a session that does not exist, and ending it from any other key succeeds \
without ending it, as for a session that does not exist. A session key is not secret, every \
signer of the aggregate sees it, so knowing one is not enough to use the session.

A cosigner may serve only some coordinators, a list it never publishes. Whether a key is served \
is only told to a caller that signed with it: a signature that does not verify gives 401 \
whatever key it names, a valid one by a key that is not served gives 403. A cosigner without a \
list serves any key. The key is then no account, only what ties the call that opens a session \
to the call that signs with it, and a coordinator may use a new one for every session.

Tagged hashes are BIP340's, `SHA256(SHA256(tag) || SHA256(tag) || data)`. A string in one, such \
as the domain, the method or the path, is its UTF-8 bytes prefixed with their count as 8 bytes \
little endian.";

#[derive(OpenApi)]
#[openapi(
	paths(
		identity::well_known, identity::info, identity::challenge,
		session::limits, session::create_session, session::status, session::cosign,
		session::abort,
	),
	info(title = "SNOT cosigner", version = "1", description = API_DESCRIPTION),
	tags((name = "identity"), (name = "session")),
	modifiers(&CoordinatorAuth),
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

/// The `coordinator` security scheme, and its 401 and 403 on every operation that names it.
struct CoordinatorAuth;

impl Modify for CoordinatorAuth {
	fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
		let components = openapi.components.get_or_insert_with(Default::default);
		components.add_security_scheme(
			"coordinator",
			SecurityScheme::ApiKey(ApiKey::Header(ApiKeyValue::with_description(
				"snot-coordinator",
				"`<coordinator_pubkey>:<timestamp>:<signature>`, a signature over the request by \
				the coordinator's key; see the description at the top.",
			))),
		);
		let responses = [
			("401", "CoordinatorAuth", "The `snot-coordinator` header is missing, malformed, too \
				far from the cosigner's clock, or does not match the request."),
			("403", "CoordinatorNotAllowed",
				"The `snot-coordinator` header is signed by a key this cosigner does not serve."),
		];
		for (_, name, description) in responses {
			let response = ResponseBuilder::new()
				.description(description)
				.content(
					"application/json",
					Content::new(Some(Ref::from_schema_name("ErrorResponse"))),
				)
				.build();
			components.responses.insert(name.into(), response.into());
		}

		for item in openapi.paths.paths.values_mut() {
			let operations = [
				&mut item.get, &mut item.put, &mut item.post, &mut item.delete,
				&mut item.options, &mut item.head, &mut item.patch, &mut item.trace,
			];
			for operation in operations.into_iter().flatten() {
				if operation.security.is_none() {
					continue;
				}
				for (status, name, _) in responses {
					operation.responses.responses.insert(
						status.into(),
						Ref::from_response_name(name).into(),
					);
				}
			}
		}
	}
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
		.route("/api/v1/limits", get(session::limits))
		.route("/api/v1/session", post(session::create_session))
		.route(
			"/api/v1/session/{session_pubkey}/cosign",
			post(session::cosign).layer(cosign_body_limit),
		)
		.route("/api/v1/session/{session_pubkey}", get(session::status).delete(session::abort))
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

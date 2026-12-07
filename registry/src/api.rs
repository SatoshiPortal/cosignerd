use std::sync::Arc;

use axum::extract::rejection::{JsonRejection, QueryRejection};
use axum::extract::{DefaultBodyLimit, FromRequest, FromRequestParts, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use utoipa::OpenApi;

use snot_protocol::protocol::ErrorResponse;

use crate::db::{Db, DbError, NewCosigner};
use crate::verify::{Verifier, VerifyError};
use crate::{
	AttestationVerdict, Cosigner, CosignerPage, CosignerQuery, RegisterRequest, VerifyAttestation,
};

pub struct Registry {
	pub db: Db,
	pub verifier: Verifier,
}

const API_DESCRIPTION: &str = "\
Directory of SNOT cosigners keyed by domain.

A registration is accepted when two independent checks pass: the domain serves the pubkey at \
`https://<domain>/.well-known/snot`, and the cosigner at `https://<domain>/api/v1` answers a fresh \
challenge with a signature by that pubkey bound to the domain. The first check shows control of \
the domain, the second control of the key.

The registry repeats both checks for every cosigner on a schedule, checks that \
`https://<domain>/api/v1/info` still names the key, and records the result in `healthy` and \
`checked_at`. A cosigner the registry has seen failing for its `max_unhealthy_duration` (default \
7 days) is removed. Time in which the registry was stopped, or in which no cosigner passed a \
check, does not count: the registry cannot tell an outage of its own from one of theirs. Clients \
read the list; they never need to contact a cosigner to learn its status.";

#[derive(OpenApi)]
#[openapi(
	paths(register, query, verify_attestation),
	info(title = "SNOT registry", version = "1", description = API_DESCRIPTION),
)]
pub struct ApiDoc;

pub fn api_doc() -> utoipa::openapi::OpenApi {
	ApiDoc::openapi()
}

/// A registration and an attestation to check are a few hundred bytes each. axum would read
/// 2 MiB before it looked at them.
const MAX_BODY_BYTES: usize = 4096;

pub fn router(reg: Arc<Registry>) -> Router {
	Router::new()
		.route("/api/v1/cosigner", get(query).post(register))
		.route("/api/v1/attestation/verify", post(verify_attestation))
		.layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
		.merge(snot_swagger_ui::routes("SNOT registry API", api_doc()))
		.with_state(reg)
}

/// Every error the API answers.
pub struct Error(StatusCode, String);

impl IntoResponse for Error {
	fn into_response(self) -> Response {
		(self.0, axum::Json(ErrorResponse { message: self.1 })).into_response()
	}
}

impl From<VerifyError> for Error {
	fn from(e: VerifyError) -> Self {
		let code = match e {
			VerifyError::Domain(_) => StatusCode::BAD_REQUEST,
			VerifyError::Busy => StatusCode::SERVICE_UNAVAILABLE,
			_ => StatusCode::FORBIDDEN,
		};
		Error(code, e.to_string())
	}
}

impl From<DbError> for Error {
	fn from(e: DbError) -> Self {
		if matches!(e, DbError::Cursor) {
			return Error(StatusCode::BAD_REQUEST, e.to_string());
		}
		tracing::error!("database: {}", e);
		Error(StatusCode::INTERNAL_SERVER_ERROR, "database error".into())
	}
}

impl From<JsonRejection> for Error {
	fn from(e: JsonRejection) -> Self {
		let status = if e.status() == StatusCode::PAYLOAD_TOO_LARGE {
			StatusCode::PAYLOAD_TOO_LARGE
		} else {
			StatusCode::BAD_REQUEST
		};
		Error(status, e.body_text())
	}
}

impl From<QueryRejection> for Error {
	fn from(e: QueryRejection) -> Self {
		Error(StatusCode::BAD_REQUEST, e.body_text())
	}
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

/// `axum::extract::Query` that answers with an `ErrorResponse` when the query does not parse.
#[derive(FromRequestParts)]
#[from_request(via(axum::extract::Query), rejection(Error))]
struct Query<T>(T);

#[utoipa::path(
	post,
	path = "/api/v1/cosigner",
	operation_id = "register_cosigner",
	summary = "Register a cosigner, or refresh an existing registration",
	description = "The registry fetches the well-known file and runs the challenge itself \
		before storing anything. A repeat registration of the same pubkey keeps \
		`registered_at`, updates `domain` and `updated_at`, and counts as a fresh health check.",
	request_body = RegisterRequest,
	responses(
		(status = 200, description = "The stored record.", body = Cosigner),
		(status = 400, description = "The domain is not a valid host name, with an optional port, \
			or the body does not parse.", body = ErrorResponse),
		(status = 403, description = "Verification failed: the domain resolves to a private \
			address, a fetch failed, the well-known file names another pubkey or domain, or the \
			challenge answer was wrong or signed by another key.", body = ErrorResponse),
		(status = 413, description = "The body is larger than 4096 bytes.", body = ErrorResponse),
		(status = 503, description = "The registry verifies a bounded number of registrations \
			at once and is at that number. Nothing was checked; try again.", body = ErrorResponse),
	),
)]
async fn register(
	State(reg): State<Arc<Registry>>,
	Json(req): Json<RegisterRequest>,
) -> Result<Json<Cosigner>, Error> {
	let verified = match reg.verifier.register(&req).await {
		Ok(v) => v,
		Err(e) => {
			// Both are the caller's text, or the text of a file the caller serves. Written
			// out as they are, a line break in them starts a log line of the caller's making.
			tracing::info!(pubkey = %req.pubkey, domain = %req.domain.escape_debug(),
				"registration refused: {}", e.to_string().escape_debug(),
			);
			return Err(e.into());
		},
	};
	let new = NewCosigner { pubkey: req.pubkey, domain: verified.domain };
	let stored = reg.db.upsert(&new).await?;
	tracing::info!(pubkey = %stored.pubkey, domain = %stored.domain, "cosigner registered");
	Ok(Json(stored))
}

#[utoipa::path(
	get,
	path = "/api/v1/cosigner",
	operation_id = "list_cosigners",
	summary = "List cosigners",
	description = "Sorted by domain, then pubkey. Pages are keyset based: pass the previous \
		page's `next_cursor` as `cursor` to continue, until `next_cursor` is null.",
	params(CosignerQuery),
	responses(
		(status = 200, description = "One page of cosigners.", body = CosignerPage),
		(status = 400, description = "Invalid domain or cursor, or a parameter that does not \
			parse.", body = ErrorResponse),
	),
)]
async fn query(
	State(reg): State<Arc<Registry>>,
	Query(q): Query<CosignerQuery>,
) -> Result<Json<CosignerPage>, Error> {
	let domain = q.domain.as_deref().map(crate::verify::normalize_domain).transpose()?;
	let q = CosignerQuery { domain, ..q };
	Ok(Json(reg.db.query(&q).await?))
}

#[utoipa::path(
	post,
	path = "/api/v1/attestation/verify",
	summary = "Check a SNOT attestation against the registry",
	description = "Two independent checks, reported separately: the signature verifies against \
		the attestation's `cosigner_pubkey`, and that key is a registered cosigner. `valid` is \
		true only when both pass. The returned cosigner record names the domain. The registry \
		does not know which taproot output key a caller expects; compare it yourself.",
	request_body = VerifyAttestation,
	responses(
		(status = 200, description = "The verdict, also for an invalid attestation.",
			body = AttestationVerdict),
		(status = 400, description = "The body does not parse, for example a malformed \
			attestation.", body = ErrorResponse),
		(status = 413, description = "The body is larger than 4096 bytes.", body = ErrorResponse),
	),
)]
async fn verify_attestation(
	State(reg): State<Arc<Registry>>,
	Json(req): Json<VerifyAttestation>,
) -> Result<Json<AttestationVerdict>, Error> {
	let att = req.attestation;
	let signature_valid = att.verify();
	let query = CosignerQuery { pubkey: Some(att.cosigner_pubkey), ..Default::default() };
	let page = reg.db.query(&query).await?;
	let cosigner = page.cosigners.into_iter().next();
	let registered = cosigner.is_some();
	Ok(Json(AttestationVerdict {
		valid: signature_valid && registered,
		signature_valid,
		registered,
		cosigner,
	}))
}

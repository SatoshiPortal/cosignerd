use std::sync::Arc;

use axum::extract::State;

use snot_protocol::challenge::{ChallengeRequest, ChallengeResponse};
use snot_protocol::protocol::{ErrorResponse, Info};

use crate::store::Store;

use super::Json;

// `create` writes the same body to `<data_dir>/.well-known/snot`, for serving it as a static file.
#[utoipa::path(
	get,
	path = "/.well-known/snot",
	tag = "identity",
	summary = "Proof that this domain belongs to a SNOT cosigner",
	description = "The registry fetches this file over https, so serving it shows control of \
		the domain. `cosigner_pubkey` is the public half of the cosigner's identity key, which \
		signs attestations and answers challenges. All cosigning happens with the sessions' \
		ephemeral keys, never with the identity key.",
	responses((status = 200, description = "Same body as `/api/v1/info`.", body = Info)),
)]
pub(super) async fn well_known(State(store): State<Arc<Store>>) -> Json<Info> {
	Json(Info { domain: store.domain.clone(), cosigner_pubkey: store.identity_pubkey() })
}

#[utoipa::path(
	get,
	path = "/api/v1/info",
	tag = "identity",
	summary = "Domain and identity key of this cosigner",
	responses((status = 200, description = "OK", body = Info)),
)]
pub(super) async fn info(State(store): State<Arc<Store>>) -> Json<Info> {
	Json(Info { domain: store.domain.clone(), cosigner_pubkey: store.identity_pubkey() })
}

#[utoipa::path(
	post,
	path = "/api/v1/challenge",
	tag = "identity",
	summary = "Prove control of the identity key",
	description = "Verifies that the cosigner holds the private key. The answer is a BIP340 \
		signature by the identity key over the tagged hash `snot/challenge/v1` of the domain, as a \
		string, and the 32 byte challenge (the top defines tagged hashes and strings). Verify it \
		against `cosigner_pubkey` in `/.well-known/snot`, the domain you connected to and the \
		challenge you sent. The domain is part of the message, so an answer from one domain \
		cannot be replayed for another. The registry uses this when a cosigner registers.",
	request_body = ChallengeRequest,
	responses(
		(status = 200, description = "OK", body = ChallengeResponse),
		(status = 400, description = "The body does not parse.", body = ErrorResponse),
		(status = 413, description = "The body is above 4096 bytes.", body = ErrorResponse),
	),
)]
pub(super) async fn challenge(
	State(store): State<Arc<Store>>,
	Json(req): Json<ChallengeRequest>,
) -> Json<ChallengeResponse> {
	Json(store.challenge(req.challenge))
}

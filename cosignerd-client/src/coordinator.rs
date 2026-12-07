//! Signs a coordinator's requests, which every cosigner asks for.

use std::time::{SystemTime, UNIX_EPOCH};

use http::Extensions;
use http::header::HeaderValue;
use reqwest::{Request, Response};
use reqwest_middleware::{Error, Middleware, Next, Result};

use snot_protocol::coordinator::{self, CoordinatorSignature};
use snot_protocol::domain;
use snot_protocol::secp::Keypair;

/// Adds the `snot-coordinator` header to every request, signed over its method, path and body.
///
/// The domain signed over is the request's host and port, normalized as the registry lists the
/// cosigner.
pub struct CoordinatorAuth {
	key: Keypair,
}

impl CoordinatorAuth {
	pub fn new(key: Keypair) -> CoordinatorAuth {
		CoordinatorAuth { key }
	}
}

#[async_trait::async_trait]
impl Middleware for CoordinatorAuth {
	async fn handle(
		&self,
		mut req: Request,
		extensions: &mut Extensions,
		next: Next<'_>,
	) -> Result<Response> {
		let url = req.url();
		let port = url.port_or_known_default().unwrap_or_default();
		let host_port = format!("{}:{}", url.host_str().unwrap_or_default(), port);
		let domain = domain::normalize(&host_port).map_err(Error::middleware)?;
		let body = match req.body() {
			None => &[][..],
			Some(b) => b.as_bytes().ok_or_else(|| {
				Error::middleware(std::io::Error::other("a streamed body can't be signed"))
			})?,
		};
		let timestamp = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
		let signature = CoordinatorSignature::sign(
			&self.key, timestamp, &domain, req.method().as_str(), url.path(), body,
		);
		let value = HeaderValue::from_str(&signature.to_string())
			.expect("hex, digits and colons are a valid header value");
		req.headers_mut().insert(coordinator::HEADER, value);
		next.run(req, extensions).await
	}
}

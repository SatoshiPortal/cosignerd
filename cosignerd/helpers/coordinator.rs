//! Signs a coordinator's requests, which every cosigner asks for.
//!
//! A cosigner is somebody else's server, picked from a list anyone can join.
//! [`CoordinatorAuth::client`] builds the client to call one with.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use http::Extensions;
use http::header::HeaderValue;
use reqwest::{Request, Response};
use reqwest_middleware::{ClientBuilder, ClientWithMiddleware, Error, Middleware, Next, Result};

use snot_protocol::coordinator::{self, CoordinatorSignature};
use snot_protocol::domain;
use snot_protocol::secp::Keypair;

/// Adds the `snot-coordinator` header to every request, signed over its method, path and body.
///
/// The domain signed over is the request's host and port, normalized as the registry lists the
/// cosigner.
///
/// The client underneath must not follow redirects, see [`CoordinatorAuth::client`]. An answer
/// that came from somewhere else than the URL that was asked is refused.
pub struct CoordinatorAuth {
	key: Keypair,
}

impl CoordinatorAuth {
	pub fn new(key: Keypair) -> CoordinatorAuth {
		CoordinatorAuth { key }
	}

	/// The client for the generated calls. It signs as `key`, follows no redirect and gives a
	/// cosigner `timeout` for one call, from connecting to the end of its answer.
	///
	/// A redirect would have the request sent, signature and body, wherever the cosigner
	/// points: to another party, or to an address only the coordinator can reach. It is of no
	/// use either, the signature is for the host and path that were asked. Without a timeout a
	/// cosigner that stops answering holds the call for good.
	pub fn client(key: Keypair, timeout: Duration) -> reqwest::Result<ClientWithMiddleware> {
		let http = reqwest::Client::builder()
			.redirect(reqwest::redirect::Policy::none())
			.timeout(timeout)
			.build()?;
		Ok(ClientBuilder::new(http).with(CoordinatorAuth::new(key)).build())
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
		let url = req.url().clone();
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
		let answer = next.run(req, extensions).await?;
		if answer.url() != &url {
			// Too late for the request, which went where the cosigner pointed. Soon enough to
			// tell whoever built the client.
			return Err(Error::middleware(std::io::Error::other(format!(
				"{} redirected to {} and the client followed, see CoordinatorAuth::client",
				url,
				answer.url(),
			))));
		}
		Ok(answer)
	}
}

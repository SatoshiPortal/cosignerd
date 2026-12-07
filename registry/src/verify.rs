#![allow(clippy::result_large_err)]

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use serde::Deserialize;
use tokio::sync::Semaphore;

use snot_protocol::challenge::{ChallengeRequest, ChallengeResponse};
use snot_protocol::crypto::Hex32;
use snot_protocol::protocol::Info;
use snot_protocol::secp::PublicKey;

use crate::RegisterRequest;

#[derive(Debug, thiserror::Error)]
pub enum VerifyError {
	#[error("invalid domain: {0}")]
	Domain(String),
	#[error("{0} resolves to a private or loopback address")]
	PrivateAddress(String),
	#[error("fetching {0}: {1}")]
	Fetch(String, String),
	#[error("well-known pubkey {found} does not match {expected}")]
	WellKnownMismatch { expected: PublicKey, found: PublicKey },
	#[error("well-known file names domain {0}, not {1}")]
	WellKnownDomain(String, String),
	#[error("challenge signature invalid for domain")]
	ChallengeSignature,
	#[error("info pubkey {found} does not match {expected}")]
	InfoMismatch { expected: PublicKey, found: PublicKey },
	#[error("verifying as many registrations as the registry does at once, try again")]
	Busy,
}

/// The most the registry reads of an answer. The well-known file, a challenge answer and the
/// info document are a few hundred bytes each; what a domain sends is up to whoever registers
/// it, and the registry asks every listed domain again on every health check.
const MAX_ANSWER_BYTES: usize = 16 * 1024;

/// Registrations the registry verifies at once. Each has it make three requests to a host and
/// port of the caller's choosing and wait up to ten seconds for every answer, and anybody may
/// ask. Without a bound the registry is a way to have someone else open connections, as many
/// as one cares to ask for.
const MAX_REGISTRATIONS: usize = 16;

#[derive(Debug, Deserialize)]
struct WellKnown {
	domain: String,
	cosigner_pubkey: PublicKey,
}

pub struct Verified {
	pub domain: String,
}

#[derive(Clone)]
pub struct Verifier {
	http: reqwest::Client,
	allow_insecure: bool,
	registrations: Arc<Semaphore>,
}

impl Verifier {
	pub fn new(allow_insecure: bool) -> Verifier {
		let http = reqwest::Client::builder()
			.timeout(Duration::from_secs(10))
			.redirect(reqwest::redirect::Policy::none())
			.build()
			.expect("reqwest client");
		Verifier {
			http,
			allow_insecure,
			registrations: Arc::new(Semaphore::new(MAX_REGISTRATIONS)),
		}
	}

	/// `verify` for a registration somebody asks for: refused with `Busy` while
	/// `MAX_REGISTRATIONS` others are being verified. It does not wait for a turn, callers
	/// waiting would pile up the same way. The health job calls `verify` itself and keeps its
	/// own count.
	pub async fn register(&self, req: &RegisterRequest) -> Result<Verified, VerifyError> {
		normalize_domain(&req.domain)?;
		let _turn = self.registrations.try_acquire().map_err(|_| VerifyError::Busy)?;
		self.verify(req).await
	}

	pub async fn verify(&self, req: &RegisterRequest) -> Result<Verified, VerifyError> {
		let domain = normalize_domain(&req.domain)?;
		self.check_address(&domain).await?;
		let base = format!("{}://{}", if self.allow_insecure { "http" } else { "https" }, domain);

		let well_known_url = format!("{}/.well-known/snot", base);
		let well_known: WellKnown = self.get_json(&well_known_url).await?;
		if well_known.cosigner_pubkey != req.pubkey {
			return Err(VerifyError::WellKnownMismatch {
				expected: req.pubkey,
				found: well_known.cosigner_pubkey,
			});
		}
		if normalize_domain(&well_known.domain).ok().as_deref() != Some(domain.as_str()) {
			return Err(VerifyError::WellKnownDomain(well_known.domain, domain));
		}

		let challenge = Hex32(rand::random());
		let url = format!("{}/api/v1/challenge", base);
		let resp = self
			.http
			.post(&url)
			.json(&ChallengeRequest { challenge })
			.send()
			.await
			.map_err(|e| VerifyError::Fetch(url.clone(), e.to_string()))?;
		let answer: ChallengeResponse = read_json(&url, resp).await?;
		if !answer.verify(&req.pubkey, &domain, challenge) {
			return Err(VerifyError::ChallengeSignature);
		}

		let info: Info = self.get_json(&format!("{}/api/v1/info", base)).await?;
		if info.cosigner_pubkey != req.pubkey {
			return Err(VerifyError::InfoMismatch {
				expected: req.pubkey,
				found: info.cosigner_pubkey,
			});
		}
		Ok(Verified { domain })
	}

	async fn get_json<T: serde::de::DeserializeOwned>(&self, url: &str) -> Result<T, VerifyError> {
		let resp = self.http.get(url).send().await
			.map_err(|e| VerifyError::Fetch(url.into(), e.to_string()))?;
		read_json(url, resp).await
	}

	async fn check_address(&self, host_port: &str) -> Result<(), VerifyError> {
		if self.allow_insecure {
			return Ok(());
		}
		let target = if host_port.contains(':') {
			host_port.to_owned()
		} else {
			format!("{}:443", host_port)
		};
		let addrs = tokio::net::lookup_host(&target)
			.await
			.map_err(|e| VerifyError::Fetch(host_port.into(), format!("dns: {}", e)))?;
		let mut any = false;
		for a in addrs {
			any = true;
			if !is_public(a.ip()) {
				return Err(VerifyError::PrivateAddress(host_port.into()));
			}
		}
		if !any {
			return Err(VerifyError::Fetch(host_port.into(), "dns: no addresses".into()));
		}
		Ok(())
	}
}

async fn read_json<T: serde::de::DeserializeOwned>(
	url: &str,
	resp: reqwest::Response,
) -> Result<T, VerifyError> {
	let fetch_error = |e: reqwest::Error| VerifyError::Fetch(url.into(), e.to_string());
	let mut resp = resp.error_for_status().map_err(fetch_error)?;
	let too_large = || {
		let said = format!("the answer is larger than {} bytes", MAX_ANSWER_BYTES);
		VerifyError::Fetch(url.into(), said)
	};
	if resp.content_length().is_some_and(|n| n > MAX_ANSWER_BYTES as u64) {
		return Err(too_large());
	}
	// The length is the sender's word, and a chunked answer comes without one.
	let mut body = Vec::new();
	while let Some(chunk) = resp.chunk().await.map_err(fetch_error)? {
		if body.len() + chunk.len() > MAX_ANSWER_BYTES {
			return Err(too_large());
		}
		body.extend_from_slice(&chunk);
	}
	serde_json::from_slice(&body)
		.map_err(|e| {
			VerifyError::Fetch(url.into(), format!("the answer does not parse: {}", e))
		})
}

pub fn normalize_domain(domain: &str) -> Result<String, VerifyError> {
	snot_protocol::domain::normalize(domain).map_err(|e| VerifyError::Domain(e.0))
}

fn is_public(ip: IpAddr) -> bool {
	match ip {
		IpAddr::V4(v4) => {
			!(v4.is_private()
				|| v4.is_loopback()
				|| v4.is_link_local()
				|| v4.is_broadcast()
				|| v4.is_documentation()
				|| v4.is_unspecified()
				|| v4.octets()[0] == 100 && (64..128).contains(&v4.octets()[1]))
		},
		IpAddr::V6(v6) => {
			!(v6.is_loopback() || v6.is_unspecified()
				|| v6.is_unique_local() || v6.is_unicast_link_local())
		},
	}
}

impl Verifier {
	/// The registration checks again: the domain still publishes the pubkey and the cosigner
	/// behind it is up and holds the key. A static well-known file alone would pass while the
	/// cosigner is down.
	pub async fn healthy(&self, domain: &str, pubkey: &PublicKey) -> Option<Verified> {
		let req = RegisterRequest { pubkey: *pubkey, domain: domain.to_owned() };
		self.verify(&req).await.ok()
	}
}

#[cfg(test)]
mod test {
	use super::*;

	#[test]
	fn domains() {
		assert_eq!(normalize_domain(" Example.COM ").unwrap(), "example.com");
		assert_eq!(normalize_domain("127.0.0.1:3600").unwrap(), "127.0.0.1:3600");
		assert!(normalize_domain("https://example.com").is_err());
		assert!(normalize_domain("example.com/signer").is_err());
		assert!(normalize_domain("").is_err());
		assert!(normalize_domain("-bad.be").is_err());
	}

	#[test]
	fn public_addresses() {
		assert!(is_public("1.1.1.1".parse().unwrap()));
		assert!(!is_public("127.0.0.1".parse().unwrap()));
		assert!(!is_public("10.0.0.1".parse().unwrap()));
		assert!(!is_public("192.168.1.1".parse().unwrap()));
		assert!(!is_public("100.64.0.1".parse().unwrap()));
		assert!(!is_public("::1".parse().unwrap()));
		assert!(!is_public("fd00::1".parse().unwrap()));
		assert!(is_public("2606:4700::1111".parse().unwrap()));
	}
}

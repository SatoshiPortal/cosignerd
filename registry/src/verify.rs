#![allow(clippy::result_large_err)]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use reqwest::dns::{Addrs, Name, Resolve, Resolving};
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

/// The resolver of a strict registry: the system's, refusing a name when any of its addresses
/// is not public.
///
/// The check sits where the connection is made. A name that is checked first and resolved
/// again to connect can answer differently the second time, and whoever registers a domain
/// runs its name server.
struct PublicOnly;

#[derive(Debug, thiserror::Error)]
#[error("{0} is not a public address")]
struct NotPublic(IpAddr);

impl Resolve for PublicOnly {
	fn resolve(&self, name: Name) -> Resolving {
		Box::pin(async move {
			let addrs =
				tokio::net::lookup_host((name.as_str(), 0)).await?.collect::<Vec<SocketAddr>>();
			if let Some(a) = addrs.iter().find(|a| !is_public(a.ip())) {
				return Err(NotPublic(a.ip()).into());
			}
			Ok(Box::new(addrs.into_iter()) as Addrs)
		})
	}
}

#[derive(Clone)]
pub struct Verifier {
	http: reqwest::Client,
	allow_insecure: bool,
	registrations: Arc<Semaphore>,
}

impl Verifier {
	pub fn new(allow_insecure: bool) -> Verifier {
		let mut http = reqwest::Client::builder()
			.timeout(Duration::from_secs(10))
			.redirect(reqwest::redirect::Policy::none())
			// A proxy from the environment would do the resolving, and the address check
			// with it.
			.no_proxy();
		if !allow_insecure {
			http = http.dns_resolver(Arc::new(PublicOnly));
		}
		Verifier {
			http: http.build().expect("reqwest client"),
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
		let base = format!("{}://{}", if self.allow_insecure { "http" } else { "https" }, domain);
		self.check_host(&domain, &base)?;

		let well_known_url = format!("{}/.well-known/snot", base);
		let well_known: WellKnown =
			self.fetch(&domain, &well_known_url, self.http.get(&well_known_url)).await?;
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
		let ask = self.http.post(&url).json(&ChallengeRequest { challenge });
		let answer: ChallengeResponse = self.fetch(&domain, &url, ask).await?;
		if !answer.verify(&req.pubkey, &domain, challenge) {
			return Err(VerifyError::ChallengeSignature);
		}

		let url = format!("{}/api/v1/info", base);
		let info: Info = self.fetch(&domain, &url, self.http.get(&url)).await?;
		if info.cosigner_pubkey != req.pubkey {
			return Err(VerifyError::InfoMismatch {
				expected: req.pubkey,
				found: info.cosigner_pubkey,
			});
		}
		Ok(Verified { domain })
	}

	/// One request to the domain and its answer.
	async fn fetch<T: serde::de::DeserializeOwned>(
		&self,
		domain: &str,
		url: &str,
		req: reqwest::RequestBuilder,
	) -> Result<T, VerifyError> {
		let resp = req.send().await.map_err(|e| fetch_error(domain, url, e))?;
		let mut resp = resp.error_for_status().map_err(|e| fetch_error(domain, url, e))?;
		let too_large = || {
			let said = format!("the answer is larger than {} bytes", MAX_ANSWER_BYTES);
			VerifyError::Fetch(url.into(), said)
		};
		if resp.content_length().is_some_and(|n| n > MAX_ANSWER_BYTES as u64) {
			return Err(too_large());
		}
		// The length is the sender's word, and a chunked answer comes without one.
		let mut body = Vec::new();
		while let Some(chunk) = resp.chunk().await.map_err(|e| fetch_error(domain, url, e))? {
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

	/// The host the HTTP client will connect to is the one that was asked for, and when it is
	/// an address, which the resolver never sees, a public one.
	fn check_host(&self, domain: &str, base: &str) -> Result<(), VerifyError> {
		let invalid = || VerifyError::Domain(domain.into());
		let url = reqwest::Url::parse(base).map_err(|_| invalid())?;
		let host = url.host_str().ok_or_else(invalid)?;
		if Some(host) != domain.split(':').next() {
			return Err(invalid());
		}
		let private = host.parse::<IpAddr>().is_ok_and(|ip| !is_public(ip));
		if private && !self.allow_insecure {
			return Err(VerifyError::PrivateAddress(domain.into()));
		}
		Ok(())
	}
}

/// A refusal by the resolver arrives wrapped in the client's errors.
fn fetch_error(domain: &str, url: &str, e: reqwest::Error) -> VerifyError {
	let mut cause: Option<&(dyn std::error::Error + 'static)> = Some(&e);
	while let Some(c) = cause {
		if c.is::<NotPublic>() {
			return VerifyError::PrivateAddress(domain.into());
		}
		cause = c.source();
	}
	VerifyError::Fetch(url.into(), e.to_string())
}

pub fn normalize_domain(domain: &str) -> Result<String, VerifyError> {
	snot_protocol::domain::normalize(domain).map_err(|e| VerifyError::Domain(e.0))
}

/// Whether a cosigner on the internet can have this address. Everything that is not plainly
/// global unicast is refused: an address that means something on the registry's own machine
/// or network is one a registration could aim the registry at.
fn is_public(ip: IpAddr) -> bool {
	match ip {
		IpAddr::V4(ip) => is_public_v4(ip),
		IpAddr::V6(ip) => is_public_v6(ip),
	}
}

fn is_public_v4(ip: Ipv4Addr) -> bool {
	let [a, b, c, _] = ip.octets();
	!(a == 0 // "this network"
		|| a == 10 // private
		|| a == 100 && (64..128).contains(&b) // carrier-grade NAT
		|| a == 127 // loopback
		|| a == 169 && b == 254 // link-local, where cloud metadata lives
		|| a == 172 && (16..32).contains(&b) // private
		|| a == 192 && b == 0 && c == 0 // protocol assignments
		|| a == 192 && b == 0 && c == 2 // documentation
		|| a == 192 && b == 88 && c == 99 // 6to4 relays
		|| a == 192 && b == 168 // private
		|| a == 198 && (18..20).contains(&b) // benchmarking
		|| a == 198 && b == 51 && c == 100 // documentation
		|| a == 203 && b == 0 && c == 113 // documentation
		|| a >= 224) // multicast, reserved, broadcast
}

fn is_public_v6(ip: Ipv6Addr) -> bool {
	let s = ip.segments();
	let embedded = |hi: u16, lo: u16| Ipv4Addr::from((hi as u32) << 16 | lo as u32);
	// An address that stands for an IPv4 address is as public as that address: a connection
	// to ::ffff:127.0.0.1 arrives at 127.0.0.1.
	if let Some(v4) = ip.to_ipv4_mapped() {
		return is_public_v4(v4);
	}
	if s[..6] == [0x64, 0xff9b, 0, 0, 0, 0] {
		return is_public_v4(embedded(s[6], s[7])); // NAT64
	}
	if s[0] == 0x2002 {
		return is_public_v4(embedded(s[1], s[2])); // 6to4
	}
	// Global unicast is 2000::/3. Loopback, unspecified, unique local, link-local, site-local
	// and multicast addresses are all outside it.
	s[0] & 0xe000 == 0x2000
		&& !(s[0] == 0x2001 && s[1] < 0x0200) // Teredo, benchmarking, ORCHID
		&& !(s[0] == 0x2001 && s[1] == 0x0db8) // documentation
		&& !(s[0] == 0x3fff && s[1] < 0x1000) // documentation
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
		for ip in [
			"1.1.1.1", "8.8.8.8", "100.63.255.255", "100.128.0.0", "172.15.0.1", "172.32.0.1",
			"192.0.1.1", "192.167.1.1", "198.17.0.1", "198.20.0.1", "223.255.255.255",
			"2606:4700::1111", "2a00:1450::1", "2001:200::1", "3fff:1000::1",
			"::ffff:1.1.1.1", "64:ff9b::808:808", "2002:808:808::1",
		] {
			assert!(is_public(ip.parse().unwrap()), "{}", ip);
		}
		for ip in [
			"0.0.0.0", "0.1.2.3", "10.0.0.1", "100.64.0.1", "100.127.255.255", "127.0.0.1",
			"127.255.255.254", "169.254.169.254", "172.16.0.1", "172.31.255.255", "192.0.0.1",
			"192.0.2.1", "192.88.99.1", "192.168.1.1", "198.18.0.1", "198.19.255.255",
			"198.51.100.1", "203.0.113.1", "224.0.0.1", "239.255.255.255", "240.0.0.1",
			"255.255.255.255",
			"::", "::1", "::127.0.0.1", "64:ff9b:1::1", "100::1", "2001::1", "2001:2::1",
			"2001:10::1", "2001:db8::1", "3fff::1", "4000::1", "fc00::1", "fd00::1", "fe80::1",
			"fec0::1", "ff02::1",
			// An IPv4 address in an IPv6 one.
			"::ffff:127.0.0.1", "::ffff:10.0.0.1", "::ffff:169.254.169.254", "64:ff9b::7f00:1",
			"64:ff9b::a9fe:a9fe", "2002:7f00:1::1", "2002:a00:1::1",
		] {
			assert!(!is_public(ip.parse().unwrap()), "{}", ip);
		}
	}

	fn request(domain: &str) -> RegisterRequest {
		let pubkey =
			snot_protocol::secp::Keypair::from_secret_bytes([1u8; 32]).unwrap().public_key();
		RegisterRequest { pubkey, domain: domain.into() }
	}

	/// The resolver refuses the name when the connection is made. Nothing listens on port 1:
	/// were the name resolved, the answer would be a failed fetch.
	#[tokio::test]
	async fn a_name_for_this_machine_is_refused_where_it_is_resolved() {
		let strict = Verifier::new(false);
		let refused = strict.verify(&request("localhost:1")).await.err().expect("refused");
		assert!(matches!(refused, VerifyError::PrivateAddress(ref d) if d == "localhost:1"),
			"{}", refused,
		);
		let lax = Verifier::new(true);
		let failed = lax.verify(&request("localhost:1")).await.err().expect("nothing there");
		assert!(matches!(failed, VerifyError::Fetch(..)), "{}", failed);
	}

	#[tokio::test]
	async fn an_address_is_checked_without_a_resolver() {
		let strict = Verifier::new(false);
		for private in [
			"127.0.0.1", "127.0.0.1:1", "10.1.2.3:443", "169.254.169.254", "0.0.0.0:80",
		] {
			let refused = strict.verify(&request(private)).await.err().expect("refused");
			assert!(matches!(refused, VerifyError::PrivateAddress(_)), "{}: {}", private, refused);
		}
		// Other spellings of 127.0.0.1 are not domains at all.
		for spelling in ["127.1", "2130706433", "0x7f.0.0.1", "[::1]", "[::ffff:127.0.0.1]"] {
			let refused = strict.verify(&request(spelling)).await.err().expect("refused");
			assert!(matches!(refused, VerifyError::Domain(_)), "{}: {}", spelling, refused);
		}
	}
}

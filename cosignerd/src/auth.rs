//! Who is asking. Every request that opens or uses a session carries a [CoordinatorSignature],
//! made with a key of the coordinator's own. That key is who the session belongs to: only it
//! can cosign with the session.
//!
//! A cosigner may list the coordinators it serves, and then only a listed key gets in. With an
//! empty list any key does, which the config allows only with `allow_any_coordinator`. The
//! signature is asked for all the same: it is not there to keep anyone out, it is what ties
//! the request that opens a session to the one that signs with it.
//!
//! The list is not published, and the answers here must not publish it either: whether a key
//! is listed is only ever told to someone who signed with that key.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::http::HeaderMap;
use snot_protocol::coordinator::{CoordinatorSignature, HEADER};
use snot_protocol::secp::PublicKey;

#[derive(Debug, thiserror::Error)]
pub enum AuthError {
	#[error("missing {HEADER} header")]
	Missing,
	#[error("malformed {HEADER} header, expected <coordinator_pubkey>:<timestamp>:<signature>")]
	Malformed,
	#[error("coordinator {0} is not allowed by this cosigner")]
	NotAllowed(PublicKey),
	#[error("timestamp is {delta_secs}s off this cosigner's clock, at most {max_secs}s allowed")]
	ClockDelta { delta_secs: u64, max_secs: u64 },
	#[error("coordinator signature does not match the request")]
	BadSignature,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Coordinators {
	pub allowed: Vec<PublicKey>,
	/// Most a signed timestamp may differ from this cosigner's clock.
	pub max_clock_delta: Duration,
}

impl Default for Coordinators {
	fn default() -> Self {
		Coordinators { allowed: Vec::new(), max_clock_delta: Duration::from_secs(60) }
	}
}

impl Coordinators {
	/// What the header claims, before any of it is verified: who signed and when, with the
	/// time within reach of this clock.
	///
	/// This is all that can be had before the body is read. It does not look at the list, so
	/// what it answers is the same for a listed key and a stranger's.
	pub fn read_header(
		&self,
		headers: &HeaderMap,
		now: SystemTime,
	) -> Result<CoordinatorSignature, AuthError> {
		let value = headers.get(HEADER).ok_or(AuthError::Missing)?;
		let sig: CoordinatorSignature = value.to_str().map_err(|_| AuthError::Malformed)?
			.parse().map_err(|_| AuthError::Malformed)?;
		let now = now.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
		let delta_secs = now.abs_diff(sig.timestamp);
		let max_secs = self.max_clock_delta.as_secs();
		if delta_secs > max_secs {
			return Err(AuthError::ClockDelta { delta_secs, max_secs });
		}
		Ok(sig)
	}

	/// The coordinator a request comes from, once its body is read: the signature is over this
	/// very request, and the key that made it is listed, if there is a list.
	///
	/// The signature is checked first. A caller who cannot sign for a key learns nothing about
	/// that key, listed or not; `NotAllowed` is only ever said to the holder of the key.
	pub fn authenticate(
		&self,
		sig: &CoordinatorSignature,
		domain: &str,
		method: &str,
		path: &str,
		body: &[u8],
	) -> Result<PublicKey, AuthError> {
		if !sig.verify(domain, method, path, body) {
			return Err(AuthError::BadSignature);
		}
		if !self.allowed.is_empty() && !self.allowed.contains(&sig.coordinator_pubkey) {
			return Err(AuthError::NotAllowed(sig.coordinator_pubkey));
		}
		Ok(sig.coordinator_pubkey)
	}
}

#[cfg(test)]
mod test {
	use super::*;
	use axum::http::HeaderValue;
	use snot_protocol::secp::Keypair;

	const PATH: &str = "/api/v1/session";

	fn coordinator() -> Keypair {
		Keypair::from_secret_bytes([5u8; 32]).unwrap()
	}

	fn at(secs: u64) -> SystemTime {
		UNIX_EPOCH + Duration::from_secs(secs)
	}

	fn headers(sig: &CoordinatorSignature) -> HeaderMap {
		let mut h = HeaderMap::new();
		h.insert(HEADER, HeaderValue::from_str(&sig.to_string()).unwrap());
		h
	}

	fn listed() -> Coordinators {
		Coordinators { allowed: vec![coordinator().public_key()], ..Coordinators::default() }
	}

	/// Without a list any key gets in, and no request gets in without one: the key is who a
	/// session will belong to.
	#[test]
	fn an_empty_list_serves_any_key_that_signs() {
		let open = Coordinators::default();
		assert!(matches!(open.read_header(&HeaderMap::new(), at(1000)), Err(AuthError::Missing)));

		for key in [coordinator(), Keypair::from_secret_bytes([6u8; 32]).unwrap()] {
			let sig = CoordinatorSignature::sign(&key, 1000, "d", "POST", PATH, b"{}");
			let read = open.read_header(&headers(&sig), at(1000)).unwrap();
			assert_eq!(read, sig);
			assert_eq!(
				open.authenticate(&read, "d", "POST", PATH, b"{}").unwrap(),
				key.public_key(),
			);
			assert!(matches!(
				open.authenticate(&read, "d", "POST", PATH, b"another body"),
				Err(AuthError::BadSignature)
			));
			assert!(matches!(
				open.read_header(&headers(&sig), at(2000)),
				Err(AuthError::ClockDelta { .. })
			));
		}
		let mut garbage = HeaderMap::new();
		garbage.insert(HEADER, HeaderValue::from_static("02:1:00"));
		assert!(matches!(open.read_header(&garbage, at(1000)), Err(AuthError::Malformed)));
	}

	#[test]
	fn a_listed_coordinator_signing_the_request_gets_in() {
		let c = listed();
		let sig = CoordinatorSignature::sign(&coordinator(), 1000, "d", "POST", PATH, b"{}");
		let read = c.read_header(&headers(&sig), at(1030)).unwrap();
		assert_eq!(read, sig);
		assert_eq!(
			c.authenticate(&read, "d", "POST", PATH, b"{}").unwrap(),
			coordinator().public_key(),
		);
		for (domain, method, path, body) in [
			("d", "POST", PATH, &b"{\"nb_nonces\":2}"[..]),
			("other", "POST", PATH, b"{}"),
			("d", "GET", PATH, b"{}"),
			("d", "POST", "/api/v1/limits", b"{}"),
		] {
			assert!(matches!(
				c.authenticate(&read, domain, method, path, body),
				Err(AuthError::BadSignature)
			));
		}
	}

	#[test]
	fn refusals_before_the_body() {
		let c = listed();
		assert!(matches!(c.read_header(&HeaderMap::new(), at(1000)), Err(AuthError::Missing)));

		let mut garbage = HeaderMap::new();
		garbage.insert(HEADER, HeaderValue::from_static("02:1:00"));
		assert!(matches!(c.read_header(&garbage, at(1000)), Err(AuthError::Malformed)));
		let mut not_text = HeaderMap::new();
		not_text.insert(HEADER, HeaderValue::from_bytes(&[0xff, 0xfe]).unwrap());
		assert!(matches!(c.read_header(&not_text, at(1000)), Err(AuthError::Malformed)));

		let sig = CoordinatorSignature::sign(&coordinator(), 1000, "d", "POST", PATH, b"");
		assert!(c.read_header(&headers(&sig), at(1060)).is_ok());
		assert!(c.read_header(&headers(&sig), at(940)).is_ok());
		assert!(matches!(
			c.read_header(&headers(&sig), at(1061)),
			Err(AuthError::ClockDelta { delta_secs: 61, max_secs: 60 })
		));
		assert!(matches!(
			c.read_header(&headers(&sig), at(939)),
			Err(AuthError::ClockDelta { .. })
		));
		let far = CoordinatorSignature { timestamp: u64::MAX, ..sig };
		assert!(matches!(
			c.read_header(&headers(&far), at(1000)),
			Err(AuthError::ClockDelta { .. })
		));
	}

	/// The list is private. Only someone who can sign with a key is told whether it is listed;
	/// naming a key in the header and guessing the rest tells nothing.
	#[test]
	fn only_the_holder_of_a_key_learns_whether_it_is_listed() {
		let c = listed();
		let stranger = Keypair::from_secret_bytes([6u8; 32]).unwrap();

		// A stranger who signs is told no.
		let signed = CoordinatorSignature::sign(&stranger, 1000, "d", "POST", PATH, b"");
		let read = c.read_header(&headers(&signed), at(1000)).unwrap();
		assert_eq!(read, signed, "the header alone says nothing about the list");
		assert!(matches!(
			c.authenticate(&read, "d", "POST", PATH, b""),
			Err(AuthError::NotAllowed(k)) if k == stranger.public_key()
		));

		// Someone naming a key they cannot sign with gets the same answer for either key.
		let names_a_listed_key =
			CoordinatorSignature { coordinator_pubkey: coordinator().public_key(), ..signed };
		let names_a_stranger =
			CoordinatorSignature::sign(&stranger, 1000, "d", "POST", PATH, b"another request");
		for forged in [names_a_listed_key, names_a_stranger] {
			let read = c.read_header(&headers(&forged), at(1000)).unwrap();
			assert_eq!(read, forged);
			assert!(matches!(
				c.authenticate(&read, "d", "POST", PATH, b""),
				Err(AuthError::BadSignature)
			));
		}
	}
}

//! The name a cosigner goes by: a host name, optionally with a port.
//!
//! A cosigner signs its domain into every challenge answer and a coordinator signs it into
//! every request, so both sides must spell it the same way, byte for byte. This is that
//! spelling. The registry normalises what it is given before it verifies; a cosigner normalises
//! what it is configured with before it signs.

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid domain: {0}")]
pub struct InvalidDomain(pub String);

/// Trimmed and lower-cased, with the port in decimal without leading zeros. Refused unless it
/// is a host name of letters, digits, dots and inner hyphens, optionally followed by `:port`
/// with a port between 1 and 65535. No scheme, path, user or IPv6 literal.
///
/// Port 443, the https default, is dropped, as a URL drops it: a coordinator signs the host and
/// port of the URL it calls.
///
/// An IPv4 address has one spelling too, four decimal numbers. A URL parser reads `127.1`,
/// `2130706433` and `0x7f.0.0.1` as `127.0.0.1`, so those would be four names for one host.
pub fn normalize(domain: &str) -> Result<String, InvalidDomain> {
	let invalid = || InvalidDomain(domain.into());
	let d = domain.trim().to_ascii_lowercase();
	let (host, port) = match d.rsplit_once(':') {
		Some((h, p)) => {
			if p.is_empty() || !p.chars().all(|c| c.is_ascii_digit()) {
				return Err(invalid());
			}
			let port = p.parse::<u16>().ok().filter(|p| *p != 0).ok_or_else(invalid)?;
			(h, Some(port))
		},
		None => (d.as_str(), None),
	};
	let ok = !host.is_empty()
		&& host.len() <= 253
		&& host.split('.').all(|label| {
			!label.is_empty()
				&& label.len() <= 63
				&& label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
				&& !label.starts_with('-')
				&& !label.ends_with('-')
		});
	if !ok {
		return Err(invalid());
	}
	// What a URL parser takes for a number in the last label makes the whole host an address.
	let last = host.rsplit('.').next().unwrap_or(host);
	let number = last.chars().all(|c| c.is_ascii_digit())
		|| last.strip_prefix("0x").is_some_and(|hex| hex.chars().all(|c| c.is_ascii_hexdigit()));
	if number && host.parse::<std::net::Ipv4Addr>().is_err() {
		return Err(invalid());
	}
	Ok(match port {
		Some(443) | None => host.to_owned(),
		Some(p) => format!("{}:{}", host, p),
	})
}

#[cfg(test)]
mod test {
	use super::*;

	#[test]
	fn one_spelling() {
		assert_eq!(normalize(" Example.COM ").unwrap(), "example.com");
		assert_eq!(normalize("Cosigner.Example.org:8443").unwrap(), "cosigner.example.org:8443");
		assert_eq!(normalize("127.0.0.1:3600").unwrap(), "127.0.0.1:3600");
		assert_eq!(normalize("Example.com:443").unwrap(), "example.com");
		assert_eq!(normalize("example.com:0443").unwrap(), "example.com");
		assert_eq!(normalize("xn--bcher-kva.example").unwrap(), "xn--bcher-kva.example");
		assert_eq!(normalize("123.example").unwrap(), "123.example");
		assert_eq!(normalize("0x1f.example:8").unwrap(), "0x1f.example:8");
		assert_eq!(normalize("1.1.1.1").unwrap(), "1.1.1.1");
		let already = normalize("a-b.example:1").unwrap();
		assert_eq!(normalize(&already).unwrap(), already, "normalising twice changes nothing");
	}

	#[test]
	fn what_is_not_a_host_name() {
		for bad in [
			"",
			" ",
			"https://example.com",
			"example.com/signer",
			"example.com?x",
			"example.com#x",
			"user@example.com",
			"-bad.be",
			"bad-.be",
			"a..b",
			".example.com",
			"example.com.",
			"exa mple.com",
			"exa\nmple.com",
			"exa\0mple.com",
			"bücher.example",
			"[::1]",
			"[::1]:443",
			"::1",
			"example.com:",
			"example.com:x",
			"example.com:+443",
			"example.com:-1",
			"example.com:0",
			"example.com:65536",
			"example.com:99999999999999999999",
			"a:b:443",
			// Other spellings of an address, and what only looks like one.
			"127.1",
			"2130706433",
			"017700000001",
			"0x7f.0.0.1",
			"0x7f000001",
			"127.0.0.01",
			"1.2.3",
			"1.2.3.4.5",
			"256.1.1.1",
			"example.123",
			"example.0x1f",
			"example.0x",
			"127.1:443",
		] {
			assert_eq!(normalize(bad), Err(InvalidDomain(bad.into())), "{:?}", bad);
		}
		assert!(normalize(&format!("{}.com", "a".repeat(63))).is_ok());
		assert!(normalize(&format!("{}.com", "a".repeat(64))).is_err(), "label too long");
		let long = vec!["a".repeat(63); 4].join(".");
		assert_eq!(long.len(), 255);
		assert!(normalize(&long).is_err(), "name too long");
	}
}

// figment::Error is large and these functions run once at startup, so the boxed variant clippy
// wants would only add noise.
#![allow(clippy::result_large_err)]

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use figment::providers::{Env, Format, Serialized, Toml};
use figment::Figment;
use serde::{Deserialize, Serialize};
use snot_protocol::secp::PublicKey;

use crate::auth::Coordinators;
use crate::store::Limits;

pub const ENV_PREFIX: &str = "COSIGNERD_";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
	/// Holds the identity key and the well-known file.
	pub data_dir: PathBuf,
	pub listen: SocketAddr,
	pub domain: String,
	/// Postgres connection string, e.g. postgres://snot:secret@localhost/snot_cosigner
	pub database_url: String,
	#[serde(with = "duration")]
	pub session_ttl: Duration,
	pub max_sessions: usize,
	/// Most nonces one session may ask for, which is the most sighashes it can sign.
	pub max_nonces: usize,
	/// Largest cosign request body read; bigger ones get 413.
	pub max_cosign_body_bytes: usize,
	/// Coordinators allowed to open sessions and cosign, by public key.
	pub coordinators: Vec<PublicKey>,
	/// Serve any coordinator key instead of `coordinators`. One of the two is required, so a
	/// cosigner is open to anyone only when its operator says so.
	pub allow_any_coordinator: bool,
	/// Most a coordinator's signed timestamp may differ from this cosigner's clock.
	#[serde(with = "duration")]
	pub max_coordinator_clock_delta: Duration,
}

impl Default for Config {
	fn default() -> Self {
		let limits = Limits::default();
		let coordinators = Coordinators::default();
		Config {
			data_dir: PathBuf::new(),
			listen: "127.0.0.1:3540".parse().unwrap(),
			domain: String::new(),
			database_url: String::new(),
			session_ttl: limits.session_ttl,
			max_sessions: limits.max_sessions,
			max_nonces: limits.max_nonces,
			max_cosign_body_bytes: limits.max_cosign_body_bytes,
			coordinators: coordinators.allowed,
			allow_any_coordinator: false,
			max_coordinator_clock_delta: coordinators.max_clock_delta,
		}
	}
}

impl Config {
	pub fn limits(&self) -> Limits {
		Limits {
			session_ttl: self.session_ttl,
			max_sessions: self.max_sessions,
			max_nonces: self.max_nonces,
			max_cosign_body_bytes: self.max_cosign_body_bytes,
		}
	}

	pub fn coordinators(&self) -> Coordinators {
		Coordinators {
			allowed: self.coordinators.clone(),
			max_clock_delta: self.max_coordinator_clock_delta,
		}
	}
}

/// Precedence, lowest to highest: built-in defaults, the TOML file, which must exist, and
/// `COSIGNERD_*` environment variables.
pub fn load(file: &Path) -> Result<Config, figment::Error> {
	let mut config: Config = Figment::from(Serialized::defaults(Config::default()))
		.merge(Toml::file_exact(file))
		.merge(Env::prefixed(ENV_PREFIX))
		.extract()?;
	if config.data_dir.as_os_str().is_empty() {
		return Err(figment::Error::from(
			"data_dir is required (config file or COSIGNERD_DATA_DIR)",
		));
	}
	if config.domain.is_empty() {
		return Err(figment::Error::from(
			"domain is required (config file or COSIGNERD_DOMAIN)",
		));
	}
	if config.database_url.is_empty() {
		return Err(figment::Error::from(
			"database_url is required (config file or COSIGNERD_DATABASE_URL)",
		));
	}
	// The domain is signed into every challenge answer, and the registry verifies those
	// against the normalised name. Signed as "Example.com" it would never verify.
	config.domain = snot_protocol::domain::normalize(&config.domain)
		.map_err(|e| figment::Error::from(format!("domain: {}", e)))?;
	match (config.coordinators.is_empty(), config.allow_any_coordinator) {
		(true, false) => return Err(figment::Error::from(
			"coordinators is required, or allow_any_coordinator = true to serve any key",
		)),
		(false, true) => return Err(figment::Error::from(
			"coordinators and allow_any_coordinator are both set, choose one",
		)),
		_ => {},
	}
	// Each of these at zero leaves a cosigner that starts, looks healthy and serves nobody.
	for (name, zero) in [
		("session_ttl", config.session_ttl.is_zero()),
		("max_sessions", config.max_sessions == 0),
		("max_nonces", config.max_nonces == 0),
		("max_cosign_body_bytes", config.max_cosign_body_bytes == 0),
	] {
		if zero {
			return Err(figment::Error::from(format!("{} must be more than zero", name)));
		}
	}
	Ok(config)
}

/// Durations as humantime strings, like "60s" or "7d".
mod duration {
	use std::time::Duration;

	use serde::{Deserialize, Deserializer, Serializer};

	pub fn serialize<S: Serializer>(d: &Duration, s: S) -> Result<S::Ok, S::Error> {
		s.collect_str(&humantime::format_duration(*d))
	}

	pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Duration, D::Error> {
		humantime::parse_duration(&String::deserialize(d)?).map_err(serde::de::Error::custom)
	}
}

#[cfg(test)]
mod test {
	use super::*;

	#[test]
	fn a_key_this_version_does_not_know_is_refused() {
		figment::Jail::expect_with(|jail| {
			// One letter short of the key that closes the cosigner to strangers.
			let key = "02bbaeff9dc50394a21886a2cf2018fce2e3a215032ba4f0ff9bb7b37c52614605";
			let e = with(jail, &format!("coordinator = [{:?}]", key)).unwrap_err();
			assert!(e.to_string().contains("coordinator"), "{}", e);
			assert_eq!(with(jail, &format!("coordinators = [{:?}]", key))?.coordinators.len(), 1);

			jail.set_env("COSIGNERD_MAX_SESION", "5");
			let e = load(Path::new("c.toml")).unwrap_err();
			assert!(e.to_string().contains("max_sesion"), "{}", e);
			Ok(())
		});
	}

	#[test]
	fn layers_in_order() {
		figment::Jail::expect_with(|jail| {
			jail.create_file(
				"cosignerd.toml",
				r#"
					data_dir = "/var/lib/cosignerd"
					domain = "file.example"
					database_url = "postgres://file"
					listen = "0.0.0.0:1000"
					session_ttl = "10s"
					max_sessions = 5
					max_nonces = 4096
					coordinators = [
						"02bbaeff9dc50394a21886a2cf2018fce2e3a215032ba4f0ff9bb7b37c52614605",
					]
				"#,
			)?;
			jail.set_env("COSIGNERD_LISTEN", "0.0.0.0:2000");
			jail.set_env("COSIGNERD_SESSION_TTL", "20s");
			jail.set_env("COSIGNERD_MAX_COSIGN_BODY_BYTES", "1000000");
			let c = load(Path::new("cosignerd.toml"))?;
			assert_eq!(c.domain, "file.example");
			assert_eq!(c.listen.to_string(), "0.0.0.0:2000", "env beats file");
			assert_eq!(c.session_ttl, Duration::from_secs(20), "env beats file");
			assert_eq!(c.max_sessions, 5, "file beats default");
			assert_eq!(c.max_nonces, 4096);
			assert_eq!(c.max_cosign_body_bytes, 1_000_000);
			assert_eq!(
				c.coordinators().allowed,
				vec![
					"02bbaeff9dc50394a21886a2cf2018fce2e3a215032ba4f0ff9bb7b37c52614605"
						.parse().unwrap(),
				],
			);
			assert_eq!(c.max_coordinator_clock_delta, Duration::from_secs(60), "default survives");
			assert_eq!(c.data_dir, PathBuf::from("/var/lib/cosignerd"));
			Ok(())
		});
	}

	fn with(jail: &mut figment::Jail, line: &str) -> Result<Config, figment::Error> {
		jail.clear_env();
		let base = "data_dir = \"d\"\ndatabase_url = \"postgres://x\"\n";
		let domain = if line.starts_with("domain") { "" } else { "domain = \"a.example\"\n" };
		let open = if line.contains("coordinator") { "" } else { "allow_any_coordinator = true\n" };
		jail.create_file("c.toml", &format!("{}{}{}{}\n", base, domain, open, line))?;
		load(Path::new("c.toml"))
	}

	#[test]
	fn the_domain_is_normalised_or_refused() {
		figment::Jail::expect_with(|jail| {
			let c = with(jail, "domain = \" Cosigner.Example.ORG:8443 \"")?;
			assert_eq!(c.domain, "cosigner.example.org:8443", "what the registry verifies against");
			let c = with(jail, "domain = \"a.example:443\"")?;
			assert_eq!(c.domain, "a.example", "as a URL spells it");
			for bad in ["https://a.example", "a.example/api", "a example", "a.example:0", "[::1]"] {
				let e = with(jail, &format!("domain = {:?}", bad)).unwrap_err();
				assert!(e.to_string().contains("invalid domain"), "{}: {}", bad, e);
			}
			Ok(())
		});
	}

	#[test]
	fn limits_of_zero_are_refused() {
		figment::Jail::expect_with(|jail| {
			assert!(with(jail, "max_sessions = 1").is_ok());
			for line in [
				"session_ttl = \"0s\"",
				"max_sessions = 0",
				"max_nonces = 0",
				"max_cosign_body_bytes = 0",
			] {
				let e = with(jail, line).unwrap_err();
				assert!(e.to_string().contains("must be more than zero"), "{}: {}", line, e);
			}
			assert!(with(jail, "max_sessions = -1").is_err());
			assert!(with(jail, "session_ttl = \"soon\"").is_err());
			assert!(with(jail, "coordinators = [\"02\"]").is_err(), "not a public key");
			Ok(())
		});
	}

	#[test]
	fn serving_any_coordinator_is_opt_in() {
		figment::Jail::expect_with(|jail| {
			let key = "02bbaeff9dc50394a21886a2cf2018fce2e3a215032ba4f0ff9bb7b37c52614605";
			let e = with(jail, "coordinators = []").unwrap_err();
			assert!(e.to_string().contains("allow_any_coordinator = true"), "{}", e);
			let c = with(jail, "allow_any_coordinator = true\ncoordinators = []")?;
			assert!(c.coordinators().allowed.is_empty(), "the store serves any key");
			assert_eq!(with(jail, &format!("coordinators = [{:?}]", key))?.coordinators.len(), 1);
			let both = format!("allow_any_coordinator = true\ncoordinators = [{:?}]", key);
			let e = with(jail, &both).unwrap_err();
			assert!(e.to_string().contains("choose one"), "{}", e);

			jail.set_env("COSIGNERD_ALLOW_ANY_COORDINATOR", "true");
			let without = "data_dir = \"d\"\ndomain = \"d\"\ndatabase_url = \"x\"\n";
			jail.create_file("env.toml", without)?;
			assert!(load(Path::new("env.toml"))?.allow_any_coordinator);
			Ok(())
		});
	}

	#[test]
	fn file_data_dir_domain_and_database_url_are_required() {
		figment::Jail::expect_with(|jail| {
			jail.clear_env();
			let all = "data_dir = \"d\"\ndomain = \"d\"\ndatabase_url = \"postgres://x\"\n\
				allow_any_coordinator = true\n";
			jail.create_file("all.toml", all)?;
			assert_eq!(load(Path::new("all.toml"))?.domain, "d");
			for key in ["data_dir", "domain", "database_url"] {
				let without: Vec<&str> = all.lines().filter(|l| !l.starts_with(key)).collect();
				jail.create_file("without.toml", &without.join("\n"))?;
				assert!(load(Path::new("without.toml")).is_err(), "{} is required", key);
			}
			assert!(load(Path::new("missing.toml")).is_err(), "the file must exist");
			Ok(())
		});
	}
}

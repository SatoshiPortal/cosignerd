// figment::Error is large and these functions run once at startup, so the boxed variant clippy
// wants would only add noise.
#![allow(clippy::result_large_err)]

use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;

use figment::providers::{Env, Format, Serialized, Toml};
use figment::Figment;
use serde::{Deserialize, Serialize};

pub const ENV_PREFIX: &str = "REGISTRYD_";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
	pub listen: SocketAddr,
	/// Postgres connection string, e.g. postgres://snot:secret@localhost/snot_registry
	pub database_url: String,
	/// Accept http and private/loopback addresses for domains. Local testing only.
	pub allow_insecure: bool,
	/// How often the registry checks every cosigner.
	#[serde(with = "duration")]
	pub health_check_interval: Duration,
	/// A cosigner seen failing its checks for this long is removed. Time in which the registry
	/// was stopped, or in which no cosigner passed a check, does not count.
	#[serde(with = "duration")]
	pub max_unhealthy_duration: Duration,
}

impl Default for Config {
	fn default() -> Self {
		Config {
			listen: "127.0.0.1:3541".parse().unwrap(),
			database_url: String::new(),
			allow_insecure: false,
			health_check_interval: Duration::from_secs(60),
			max_unhealthy_duration: Duration::from_secs(7 * 24 * 60 * 60),
		}
	}
}

/// Precedence, lowest to highest: built-in defaults, the TOML file, which must exist, and
/// `REGISTRYD_*` environment variables.
pub fn load(file: &Path) -> Result<Config, figment::Error> {
	let config: Config = Figment::from(Serialized::defaults(Config::default()))
		.merge(Toml::file_exact(file))
		.merge(Env::prefixed(ENV_PREFIX))
		.extract()?;
	if config.database_url.is_empty() {
		return Err(figment::Error::from(
			"database_url is required (config file or REGISTRYD_DATABASE_URL)",
		));
	}
	// The health job sleeps this long between passes. At zero it asks every cosigner again
	// the moment it has asked them all, without end.
	if config.health_check_interval.is_zero() {
		return Err(figment::Error::from("health_check_interval must be more than zero"));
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
			jail.clear_env();
			jail.create_file(
				"r.toml",
				"database_url = \"postgres://x\"\nmax_unhealthy = \"1d\"\n",
			)?;
			let e = load(Path::new("r.toml")).unwrap_err();
			assert!(e.to_string().contains("max_unhealthy"), "{}", e);
			Ok(())
		});
	}

	#[test]
	fn layers_in_order() {
		figment::Jail::expect_with(|jail| {
			jail.create_file(
				"registryd.toml",
				r#"
					database_url = "postgres://file"
					listen = "0.0.0.0:1000"
				"#,
			)?;
			jail.set_env("REGISTRYD_LISTEN", "0.0.0.0:2000");
			jail.set_env("REGISTRYD_ALLOW_INSECURE", "true");
			let c = load(Path::new("registryd.toml"))?;
			assert_eq!(c.database_url, "postgres://file");
			assert_eq!(c.listen.to_string(), "0.0.0.0:2000", "env beats file");
			assert!(c.allow_insecure, "env beats default");
			Ok(())
		});
	}

	#[test]
	fn the_health_job_gets_an_interval_it_can_sleep() {
		figment::Jail::expect_with(|jail| {
			jail.clear_env();
			let with = |jail: &mut figment::Jail, line: &str| {
				jail.create_file(
					"r.toml",
					&format!("database_url = \"postgres://x\"\n{}\n", line),
				)?;
				load(Path::new("r.toml"))
			};
			assert_eq!(
				with(jail, "health_check_interval = \"1s\"")?.health_check_interval.as_secs(),
				1,
			);
			let e = with(jail, "health_check_interval = \"0s\"").unwrap_err();
			assert!(e.to_string().contains("must be more than zero"), "{}", e);
			assert!(with(jail, "health_check_interval = \"often\"").is_err());
			// Never removing a cosigner is a choice an operator can make, however it is spelled.
			let never = with(jail, "max_unhealthy_duration = \"1000000y\"")?.max_unhealthy_duration;
			assert!(never > Duration::from_secs(1_000_000 * 365 * 24 * 60 * 60));
			Ok(())
		});
	}

	#[test]
	fn file_and_database_url_are_required() {
		figment::Jail::expect_with(|jail| {
			jail.clear_env();
			jail.create_file("registryd.toml", "listen = \"0.0.0.0:1000\"\n")?;
			assert!(load(Path::new("registryd.toml")).is_err());
			assert!(load(Path::new("missing.toml")).is_err(), "the file must exist");
			Ok(())
		});
	}
}

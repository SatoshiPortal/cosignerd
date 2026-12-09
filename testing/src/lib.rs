//! Test helpers shared by the snot crates. Dev-dependency only.

use std::path::PathBuf;
use std::process::Command;

/// As in bark's tests: the host of a postgres server the tests use instead of starting their
/// own, on port 5432 with user and password `postgres`.
const TEST_POSTGRES_HOST: &str = "TEST_POSTGRES_HOST";

/// Postgres cuts a longer database name, so two tests could end up with the same database.
const MAX_DATABASE_NAME_BYTES: usize = 63;

/// The database of one test.
///
/// With TEST_POSTGRES_HOST set, a database on that server named after the test binary and the
/// test. One that a run before left is dropped first, so tests can be rerun one after another,
/// and it is kept after the test for a look at what went wrong. Otherwise the server's own
/// database on a throwaway postgres started with initdb/pg_ctl from PATH, stopped and deleted
/// on drop.
pub struct TempPg {
	dir: Option<PathBuf>,
	/// The server's own database, to create others from.
	admin_url: String,
	name: String,
	pub url: String,
}

impl TempPg {
	pub fn start() -> TempPg {
		if let Some(host) = postgres_host() {
			let admin_url = format!("postgres://postgres:postgres@{}:5432/postgres", host);
			let name = test_database_name();
			let url = fresh_database(&admin_url, &name);
			return TempPg { dir: None, admin_url, name, url };
		}
		let dir = std::env::temp_dir().join(format!("snot-test-pg-{}", rand::random::<u32>()));
		let data = dir.join("data");
		std::fs::create_dir_all(&data).unwrap();
		// The server takes anyone who reaches its socket as its superuser, who can run commands
		// as the user the tests run as. The socket is in this directory, and where the
		// temporary directory is shared, as /tmp on Linux, so is the way to it.
		#[cfg(unix)]
		{
			use std::os::unix::fs::PermissionsExt;
			std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
		}
		let ok = Command::new("initdb")
			.args(["-D", data.to_str().unwrap(), "-U", "postgres", "-A", "trust", "--no-sync"])
			.output()
			.expect("initdb on PATH (nix develop provides postgresql)");
		assert!(ok.status.success(), "initdb: {}", String::from_utf8_lossy(&ok.stderr));
		let port = 54000 + (rand::random::<u16>() % 1000);
		let sock = dir.to_str().unwrap().to_owned();
		let ok = Command::new("pg_ctl")
			.args(["-D", data.to_str().unwrap(), "-w", "-l", dir.join("pg.log").to_str().unwrap()])
			.arg("-o")
			.arg(format!("-k {} -p {} -c listen_addresses=''", sock, port))
			.arg("start")
			.output()
			.unwrap();
		assert!(ok.status.success(), "pg_ctl start: {}", String::from_utf8_lossy(&ok.stderr));
		let url = format!("postgres://postgres@/postgres?host={}&port={}", sock, port);
		TempPg { dir: Some(dir), admin_url: url.clone(), name: "postgres".into(), url }
	}

	/// Whether this started the server, so that dropping it stops the server. Not so for a
	/// server TEST_POSTGRES_HOST names.
	pub fn owns_server(&self) -> bool {
		self.dir.is_some()
	}

	/// A second, empty database on the same server, for daemons whose tables would clash.
	pub fn create_database(&self, name: &str) -> String {
		fresh_database(&self.admin_url, &database_name(&format!("{}-{}", self.name, name)))
	}
}

impl Drop for TempPg {
	fn drop(&mut self) {
		if let Some(dir) = &self.dir {
			let _ = Command::new("pg_ctl")
				.args(["-D", dir.join("data").to_str().unwrap(), "-m", "immediate", "stop"])
				.output();
			let _ = std::fs::remove_dir_all(dir);
		}
	}
}

/// A directory of one test's own for its SQLite databases, deleted on drop.
pub struct TempDb {
	dir: PathBuf,
	/// The test's database. Nothing creates it before the code under test opens it.
	pub path: PathBuf,
}

impl TempDb {
	pub fn new() -> TempDb {
		let dir = std::env::temp_dir().join(format!("snot-test-db-{}", rand::random::<u64>()));
		std::fs::create_dir(&dir).unwrap();
		// A database holds what a cosigner signed; the tests' are no one else's to read either.
		#[cfg(unix)]
		{
			use std::os::unix::fs::PermissionsExt;
			std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
		}
		let path = dir.join("test.sqlite");
		TempDb { dir, path }
	}
}

impl Default for TempDb {
	fn default() -> TempDb {
		TempDb::new()
	}
}

impl Drop for TempDb {
	fn drop(&mut self) {
		let _ = std::fs::remove_dir_all(&self.dir);
	}
}

fn postgres_host() -> Option<String> {
	std::env::var(TEST_POSTGRES_HOST).ok().filter(|h| !h.is_empty())
}

/// libtest runs each test on a thread named after it, so tests that run at the same time
/// never share a database.
fn test_database_name() -> String {
	let exe = std::env::current_exe().expect("the path of the test binary");
	let stem = exe.file_stem().and_then(|s| s.to_str()).expect("a test binary name");
	// cargo names a test binary `<target>-<hash>`
	let target = stem.rsplit_once('-').map_or(stem, |(target, _)| target);
	let thread = std::thread::current();
	let test = thread.name().filter(|n| *n != "main")
		.expect("TempPg::start runs on the thread of a test, whose name names the database");
	database_name(&format!("snot-{}-{}", target, test))
}

/// `name` with anything but ASCII letters, digits, `-` and `_` replaced. A name too long for
/// postgres is cut and ends in a hash of the whole name, so cut names stay apart.
fn database_name(name: &str) -> String {
	let clean = name.chars()
		.map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
		.collect::<String>();
	if clean.len() <= MAX_DATABASE_NAME_BYTES {
		return clean;
	}
	// FNV-1a, the same in every build, so a rerun finds the database of the run before.
	let hash = name.bytes()
		.fold(0xcbf29ce484222325u64, |h, b| (h ^ b as u64).wrapping_mul(0x100000001b3));
	format!("{}-{:016x}", &clean[..MAX_DATABASE_NAME_BYTES - 17], hash)
}

/// Drops the database `name` if it is there, creates it empty and gives its url.
fn fresh_database(admin_url: &str, name: &str) -> String {
	let out = Command::new("psql")
		.args([admin_url, "-q", "-v", "ON_ERROR_STOP=1"])
		.args(["-c", &format!("DROP DATABASE IF EXISTS \"{}\"", name)])
		.args(["-c", &format!("CREATE DATABASE \"{}\"", name)])
		.output()
		.expect("psql on PATH (nix develop provides postgresql)");
	assert!(out.status.success(),
		"creating database {}: {}", name, String::from_utf8_lossy(&out.stderr),
	);
	let (base, query) = admin_url.split_once('?').unwrap_or((admin_url, ""));
	let base = base.rsplit_once('/').map(|(b, _)| b).unwrap_or(base);
	if query.is_empty() {
		format!("{}/{}", base, name)
	} else {
		format!("{}/{}?{}", base, name, query)
	}
}

#[cfg(test)]
mod test {
	use super::*;

	#[cfg(unix)]
	#[test]
	fn only_its_user_reaches_a_server_the_tests_started() {
		use std::os::unix::fs::PermissionsExt;
		if postgres_host().is_some() {
			// A server the tests did not start.
			return;
		}
		let pg = TempPg::start();
		let dir = pg.dir.as_ref().unwrap();
		assert_eq!(std::fs::metadata(dir).unwrap().permissions().mode() & 0o777, 0o700);
	}

	#[test]
	fn a_long_name_is_cut_and_kept_apart() {
		assert_eq!(database_name("snot-e2e-tests::a b"), "snot-e2e-tests__a_b");
		let long = format!("snot-e2e-{}", "x".repeat(80));
		let (a, b) = (database_name(&format!("{}a", long)), database_name(&format!("{}b", long)));
		assert_eq!(a.len(), MAX_DATABASE_NAME_BYTES);
		assert_ne!(a, b);
		assert_eq!(a, database_name(&format!("{}a", long)), "the same in every run");
	}

	#[test]
	fn the_directory_goes_with_it() {
		let db = TempDb::new();
		std::fs::write(&db.path, b"x").unwrap();
		let dir = db.dir.clone();
		#[cfg(unix)]
		{
			use std::os::unix::fs::PermissionsExt;
			assert_eq!(std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777, 0o700);
		}
		drop(db);
		assert!(!dir.exists());
	}
}

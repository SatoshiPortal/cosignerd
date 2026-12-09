use std::io::{BufRead, BufReader};
use std::path::Path;
use std::process::{Command, Stdio};

use bitcoin::hex::FromHex;

fn cosignerd(config: &Path) -> Command {
	let mut c = Command::new(env!("CARGO_BIN_EXE_cosignerd"));
	c.arg("-C").arg(config);
	c
}

/// Runs the cosigner until it listens or exits and returns what it logged.
///
/// Not for a fixed time: macOS takes about a second to first start a freshly built binary.
fn start_briefly(config: &Path) -> String {
	let mut child = cosignerd(config)
		.stdout(Stdio::piped())
		.stderr(Stdio::piped())
		.spawn()
		.unwrap();
	let mut stdout = BufReader::new(child.stdout.take().unwrap());
	let mut log = String::new();
	let mut line = String::new();
	while stdout.read_line(&mut line).unwrap() > 0 {
		log.push_str(&line);
		if line.contains("listening on") {
			break;
		}
		line.clear();
	}
	child.kill().unwrap();
	let out = child.wait_with_output().unwrap();
	log.push_str(&String::from_utf8_lossy(&out.stdout));
	log.push_str(&String::from_utf8_lossy(&out.stderr));
	log
}

/// The pubkey the cosigner logged, from "identity pubkey <hex>".
fn logged_pubkey(log: &str) -> String {
	let at = log.find("identity pubkey ").unwrap_or_else(|| panic!("no pubkey in {}", log));
	log[at + "identity pubkey ".len()..].split_whitespace().next().unwrap().to_owned()
}

#[test]
fn first_start_makes_the_key_and_later_ones_use_it() {
	let dir = std::env::temp_dir().join(format!("snot-identity-{}", rand::random::<u32>()));
	std::fs::create_dir_all(&dir).unwrap();
	let data_dir = dir.join("data");
	let config = dir.join("cosignerd.toml");
	let toml = format!(
		"data_dir = {:?}\ndomain = \"Init.Example\"\nlisten = \"127.0.0.1:3593\"\n\
		allow_any_coordinator = true\n",
		data_dir,
	);
	std::fs::write(&config, toml).unwrap();

	let log = start_briefly(&config);
	assert!(log.contains("made a new identity key"), "{}", log);
	assert!(log.contains("listening on 127.0.0.1:3593"), "{}", log);
	let pubkey = logged_pubkey(&log);

	let key = std::fs::read_to_string(data_dir.join("identity.key")).unwrap();
	let key = <[u8; 32]>::from_hex(key.trim()).unwrap();
	let identity = snot_protocol::secp::Keypair::from_secret_bytes(key).unwrap();
	assert_eq!(pubkey, identity.public_key().to_string());
	assert!(data_dir.join("cosignerd.sqlite").exists(), "the database is in the data dir");
	{
		use std::os::unix::fs::PermissionsExt;
		let mode = std::fs::metadata(data_dir.join("identity.key")).unwrap().permissions().mode();
		assert_eq!(mode & 0o777, 0o600);
		let dir_mode = std::fs::metadata(&data_dir).unwrap().permissions().mode();
		assert_eq!(dir_mode & 0o777, 0o700);
	}

	// Another key would be another cosigner.
	let log = start_briefly(&config);
	assert!(!log.contains("made a new identity key"), "{}", log);
	assert_eq!(logged_pubkey(&log), pubkey, "the same cosigner");

	// A key that others can read is not used: whoever has it can attest in our name.
	{
		use std::os::unix::fs::PermissionsExt;
		let key_file = data_dir.join("identity.key");
		for mode in [0o640, 0o604, 0o660] {
			std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(mode)).unwrap();
			let out = cosignerd(&config).output().unwrap();
			assert!(!out.status.success(), "started with a key of mode {:o}", mode);
			let stderr = String::from_utf8_lossy(&out.stderr);
			assert!(stderr.contains("can be read by others"), "{}", stderr);
		}
		std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(0o400)).unwrap();
		let log = start_briefly(&config);
		assert!(log.contains("listening on 127.0.0.1:3593"), "read-only for us is fine: {}", log);
	}

	std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_given_identity_key_file_is_used_and_never_made() {
	let dir = std::env::temp_dir().join(format!("snot-keyfile-{}", rand::random::<u32>()));
	std::fs::create_dir_all(&dir).unwrap();
	let data_dir = dir.join("data");
	let key_file = dir.join("secret.key");
	let config = dir.join("cosignerd.toml");
	let toml = format!(
		"data_dir = {:?}\nidentity_key_file = {:?}\ndomain = \"keyfile.example\"\n\
		listen = \"127.0.0.1:3594\"\nallow_any_coordinator = true\n",
		data_dir, key_file,
	);
	std::fs::write(&config, toml).unwrap();

	let out = cosignerd(&config).output().unwrap();
	assert!(!out.status.success());
	let stderr = String::from_utf8_lossy(&out.stderr);
	assert!(stderr.contains("not found"), "{}", stderr);
	assert!(!key_file.exists(), "a given key is not made up");
	assert!(!data_dir.exists(), "nor one in data_dir");

	let secret = [7u8; 32];
	{
		use std::os::unix::fs::OpenOptionsExt;
		use std::io::Write;
		let mut f = std::fs::OpenOptions::new()
			.write(true).create_new(true).mode(0o600).open(&key_file).unwrap();
		writeln!(f, "{}", bitcoin::hex::DisplayHex::as_hex(&secret[..])).unwrap();
	}
	let identity = snot_protocol::secp::Keypair::from_secret_bytes(secret).unwrap();
	let log = start_briefly(&config);
	assert!(log.contains("listening on 127.0.0.1:3594"), "{}", log);
	assert_eq!(logged_pubkey(&log), identity.public_key().to_string());
	assert!(!data_dir.join("identity.key").exists());
	assert!(data_dir.join("cosignerd.sqlite").exists(), "the database is in data_dir all the same");

	std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_config_file_is_required() {
	let out = Command::new(env!("CARGO_BIN_EXE_cosignerd")).output().unwrap();
	assert!(!out.status.success());
	assert!(String::from_utf8_lossy(&out.stderr).contains("no config file path provided"));

	let out = cosignerd(Path::new("/nonexistent/cosignerd.toml")).output().unwrap();
	assert!(!out.status.success());
	assert!(String::from_utf8_lossy(&out.stderr).contains("error loading config file"));
}

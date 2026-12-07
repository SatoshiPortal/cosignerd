use std::path::Path;
use std::process::{Command, Stdio};

use bitcoin::hex::FromHex;

use snot_testing::TempPg;

fn cosignerd(config: &Path, cmd: &str) -> Command {
	let mut c = Command::new(env!("CARGO_BIN_EXE_cosignerd"));
	c.arg("-C").arg(config).arg(cmd);
	c
}

/// Runs `start` for a moment and returns what it logged.
fn start_briefly(config: &Path) -> String {
	let mut child = cosignerd(config, "start")
		.stdout(Stdio::piped())
		.stderr(Stdio::piped())
		.spawn()
		.unwrap();
	std::thread::sleep(std::time::Duration::from_millis(800));
	child.kill().unwrap();
	let out = child.wait_with_output().unwrap();
	format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr))
}

#[test]
fn create_makes_the_data_dir_and_start_uses_it() {
	let pg = TempPg::start();
	let dir = std::env::temp_dir().join(format!("snot-create-{}", rand::random::<u32>()));
	std::fs::create_dir_all(&dir).unwrap();
	let data_dir = dir.join("data");
	let config = dir.join("cosignerd.toml");
	let toml = format!(
		"data_dir = {:?}\ndomain = \"Init.Example\"\nlisten = \"127.0.0.1:3593\"\n\
		database_url = {:?}\nallow_any_coordinator = true\n",
		data_dir, pg.url,
	);
	std::fs::write(&config, toml).unwrap();

	let out = cosignerd(&config, "create").output().unwrap();
	assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
	let stdout = String::from_utf8_lossy(&out.stdout);
	assert!(stdout.contains("identity pubkey"), "{}", stdout);

	let key = std::fs::read_to_string(data_dir.join("identity.key")).unwrap();
	let key = <[u8; 32]>::from_hex(key.trim()).unwrap();
	let identity = snot_protocol::secp::Keypair::from_secret_bytes(key).unwrap();
	let well_known = std::fs::read_to_string(data_dir.join(".well-known").join("snot")).unwrap();
	let well_known: serde_json::Value = serde_json::from_str(&well_known).unwrap();
	assert_eq!(well_known["cosigner_pubkey"], identity.public_key().to_string());
	assert_eq!(well_known["domain"], "init.example", "normalised, as the registry will ask for it");
	{
		use std::os::unix::fs::PermissionsExt;
		let mode = std::fs::metadata(data_dir.join("identity.key")).unwrap().permissions().mode();
		assert_eq!(mode & 0o777, 0o600);
		let dir_mode = std::fs::metadata(&data_dir).unwrap().permissions().mode();
		assert_eq!(dir_mode & 0o777, 0o700);
	}

	// Another key would be another cosigner.
	let out = cosignerd(&config, "create").output().unwrap();
	assert!(!out.status.success());
	assert!(String::from_utf8_lossy(&out.stderr).contains("already created"));

	let log = start_briefly(&config);
	assert!(log.contains("listening on 127.0.0.1:3593"), "{}", log);

	// A key that others can read is not used: whoever has it can attest in our name.
	{
		use std::os::unix::fs::PermissionsExt;
		let key_file = data_dir.join("identity.key");
		for mode in [0o640, 0o604, 0o660] {
			std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(mode)).unwrap();
			let out = cosignerd(&config, "start").output().unwrap();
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
fn a_config_file_is_required() {
	let out = Command::new(env!("CARGO_BIN_EXE_cosignerd")).arg("start").output().unwrap();
	assert!(!out.status.success());
	assert!(String::from_utf8_lossy(&out.stderr).contains("no config file path provided"));

	let out = cosignerd(Path::new("/nonexistent/cosignerd.toml"), "start").output().unwrap();
	assert!(!out.status.success());
	assert!(String::from_utf8_lossy(&out.stderr).contains("error loading config file"));
}

#[test]
fn start_without_an_identity_key_refuses_and_writes_nothing() {
	let dir = std::env::temp_dir().join(format!("snot-nokey-{}", rand::random::<u32>()));
	std::fs::create_dir_all(&dir).unwrap();
	let config = dir.join("cosignerd.toml");
	let toml = format!(
		"data_dir = {:?}\ndomain = \"nokey.example\"\ndatabase_url = \"postgres://unused\"\n\
		allow_any_coordinator = true\n",
		dir,
	);
	std::fs::write(&config, toml).unwrap();

	let out = cosignerd(&config, "start").output().unwrap();
	assert!(!out.status.success());
	let stderr = String::from_utf8_lossy(&out.stderr);
	assert!(stderr.contains("not found") && stderr.contains("create"), "{}", stderr);
	assert!(!dir.join("identity.key").exists(), "no key is made up");

	std::fs::remove_dir_all(&dir).unwrap();
}

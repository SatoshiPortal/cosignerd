use std::future::IntoFuture;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{bail, Context};
use bitcoin::hex::{DisplayHex, FromHex};
use clap::Parser;
use tracing_subscriber::filter::{EnvFilter, LevelFilter};

use snot_cosignerd::config::{self, Config};
use snot_cosignerd::store::Store;
use snot_protocol::secp::Keypair;

#[derive(Parser)]
#[command(name = "cosignerd", author = "Team Second <hello@second.tech>", version, about)]
struct Cli {
	/// Path to the configuration file
	#[arg(short = 'C', long)]
	config: Option<PathBuf>,
}

fn load_identity(path: &Path) -> anyhow::Result<Keypair> {
	// Whoever reads this file can attest any output key in this cosigner's name. A first run
	// makes it 0600; if it is wider now, someone changed it or copied it carelessly.
	let mode = std::fs::metadata(path).context("reading identity key")?.permissions().mode();
	if mode & 0o077 != 0 {
		bail!(
			"identity key {} has mode {:03o} and can be read by others; chmod 600 it",
			path.display(),
			mode & 0o777,
		);
	}
	let hex = std::fs::read_to_string(path).context("reading identity key")?;
	let bytes = <[u8; 32]>::from_hex(hex.trim()).context("identity key is not 32 bytes of hex")?;
	Keypair::from_secret_bytes(bytes).context("invalid identity key")
}

/// Reads the identity key, or with `may_make` makes one where there is none.
///
/// A new key is a new cosigner that the registry and every client trusting the old one do not
/// know, so it is logged loudly.
fn load_or_make_identity(path: &Path, may_make: bool) -> anyhow::Result<Keypair> {
	if path.exists() {
		return load_identity(path);
	}
	if !may_make {
		bail!("identity key {} not found", path.display());
	}
	if let Some(dir) = path.parent() {
		make_private_dir(dir)?;
	}
	let identity = write_identity(path, rand::random())?;
	tracing::warn!(
		"made a new identity key {}, pubkey {}: this is a new cosigner, register it",
		path.display(), identity.public_key(),
	);
	Ok(identity)
}

/// Makes `dir`, readable only by us, unless it exists.
fn make_private_dir(dir: &Path) -> anyhow::Result<()> {
	if dir.as_os_str().is_empty() || dir.exists() {
		return Ok(());
	}
	std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
	std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
	Ok(())
}

fn write_identity(path: &Path, bytes: [u8; 32]) -> anyhow::Result<Keypair> {
	let kp = Keypair::from_secret_bytes(bytes).context("invalid secret key")?;
	use std::io::Write;
	use std::os::unix::fs::OpenOptionsExt;
	let mut f = std::fs::OpenOptions::new()
		.write(true)
		.create_new(true)
		.mode(0o600)
		.open(path)
		.with_context(|| format!("creating identity key file {}", path.display()))?;
	writeln!(f, "{}", bytes.as_hex())?;
	Ok(kp)
}

async fn start(cfg: Config) -> anyhow::Result<()> {
	let (key_path, may_make) = cfg.identity_key_path();
	let identity = load_or_make_identity(&key_path, may_make)?;
	// The database is in data_dir even when the identity key is not.
	make_private_dir(&cfg.data_dir)?;
	let store = Store::connect(
		&cfg.database(), identity, cfg.domain.clone(), cfg.limits(), cfg.coordinators(),
	).await?;
	let store = Arc::new(store);
	tracing::info!("identity pubkey {}", store.identity_pubkey());
	match cfg.coordinators.as_slice() {
		[] => tracing::info!("open to any coordinator key"),
		list => tracing::info!(
			"coordinators allowed: {:?}",
			list.iter().map(|c| c.to_string()).collect::<Vec<_>>()
		),
	}

	let sweeper = tokio::spawn({
		let store = store.clone();
		async move {
			let mut tick = tokio::time::interval(Duration::from_secs(10));
			loop {
				tick.tick().await;
				store.expire(Instant::now()).await;
			}
		}
	});

	let listener = tokio::net::TcpListener::bind(cfg.listen).await?;
	tracing::info!("listening on {}", cfg.listen);
	let serve = axum::serve(listener, snot_cosignerd::api::router(store))
		.with_graceful_shutdown(shutdown_signal());
	tokio::select! {
		served = serve.into_future() => Ok(served?),
		// The sweeper never returns. It deletes the keys of sessions nobody came back for
		// and makes room for new ones; a cosigner that goes on without it keeps those keys
		// and fills up. Better to stop, which deletes them all, and be restarted.
		stopped = sweeper => match stopped {
			Err(e) => Err(e).context("the session sweeper stopped"),
			Ok(()) => bail!("the session sweeper stopped"),
		},
	}
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
	tracing_subscriber::fmt()
		.with_env_filter(
			EnvFilter::builder().with_default_directive(LevelFilter::INFO.into()).from_env_lossy(),
		)
		.with_ansi(std::io::IsTerminal::is_terminal(&std::io::stdout()))
		.init();
	let cli = Cli::parse();
	let path = cli.config.context("no config file path provided")?;
	let cfg = config::load(&path).context("error loading config file")?;
	start(cfg).await
}

async fn shutdown_signal() {
	let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
		.expect("installing SIGTERM handler");
	tokio::select! {
		_ = tokio::signal::ctrl_c() => {},
		_ = term.recv() => {},
	}
	tracing::info!("shutting down");
}

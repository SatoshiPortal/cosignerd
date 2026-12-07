use std::future::IntoFuture;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{bail, Context};
use bitcoin::hex::{DisplayHex, FromHex};
use clap::{Parser, Subcommand};
use tracing_subscriber::filter::{EnvFilter, LevelFilter};

use snot_cosignerd::config::{self, Config};
use snot_cosignerd::store::Store;
use snot_protocol::protocol::Info;
use snot_protocol::secp::Keypair;

const IDENTITY_KEY_FILE: &str = "identity.key";

#[derive(Parser)]
#[command(name = "cosignerd", author = "Team Second <hello@second.tech>", version, about)]
struct Cli {
	/// Path to the configuration file
	#[arg(global = true, short = 'C', long)]
	config: Option<PathBuf>,

	#[command(subcommand)]
	command: Command,
}

#[derive(Subcommand)]
enum Command {
	/// Create the identity key, the well-known file and the database
	Create,
	/// Start the cosigner
	Start,
}

fn load_identity(path: &Path) -> anyhow::Result<Keypair> {
	// Whoever reads this file can attest any output key in this cosigner's name. create writes
	// it 0600; if it is wider now, someone changed it or copied it carelessly.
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

async fn create(cfg: Config) -> anyhow::Result<()> {
	let key_path = cfg.data_dir.join(IDENTITY_KEY_FILE);
	if key_path.exists() {
		bail!("found {}, the cosigner was already created", key_path.display());
	}
	std::fs::create_dir_all(&cfg.data_dir)
		.with_context(|| format!("creating {}", cfg.data_dir.display()))?;
	std::fs::set_permissions(&cfg.data_dir, std::fs::Permissions::from_mode(0o700))?;

	let secret = rand::random();
	let identity = Keypair::from_secret_bytes(secret).context("invalid secret key")?;
	let store = Store::connect(
		&cfg.database_url, identity, cfg.domain.clone(), cfg.limits(), cfg.coordinators(),
	).await.context("connecting to the database")?;
	write_identity(&key_path, secret)?;

	let well_known_dir = cfg.data_dir.join(".well-known");
	std::fs::create_dir_all(&well_known_dir)?;
	let well_known = well_known_dir.join("snot");
	let info = Info { domain: cfg.domain.clone(), cosigner_pubkey: store.identity_pubkey() };
	let body = serde_json::to_string_pretty(&info)?;
	std::fs::write(&well_known, format!("{}\n", body))
		.with_context(|| format!("writing {}", well_known.display()))?;

	tracing::info!("identity pubkey {}", store.identity_pubkey());
	tracing::info!("serve {} at https://{}/.well-known/snot", well_known.display(), cfg.domain);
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
	let key_path = cfg.data_dir.join(IDENTITY_KEY_FILE);
	// Only create makes a key. A new key is a new cosigner: the registry and every client
	// trusting the old one would not know it, so a missing file is an error here.
	if !key_path.exists() {
		bail!("identity key {} not found; run `cosignerd create` first", key_path.display());
	}
	let identity = load_identity(&key_path)?;
	let store = Store::connect(
		&cfg.database_url, identity, cfg.domain.clone(), cfg.limits(), cfg.coordinators(),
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
	match cli.command {
		Command::Create => create(cfg).await,
		Command::Start => start(cfg).await,
	}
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

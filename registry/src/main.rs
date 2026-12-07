use std::future::IntoFuture;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::Context;
use clap::{Parser, Subcommand};
use tracing_subscriber::filter::{EnvFilter, LevelFilter};

use snot_registry::api::{router, Registry};
use snot_registry::config::{self, Config};
use snot_registry::db::Db;
use snot_registry::verify::Verifier;

#[derive(Parser)]
#[command(name = "registryd", author = "Team Second <hello@second.tech>", version, about)]
struct Cli {
	/// Path to the configuration file
	#[arg(global = true, short = 'C', long)]
	config: Option<PathBuf>,

	#[command(subcommand)]
	command: Command,
}

#[derive(Subcommand)]
enum Command {
	/// Create the database
	Create,
	/// Start the registry
	Start,
}

async fn create(cfg: Config) -> anyhow::Result<()> {
	Db::connect(&cfg.database_url).await.context("connecting to the database")?;
	tracing::info!("database ready");
	Ok(())
}

async fn start(cfg: Config) -> anyhow::Result<()> {
	if cfg.allow_insecure {
		tracing::warn!("allow_insecure: accepting http and private addresses");
	}
	let db = Db::connect(&cfg.database_url).await?;
	let reg = Arc::new(Registry { db, verifier: Verifier::new(cfg.allow_insecure) });
	let health = tokio::spawn(snot_registry::health::run(
		reg.clone(),
		cfg.health_check_interval,
		cfg.max_unhealthy_duration,
	));
	let listener = tokio::net::TcpListener::bind(cfg.listen).await?;
	tracing::info!("listening on {}", cfg.listen);
	let serve = axum::serve(listener, router(reg)).with_graceful_shutdown(shutdown_signal());
	tokio::select! {
		served = serve.into_future() => Ok(served?),
		// The job never returns. A registry that goes on without it lists every cosigner
		// with the health it last had, for good; better to stop and be restarted.
		stopped = health => match stopped {
			Err(e) => Err(e).context("the health job stopped"),
			Ok(()) => anyhow::bail!("the health job stopped"),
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

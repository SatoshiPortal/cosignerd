use std::path::{Path, PathBuf};
use std::time::Duration;

use diesel::connection::SimpleConnection;
use diesel::prelude::*;
use diesel::r2d2::{ConnectionManager, CustomizeConnection, Pool};
use diesel_migrations::{embed_migrations, EmbeddedMigrations, MigrationHarness};

use snot_protocol::attestation::SnotOutputKeyAttestation;
use snot_protocol::secp::PublicKey;

use crate::schema::attestations;

const MIGRATIONS: EmbeddedMigrations = embed_migrations!("migrations");

/// How long a request waits for a connection. The pool's own default is 30 seconds, which a
/// status request would hang for while every connection is stuck.
const CONNECTION_TIMEOUT: Duration = Duration::from_secs(5);

/// How long a write waits for another connection's write to finish before it fails.
const BUSY_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, thiserror::Error)]
pub enum DbError {
	#[error("pool: {0}")]
	Pool(#[from] diesel::r2d2::PoolError),
	#[error("query: {0}")]
	Query(#[from] diesel::result::Error),
	#[error("migration: {0}")]
	Migration(Box<dyn std::error::Error + Send + Sync>),
	#[error("database path {0} is not UTF-8")]
	Path(PathBuf),
	#[error("json: {0}")]
	Json(#[from] serde_json::Error),
}

#[derive(Insertable)]
#[diesel(table_name = attestations)]
struct NewRow {
	session_pubkey: String,
	payload: String,
}

/// Every connection waits for another connection's write rather than failing at once.
#[derive(Debug)]
struct BusyTimeout;

impl CustomizeConnection<SqliteConnection, diesel::r2d2::Error> for BusyTimeout {
	fn on_acquire(&self, conn: &mut SqliteConnection) -> Result<(), diesel::r2d2::Error> {
		conn.batch_execute(&format!("PRAGMA busy_timeout = {}", BUSY_TIMEOUT.as_millis()))
			.map_err(diesel::r2d2::Error::QueryError)
	}
}

#[derive(Clone)]
pub struct Db {
	pool: Pool<ConnectionManager<SqliteConnection>>,
}

impl Db {
	/// Opens the SQLite database at `path`, creating it if it is not there, and brings its
	/// tables up to date.
	pub async fn connect(path: &Path) -> Result<Db, DbError> {
		let url = path.to_str().ok_or_else(|| DbError::Path(path.to_owned()))?.to_owned();
		tokio::task::spawn_blocking(move || {
			let pool = Pool::builder()
				.connection_timeout(CONNECTION_TIMEOUT)
				.connection_customizer(Box::new(BusyTimeout))
				.build(ConnectionManager::new(url))?;
			let mut conn = pool.get()?;
			// Readers do not wait for a writer, nor a writer for readers. The file keeps it.
			conn.batch_execute("PRAGMA journal_mode = WAL")?;
			for m in conn.run_pending_migrations(MIGRATIONS).map_err(DbError::Migration)? {
				tracing::info!("applied migration {}", m);
			}
			Ok(Db { pool })
		}).await.expect("opening the database does not panic")
	}

	/// Runs `f` on a pooled connection, off the async threads. A caller that stops waiting
	/// leaves `f` to finish on its own.
	async fn run<R: Send + 'static>(
		&self,
		f: impl FnOnce(&mut SqliteConnection) -> Result<R, DbError> + Send + 'static,
	) -> Result<R, DbError> {
		let pool = self.pool.clone();
		tokio::task::spawn_blocking(move || f(&mut *pool.get()?))
			.await
			.expect("a query does not panic")
	}

	/// Idempotent: a second insert for the same key is a no-op.
	pub async fn insert(
		&self,
		session: &PublicKey,
		att: &[SnotOutputKeyAttestation],
	) -> Result<(), DbError> {
		let row = NewRow {
			session_pubkey: session.to_string(),
			payload: serde_json::to_string(att)?,
		};
		self.run(move |conn| {
			diesel::insert_into(attestations::table)
				.values(&row)
				.on_conflict_do_nothing()
				.execute(conn)?;
			Ok(())
		}).await
	}

	pub async fn get(
		&self,
		pk: &PublicKey,
	) -> Result<Option<Vec<SnotOutputKeyAttestation>>, DbError> {
		use attestations::dsl;
		let pk = pk.to_string();
		let json: Option<String> = self.run(move |conn| {
			Ok(dsl::attestations
				.filter(dsl::session_pubkey.eq(pk))
				.select(dsl::payload)
				.first(conn)
				.optional()?)
		}).await?;
		Ok(json.as_deref().map(serde_json::from_str).transpose()?)
	}
}

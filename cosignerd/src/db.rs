use std::time::Duration;

use diesel::prelude::*;
use diesel_async::pooled_connection::bb8::Pool;
use diesel_async::pooled_connection::AsyncDieselConnectionManager;
use diesel_async::{AsyncPgConnection, RunQueryDsl};

use snot_protocol::attestation::SnotOutputKeyAttestation;
use snot_protocol::secp::PublicKey;

use crate::schema::attestations;

refinery::embed_migrations!("migrations");

/// How long a request waits for a connection. The pool's own default is 30 seconds, which a
/// status request would hang for while the database is down.
const CONNECTION_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, thiserror::Error)]
pub enum DbError {
	#[error("pool: {0}")]
	Pool(#[from] diesel_async::pooled_connection::PoolError),
	#[error("pool: {0}")]
	Checkout(#[from] diesel_async::pooled_connection::bb8::RunError),
	#[error("query: {0}")]
	Query(#[from] diesel::result::Error),
	#[error("migration: {0}")]
	Migration(#[from] refinery::Error),
	#[error("connecting for migration: {0}")]
	Connect(#[from] tokio_postgres::Error),
	#[error("json: {0}")]
	Json(#[from] serde_json::Error),
}

#[derive(Insertable)]
#[diesel(table_name = attestations)]
struct NewRow {
	session_pubkey: String,
	payload: serde_json::Value,
}

#[derive(Clone)]
pub struct Db {
	pool: Pool<AsyncPgConnection>,
}

impl Db {
	pub async fn connect(database_url: &str) -> Result<Db, DbError> {
		let (mut client, connection) =
			tokio_postgres::connect(database_url, tokio_postgres::NoTls).await?;
		let driver = tokio::spawn(connection);
		let report = migrations::runner()
			.set_migration_table_name("snot_cosignerd_migrations")
			.run_async(&mut client)
			.await?;
		for m in report.applied_migrations() {
			tracing::info!("applied migration {}", m);
		}
		drop(client);
		driver.abort();
		let manager = AsyncDieselConnectionManager::<AsyncPgConnection>::new(database_url);
		let pool = Pool::builder().connection_timeout(CONNECTION_TIMEOUT).build(manager).await?;
		Ok(Db { pool })
	}

	/// Idempotent: a second insert for the same key is a no-op.
	pub async fn insert(
		&self,
		session: &PublicKey,
		att: &[SnotOutputKeyAttestation],
	) -> Result<(), DbError> {
		let row = NewRow {
			session_pubkey: session.to_string(),
			payload: serde_json::to_value(att)?,
		};
		diesel::insert_into(attestations::table)
			.values(&row)
			.on_conflict_do_nothing()
			.execute(&mut self.pool.get().await?)
			.await?;
		Ok(())
	}

	pub async fn get(
		&self,
		pk: &PublicKey,
	) -> Result<Option<Vec<SnotOutputKeyAttestation>>, DbError> {
		use attestations::dsl;
		let json: Option<serde_json::Value> = dsl::attestations
			.filter(dsl::session_pubkey.eq(pk.to_string()))
			.select(dsl::payload)
			.first(&mut self.pool.get().await?)
			.await
			.optional()?;
		Ok(json.map(serde_json::from_value).transpose()?)
	}
}

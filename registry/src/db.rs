use std::time::Duration;

use base64::Engine;
use chrono::{DateTime, Utc};
use diesel::prelude::*;
use diesel::sql_types::{Nullable, Timestamptz};
use diesel::upsert::excluded;
use diesel_async::pooled_connection::bb8::{Pool, PooledConnection};
use diesel_async::pooled_connection::AsyncDieselConnectionManager;
use diesel_async::{AsyncPgConnection, RunQueryDsl};

use snot_protocol::secp::PublicKey;

use crate::schema::cosigners;
use crate::{Cosigner, CosignerPage, CosignerQuery};

refinery::embed_migrations!("migrations");

diesel::define_sql_function! {
	/// The earlier of two dates.
	fn least(a: Nullable<Timestamptz>, b: Nullable<Timestamptz>) -> Nullable<Timestamptz>;
}

/// How long a request waits for a connection. The pool's own default is 30 seconds, which
/// every request would hang for while the database is down.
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
	#[error("stored pubkey {0} does not parse")]
	Corrupt(String),
	#[error("invalid cursor")]
	Cursor,
}

#[derive(Queryable, Selectable, Insertable, Debug)]
#[diesel(table_name = cosigners)]
#[diesel(check_for_backend(diesel::pg::Pg))]
struct Row {
	pubkey: String,
	domain: String,
	registered_at: DateTime<Utc>,
	updated_at: DateTime<Utc>,
	healthy: Option<bool>,
	checked_at: Option<DateTime<Utc>>,
	healthy_at: DateTime<Utc>,
	unhealthy_since: Option<DateTime<Utc>>,
}

impl TryFrom<Row> for Cosigner {
	type Error = DbError;
	fn try_from(r: Row) -> Result<Cosigner, DbError> {
		Ok(Cosigner {
			pubkey: r.pubkey.parse().map_err(|_| DbError::Corrupt(r.pubkey.clone()))?,
			domain: r.domain,
			registered_at: r.registered_at,
			updated_at: r.updated_at,
			healthy: r.healthy,
			checked_at: r.checked_at,
		})
	}
}

#[derive(Clone)]
pub struct Db {
	pool: Pool<AsyncPgConnection>,
}

pub struct NewCosigner {
	pub pubkey: snot_protocol::secp::PublicKey,
	pub domain: String,
}

impl Db {
	pub async fn connect(database_url: &str) -> Result<Db, DbError> {
		let (mut client, connection) =
			tokio_postgres::connect(database_url, tokio_postgres::NoTls).await?;
		let driver = tokio::spawn(connection);
		let report = migrations::runner()
			.set_migration_table_name("snot_registry_migrations")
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

	async fn conn(&self) -> Result<PooledConnection<'_, AsyncPgConnection>, DbError> {
		Ok(self.pool.get().await?)
	}

	pub async fn upsert(&self, c: &NewCosigner) -> Result<Cosigner, DbError> {
		use cosigners::dsl;
		let now = Utc::now();
		let row = Row {
			pubkey: c.pubkey.to_string(),
			domain: c.domain.clone(),
			// Registration just fetched the well-known file and matched the key: that is a
			// health check.
			registered_at: now,
			updated_at: now,
			healthy: Some(true),
			checked_at: Some(now),
			healthy_at: now,
			unhealthy_since: None,
		};
		let stored: Row = diesel::insert_into(dsl::cosigners)
			.values(&row)
			.on_conflict(dsl::pubkey)
			.do_update()
			.set((
				dsl::domain.eq(excluded(dsl::domain)),
				dsl::updated_at.eq(excluded(dsl::updated_at)),
				dsl::healthy.eq(excluded(dsl::healthy)),
				dsl::checked_at.eq(excluded(dsl::checked_at)),
				dsl::healthy_at.eq(excluded(dsl::healthy_at)),
				dsl::unhealthy_since.eq(excluded(dsl::unhealthy_since)),
			))
			.returning(Row::as_returning())
			.get_result(&mut self.conn().await?)
			.await?;
		stored.try_into()
	}

	pub async fn query(&self, q: &CosignerQuery) -> Result<CosignerPage, DbError> {
		use cosigners::dsl;
		let limit = q.limit.unwrap_or(DEFAULT_LIMIT).clamp(1, MAX_LIMIT);
		let mut query = dsl::cosigners.into_boxed();
		if let Some(d) = &q.domain {
			query = query.filter(dsl::domain.eq(d));
		}
		if let Some(p) = &q.pubkey {
			query = query.filter(dsl::pubkey.eq(p.to_string()));
		}
		if let Some((d, p)) = q.cursor.as_deref().map(decode_cursor).transpose()? {
			query = query.filter(
				dsl::domain.gt(d.clone()).or(dsl::domain.eq(d).and(dsl::pubkey.gt(p))),
			);
		}
		let mut rows: Vec<Row> = query
			.order((dsl::domain.asc(), dsl::pubkey.asc()))
			.limit(limit + 1)
			.select(Row::as_select())
			.load(&mut self.conn().await?)
			.await?;
		let next_cursor = if rows.len() as i64 > limit {
			rows.truncate(limit as usize);
			rows.last().map(|r| encode_cursor(&r.domain, &r.pubkey))
		} else {
			None
		};
		let cosigners = rows.into_iter().map(Cosigner::try_from).collect::<Result<_, _>>()?;
		Ok(CosignerPage { cosigners, next_cursor })
	}
}

const DEFAULT_LIMIT: i64 = 100;
const MAX_LIMIT: i64 = 1000;

// The cursor is the sort key of the last row returned: "domain\npubkey", base64url.
fn encode_cursor(domain: &str, pubkey: &str) -> String {
	base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(format!("{}\n{}", domain, pubkey))
}

fn decode_cursor(cursor: &str) -> Result<(String, String), DbError> {
	let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(cursor)
		.map_err(|_| DbError::Cursor)?;
	let s = String::from_utf8(bytes).map_err(|_| DbError::Cursor)?;
	let (d, p) = s.split_once('\n').ok_or(DbError::Cursor)?;
	// A cursor of ours is the key of a row, a domain and a public key as they are stored.
	// Anything else is refused here: it would go into the query as it is, and a NUL byte in it
	// is an error from the database, which the caller would see as a failure of the registry.
	let domain = snot_protocol::domain::normalize(d).is_ok_and(|stored| stored == d);
	let pubkey = p.parse::<PublicKey>().is_ok_and(|stored| stored.to_string() == p);
	if !domain || !pubkey {
		return Err(DbError::Cursor);
	}
	Ok((d.to_owned(), p.to_owned()))
}

impl Db {
	/// Every cosigner, for the health job. Pages through the table.
	pub async fn all(&self) -> Result<Vec<Cosigner>, DbError> {
		let mut out = Vec::new();
		let mut q = CosignerQuery { limit: Some(MAX_LIMIT), ..Default::default() };
		loop {
			let page = self.query(&q).await?;
			out.extend(page.cosigners);
			match page.next_cursor {
				Some(c) => q.cursor = Some(c),
				None => return Ok(out),
			}
		}
	}

	pub async fn mark_healthy(
		&self,
		pubkey: &snot_protocol::secp::PublicKey,
	) -> Result<(), DbError> {
		use cosigners::dsl;
		let now = Utc::now();
		diesel::update(dsl::cosigners.filter(dsl::pubkey.eq(pubkey.to_string())))
			.set((
				dsl::healthy.eq(Some(true)),
				dsl::checked_at.eq(Some(now)),
				dsl::healthy_at.eq(now),
				dsl::unhealthy_since.eq(None::<DateTime<Utc>>),
			))
			.execute(&mut self.conn().await?)
			.await?;
		Ok(())
	}

	pub async fn mark_unhealthy(
		&self,
		pubkey: &snot_protocol::secp::PublicKey,
	) -> Result<(), DbError> {
		use cosigners::dsl;
		diesel::update(dsl::cosigners.filter(dsl::pubkey.eq(pubkey.to_string())))
			.set((dsl::healthy.eq(Some(false)), dsl::checked_at.eq(Some(Utc::now()))))
			.execute(&mut self.conn().await?)
			.await?;
		Ok(())
	}

	/// The last check a cosigner passed, a registration being one: the last time this registry
	/// is known to have reached any. `None` without cosigners.
	pub async fn last_passing_check(&self) -> Result<Option<DateTime<Utc>>, DbError> {
		use cosigners::dsl;
		Ok(dsl::cosigners
			.select(diesel::dsl::max(dsl::healthy_at))
			.get_result(&mut self.conn().await?)
			.await?)
	}

	/// Every cosigner that fails and was not failing before is failing since `since`.
	pub async fn start_unhealthy(&self, since: DateTime<Utc>) -> Result<(), DbError> {
		use cosigners::dsl;
		let failing = dsl::healthy.eq(false).and(dsl::unhealthy_since.is_null());
		diesel::update(dsl::cosigners.filter(failing))
			.set(dsl::unhealthy_since.eq(Some(since)))
			.execute(&mut self.conn().await?)
			.await?;
		Ok(())
	}

	/// Takes `unseen` off the time every failing cosigner has been failing for, for a time in
	/// which the registry could not tell. Nobody is failing since later than `now`.
	pub async fn forgive(
		&self,
		unseen: chrono::Duration,
		now: DateTime<Utc>,
	) -> Result<(), DbError> {
		use cosigners::dsl;
		diesel::update(dsl::cosigners.filter(dsl::unhealthy_since.is_not_null()))
			.set(dsl::unhealthy_since.eq(least(dsl::unhealthy_since + unseen, now)))
			.execute(&mut self.conn().await?)
			.await?;
		Ok(())
	}

	/// Deletes every cosigner that is failing since before `cutoff`, returning their pubkeys
	/// and domains.
	pub async fn prune_unhealthy(
		&self,
		cutoff: DateTime<Utc>,
	) -> Result<Vec<(String, String)>, DbError> {
		use cosigners::dsl;
		Ok(diesel::delete(dsl::cosigners.filter(dsl::unhealthy_since.lt(cutoff)))
			.returning((dsl::pubkey, dsl::domain))
			.get_results(&mut self.conn().await?)
			.await?)
	}
}

#[cfg(test)]
mod test {
	use super::*;

	#[test]
	fn a_cursor_is_the_key_of_a_row() {
		let pubkey = "02bbaeff9dc50394a21886a2cf2018fce2e3a215032ba4f0ff9bb7b37c52614605";
		for domain in ["cosigner.example.org", "a.example:8443", "127.0.0.1:3600"] {
			let cursor = encode_cursor(domain, pubkey);
			assert_eq!(decode_cursor(&cursor).unwrap(), (domain.to_owned(), pubkey.to_owned()));
		}

		let encode = |s: &str| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(s);
		for bad in [
			String::new(),
			"not-base64!".into(),
			encode("no line break"),
			encode(&format!("a.example\n{}\0", pubkey)),
			encode(&format!("a.exa\0mple\n{}", pubkey)),
			encode(&format!("A.Example\n{}", pubkey)),
			encode(&format!("a.example/x\n{}", pubkey)),
			encode(&format!("a.example\n{}", pubkey.to_uppercase())),
			encode(&format!("a.example\n{}", &pubkey[..64])),
			encode(&format!("a.example\n{}\n", pubkey)),
			encode("a.example\n"),
			encode("\n"),
			base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0xff, 0xfe, b'\n', 0xff]),
		] {
			assert!(matches!(decode_cursor(&bad), Err(DbError::Cursor)), "{:?}", bad);
		}
	}
}

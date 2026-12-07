use std::sync::Arc;
use std::time::Duration;

use futures_util::stream::{self, StreamExt};

use crate::api::Registry;

const PARALLEL: usize = 8;

/// One pass: check every cosigner and record the result.
pub async fn check_all(reg: &Registry) -> Result<(usize, usize), crate::db::DbError> {
	let cosigners = reg.db.all().await?;
	let total = cosigners.len();
	let results: Vec<bool> = stream::iter(cosigners)
		.map(|c| async move {
			let ok = reg.verifier.healthy(&c.domain, &c.pubkey).await;
			if let Err(e) = reg.db.mark_health(&c.pubkey, ok).await {
				tracing::error!(pubkey = %c.pubkey, "recording health: {}", e);
			}
			ok
		})
		.buffer_unordered(PARALLEL)
		.collect()
		.await;
	let healthy = results.iter().filter(|ok| **ok).count();
	tracing::info!(total, healthy, "health check done");
	Ok((total, healthy))
}

/// One pass right away, so a restart refreshes every status, then one every `every`.
pub async fn run(reg: Arc<Registry>, every: Duration) {
	loop {
		if let Err(e) = check_all(&reg).await {
			tracing::error!("health check: {}", e);
		}
		tokio::time::sleep(every).await;
	}
}

use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use futures_util::stream::{self, StreamExt};

use crate::api::Registry;

const PARALLEL: usize = 8;

/// One pass: check every cosigner and record the result, then delete the cosigners that
/// have not passed a check for `max_unhealthy` before this pass.
pub async fn check_all(
	reg: &Registry,
	max_unhealthy: Duration,
) -> Result<(usize, usize), crate::db::DbError> {
	let started = Utc::now();
	let cosigners = reg.db.all().await?;
	let total = cosigners.len();
	let results: Vec<bool> = stream::iter(cosigners)
		.map(|c| async move {
			let verified = reg.verifier.healthy(&c.domain, &c.pubkey).await;
			let recorded = match &verified {
				Some(_) => reg.db.mark_healthy(&c.pubkey).await,
				None => reg.db.mark_unhealthy(&c.pubkey).await,
			};
			if let Err(e) = recorded {
				tracing::error!(pubkey = %c.pubkey, "recording health: {}", e);
			}
			verified.is_some()
		})
		.buffer_unordered(PARALLEL)
		.collect()
		.await;
	let healthy = results.iter().filter(|ok| **ok).count();
	tracing::info!(total, healthy, "health check done");

	// No cutoff when `max_unhealthy` reaches back further than there are dates: nothing has
	// been unhealthy for that long. Subtracting with `-` panics there, which ended the job.
	if let Some(cutoff) = cutoff(started, max_unhealthy) {
		for (pubkey, domain) in reg.db.prune_unhealthy(cutoff).await? {
			tracing::info!(%pubkey, %domain,
				"removed, unhealthy for longer than {}s", max_unhealthy.as_secs(),
			);
		}
	}
	Ok((total, healthy))
}

fn cutoff(started: DateTime<Utc>, max_unhealthy: Duration) -> Option<DateTime<Utc>> {
	started.checked_sub_signed(chrono::Duration::from_std(max_unhealthy).ok()?)
}

/// One pass right away, so a restart refreshes every status, then one every `every`.
pub async fn run(reg: Arc<Registry>, every: Duration, max_unhealthy: Duration) {
	loop {
		if let Err(e) = check_all(&reg, max_unhealthy).await {
			tracing::error!("health check: {}", e);
		}
		tokio::time::sleep(every).await;
	}
}

#[cfg(test)]
mod test {
	use super::*;

	#[test]
	fn the_cutoff_is_a_date_or_there_is_none() {
		let now = Utc::now();
		let day = Duration::from_secs(24 * 60 * 60);
		assert_eq!(cutoff(now, Duration::ZERO), Some(now));
		assert_eq!(cutoff(now, day), Some(now - chrono::Duration::days(1)));
		// "1000000y" is a duration the config file accepts.
		for forever in [day * 365 * 1_000_000, Duration::from_secs(u64::MAX), Duration::MAX] {
			assert_eq!(cutoff(now, forever), None, "{:?}", forever);
		}
	}
}

use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use futures_util::stream::{self, StreamExt};

use crate::api::Registry;

const PARALLEL: usize = 8;

/// What the job knows from its earlier passes.
#[derive(Debug, Default)]
pub struct Watch {
	/// False until the first pass, which has to find out for how long a registry that was just
	/// started has seen nothing.
	begun: bool,
	/// Set while this registry sees no cosigner pass: the time up to which that has been
	/// taken off what the failing cosigners are failing for.
	unseen_since: Option<DateTime<Utc>>,
}

/// One pass: check every cosigner and record the result, then delete the cosigners this
/// registry has seen failing for `max_unhealthy`.
///
/// Seen, because a registry does not know what happened while it was not looking. The time in
/// which it saw no cosigner pass counts against none: the time it was stopped, and the passes
/// in which every check failed, which is what a registry without a route out gets. Counted,
/// a registry that comes back after `max_unhealthy` removes every cosigner that fails the one
/// check it runs then, and every cosigner there is while its own network is down.
///
/// So nothing is removed in a pass in which no cosigner passed, and cosigners that are all
/// gone for good stay listed as unhealthy.
pub async fn check_all(
	reg: &Registry,
	max_unhealthy: Duration,
	watch: &mut Watch,
) -> Result<(usize, usize), crate::db::DbError> {
	let started = Utc::now();
	let last_seen = reg.db.last_passing_check().await?;
	if !watch.begun {
		watch.begun = true;
		watch.unseen_since = last_seen;
	}
	// Before any check of this pass, so that a pass that is cut short has dealt with the time
	// before it: its checks that pass are what the next start measures from.
	if let Some(since) = watch.unseen_since {
		let unseen = started - since;
		if unseen > chrono::Duration::zero() {
			reg.db.forgive(unseen, started).await?;
		}
		watch.unseen_since = Some(started);
	}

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

	if healthy == 0 {
		// Unseen from the last check that passed, if the pass before this one still saw.
		watch.unseen_since = watch.unseen_since.or(last_seen).or(Some(started));
		if total > 0 {
			tracing::warn!(total, "no cosigner passed a check: nothing is removed");
		}
		return Ok((total, healthy));
	}
	watch.unseen_since = None;

	// A cosigner is failing since the pass in which it first failed while another passed.
	reg.db.start_unhealthy(started).await?;
	// No cutoff when `max_unhealthy` reaches back further than there are dates: nothing has
	// been unhealthy for that long. Subtracting with `-` panics there, which ended the job.
	if let Some(cutoff) = cutoff(started, max_unhealthy) {
		for (pubkey, domain) in reg.db.prune_unhealthy(cutoff).await? {
			tracing::info!(%pubkey, %domain,
				"removed, seen unhealthy for longer than {}s", max_unhealthy.as_secs(),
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
	let mut watch = Watch::default();
	loop {
		if let Err(e) = check_all(&reg, max_unhealthy, &mut watch).await {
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

//! `coordination.k8s.io/v1` `Lease` leader election with optimistic concurrency (`409 Conflict`)
//! and graceful step-down on shutdown.

use std::time::Duration;

use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::client::KubeClient;
use crate::types::{Lease, LeaseSpec, ObjectMeta};

/// Parameters controlling [`LeaseElector`].
#[derive(Debug, Clone)]
pub struct LeaseConfig {
    /// Namespace containing the `Lease` object.
    pub namespace: String,
    /// Name of the `Lease` object.
    pub name: String,
    /// Unique holder identity (typically Pod name).
    pub holder_identity: String,
    /// Lease validity duration.
    pub lease_duration: Duration,
    /// Renewal attempt interval (should be `< lease_duration`).
    pub renew_interval: Duration,
}

#[doc = "The lifetime of one elected writer, including Lease recreation."]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeaseTerm {
    uid: String,
    transitions: i32,
}

impl LeaseConfig {
    #[doc = "Read the current term from the API server if this replica still holds it."]
    #[doc = "# Errors"]
    #[doc = "Returns the API error if ownership cannot be established."]
    pub async fn current_term(
        &self,
        client: &KubeClient,
    ) -> Result<Option<LeaseTerm>, crate::KubeError> {
        let path = format!("{}/{}", self.collection(), self.name);
        let lease: Lease = client.get_json(&path).await?;
        if lease.spec.holder_identity.as_deref() != Some(self.holder_identity.as_str())
            || is_lease_expired(&lease.spec, OffsetDateTime::now_utc())
        {
            return Ok(None);
        }
        Ok(lease
            .metadata
            .uid
            .filter(|uid| !uid.is_empty())
            .map(|uid| LeaseTerm {
                uid,
                transitions: lease.spec.lease_transitions.unwrap_or_default(),
            }))
    }

    fn collection(&self) -> String {
        format!(
            "/apis/coordination.k8s.io/v1/namespaces/{}/leases",
            self.namespace
        )
    }

    /// Creates default lease settings (`15s` duration, `5s` renew interval).
    #[must_use]
    pub fn new(
        namespace: impl Into<String>,
        name: impl Into<String>,
        holder_identity: impl Into<String>,
    ) -> Self {
        Self {
            namespace: namespace.into(),
            name: name.into(),
            holder_identity: holder_identity.into(),
            lease_duration: Duration::from_secs(15),
            renew_interval: Duration::from_secs(5),
        }
    }
}

/// Handle observing and awaiting a running [`LeaseElector`].
#[derive(Debug)]
pub struct LeaseHandle {
    leader_rx: watch::Receiver<bool>,
    task: JoinHandle<()>,
}

impl LeaseHandle {
    /// Returns `true` if this replica currently holds leadership.
    #[must_use]
    pub fn is_leader(&self) -> bool {
        *self.leader_rx.borrow()
    }

    /// Returns a cloned watch receiver firing whenever leadership state flips.
    #[must_use]
    pub fn subscribe(&self) -> watch::Receiver<bool> {
        self.leader_rx.clone()
    }

    /// Waits for the election loop (including graceful step-down) to exit.
    pub async fn join(self) {
        let _ = self.task.await;
    }
}

/// Optimistic-concurrency Kubernetes `Lease` leader elector.
#[derive(Debug)]
pub struct LeaseElector;

impl LeaseElector {
    /// Spawns the acquire/renew/step-down background loop.
    #[must_use]
    pub fn spawn(
        client: KubeClient,
        cfg: LeaseConfig,
        mut shutdown: watch::Receiver<bool>,
    ) -> LeaseHandle {
        let (leader_tx, leader_rx) = watch::channel(false);
        let task = tokio::spawn(async move {
            let collection = cfg.collection();
            let item_path = format!("{collection}/{}", cfg.name);
            let duration_secs = i32::try_from(cfg.lease_duration.as_secs().max(1)).unwrap_or(15);
            let mut is_leader = false;

            loop {
                if *shutdown.borrow() {
                    break;
                }
                let acquired =
                    try_acquire_or_renew(&client, &collection, &item_path, &cfg, duration_secs)
                        .await;
                if acquired != is_leader {
                    is_leader = acquired;
                    let _ = leader_tx.send(is_leader);
                }
                tokio::select! {
                    () = tokio::time::sleep(cfg.renew_interval.max(Duration::from_millis(50))) => {}
                    changed = shutdown.changed() => {
                        if changed.is_err() || *shutdown.borrow() {
                            break;
                        }
                    }
                }
            }

            if is_leader {
                step_down(&client, &item_path, &cfg.holder_identity).await;
                let _ = leader_tx.send(false);
            }
        });

        LeaseHandle { leader_rx, task }
    }
}

async fn try_acquire_or_renew(
    client: &KubeClient,
    collection: &str,
    item_path: &str,
    cfg: &LeaseConfig,
    duration_secs: i32,
) -> bool {
    let now = OffsetDateTime::now_utc();
    let now_str = format_k8s_micro_time(now);

    match client.get_json::<Lease>(item_path).await {
        Ok(mut existing) => {
            let holder = existing.spec.holder_identity.as_deref().unwrap_or("");
            if holder == cfg.holder_identity {
                existing.spec.renew_time = Some(now_str);
                existing.spec.lease_duration_seconds = Some(duration_secs);
                return match client.replace_json::<_, Lease>(item_path, &existing).await {
                    Ok(_) => true,
                    Err(err) => {
                        if !is_conflict_409(&err) {
                            tracing::warn!(
                                path = %item_path,
                                error = %err,
                                "failed to renew leader Lease"
                            );
                        }
                        false
                    }
                };
            }
            if !holder.is_empty() && !is_lease_expired(&existing.spec, now) {
                return false;
            }
            existing.spec.holder_identity = Some(cfg.holder_identity.clone());
            existing.spec.lease_duration_seconds = Some(duration_secs);
            existing.spec.acquire_time = Some(now_str.clone());
            existing.spec.renew_time = Some(now_str);
            existing.spec.lease_transitions = Some(
                existing
                    .spec
                    .lease_transitions
                    .unwrap_or(0)
                    .saturating_add(1),
            );
            match client.replace_json::<_, Lease>(item_path, &existing).await {
                Ok(_) => true,
                Err(err) => {
                    if !is_conflict_409(&err) {
                        tracing::warn!(
                            path = %item_path,
                            error = %err,
                            "failed to acquire leader Lease"
                        );
                    }
                    false
                }
            }
        }
        Err(err) if err.is_not_found() => {
            let fresh = Lease {
                api_version: Some("coordination.k8s.io/v1".to_owned()),
                kind: Some("Lease".to_owned()),
                metadata: ObjectMeta {
                    name: cfg.name.clone(),
                    namespace: Some(cfg.namespace.clone()),
                    ..Default::default()
                },
                spec: LeaseSpec {
                    holder_identity: Some(cfg.holder_identity.clone()),
                    lease_duration_seconds: Some(duration_secs),
                    acquire_time: Some(now_str.clone()),
                    renew_time: Some(now_str),
                    lease_transitions: Some(0),
                },
            };
            match client.create_json::<_, Lease>(collection, &fresh).await {
                Ok(_) => true,
                Err(err) => {
                    if !is_conflict_409(&err) {
                        tracing::warn!(
                            collection = %collection,
                            error = %err,
                            "failed to create leader Lease"
                        );
                    }
                    false
                }
            }
        }
        Err(err) => {
            tracing::warn!(
                path = %item_path,
                error = %err,
                "failed to get leader Lease"
            );
            false
        }
    }
}

fn is_conflict_409(err: &crate::error::KubeError) -> bool {
    matches!(err, crate::error::KubeError::ApiStatus { status: 409, .. })
}

fn format_k8s_micro_time(dt: OffsetDateTime) -> String {
    let utc = dt.to_offset(time::UtcOffset::UTC);
    let micros = utc.microsecond();
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:06}Z",
        utc.year(),
        u8::from(utc.month()),
        utc.day(),
        utc.hour(),
        utc.minute(),
        utc.second(),
        micros,
    )
}

async fn step_down(client: &KubeClient, item_path: &str, holder_identity: &str) {
    let Ok(mut existing) = client.get_json::<Lease>(item_path).await else {
        return;
    };
    if existing.spec.holder_identity.as_deref() == Some(holder_identity) {
        existing.spec.holder_identity = None;
        existing.spec.renew_time = None;
        let _ = client.replace_json::<_, Lease>(item_path, &existing).await;
    }
}

fn is_lease_expired(spec: &LeaseSpec, now: OffsetDateTime) -> bool {
    let Some(renew_str) = spec.renew_time.as_deref() else {
        return true;
    };
    let Ok(renew_at) = OffsetDateTime::parse(renew_str, &Rfc3339) else {
        return true;
    };
    let ttl_secs = i64::from(spec.lease_duration_seconds.unwrap_or(15).max(1));
    now.unix_timestamp()
        .saturating_sub(renew_at.unix_timestamp())
        >= ttl_secs
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn micro_time_has_exact_six_fractional_digits() {
        let dt = OffsetDateTime::from_unix_timestamp_nanos(1_766_620_922_123_456_789).unwrap();
        let formatted = format_k8s_micro_time(dt);
        assert_eq!(formatted, "2025-12-25T00:02:02.123456Z");
        assert!(OffsetDateTime::parse(&formatted, &Rfc3339).is_ok());

        let zero_dt = OffsetDateTime::from_unix_timestamp_nanos(1_766_620_922_000_000_000).unwrap();
        assert_eq!(
            format_k8s_micro_time(zero_dt),
            "2025-12-25T00:02:02.000000Z"
        );
    }
}

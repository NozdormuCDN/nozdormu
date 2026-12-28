//! Distributed `lers::solver::ChallengeSolver` implementations backed by [`WatchHub`].

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use crate::ZoneLocator;
use lers::dns::DnsError;
use lers::proto::{ChallengeType, Fqdn};
use lers::solver::{
    ChallengeContext, ChallengeLease, ChallengeSolver, Cleanup, CleanupAction, CleanupReaper,
    SolverError,
};
use nozdormu_ctrl_hub::{ChallengeQuorumPolicy, HubError, WatchHub};
use nozdormu_proto::{ChallengeOp, Dns01ChallengeLease, Dns01ChallengeOp};

static NEXT_CHALLENGE_SEQ: AtomicU64 = AtomicU64::new(1);

#[doc = "Distributed HTTP-01 solver."]
pub type ClusterHttp01Solver = EdgeSolver<false>;
#[doc = "Distributed TLS-ALPN-01 solver."]
pub type ClusterTlsAlpn01Solver = EdgeSolver<true>;

#[doc = "A proof lease on selected Edge replicas."]
#[derive(Clone, Debug)]
pub struct EdgeSolver<const TLS: bool> {
    pub(crate) delivery: Option<(String, std::collections::BTreeSet<String>)>,
    hub: WatchHub,
    reaper: CleanupReaper,
    ttl_secs: u64,
    quorum: Option<ChallengeQuorumPolicy>,
    ack_timeout: Option<Duration>,
}

impl<const TLS: bool> EdgeSolver<TLS> {
    /// Creates a new [`ClusterHttp01Solver`] dispatching challenges through `hub`.
    #[must_use]
    pub fn new(hub: WatchHub, reaper: CleanupReaper) -> Self {
        Self {
            delivery: None,
            hub,
            reaper,
            ttl_secs: 300,
            quorum: None,
            ack_timeout: None,
        }
    }

    /// Sets the challenge lease TTL advertised to edge nodes in seconds.
    #[must_use]
    pub fn with_ttl_secs(mut self, ttl_secs: u64) -> Self {
        self.ttl_secs = ttl_secs.max(1);
        self
    }

    /// Overrides the [`WatchHub`] challenge quorum policy for this solver.
    #[must_use]
    pub fn with_quorum(mut self, quorum: ChallengeQuorumPolicy) -> Self {
        self.quorum = Some(quorum);
        self
    }

    /// Overrides the edge ACK timeout for this solver.
    #[must_use]
    pub fn with_ack_timeout(mut self, timeout: Duration) -> Self {
        self.ack_timeout = Some(timeout);
        self
    }
}

impl<const TLS: bool> ChallengeSolver for EdgeSolver<TLS> {
    fn challenge_type(&self) -> ChallengeType {
        if TLS {
            ChallengeType::TlsAlpn01
        } else {
            ChallengeType::Http01
        }
    }

    async fn present(&self, challenge: &ChallengeContext) -> Result<ChallengeLease, SolverError> {
        if challenge.subject().is_wildcard() {
            return Err(SolverError::UnsupportedSubject {
                challenge: if TLS { "tls-alpn-01" } else { "http-01" },
                subject: challenge.subject().to_string(),
            });
        }
        let seq = NEXT_CHALLENGE_SEQ.fetch_add(1, Ordering::Relaxed);
        let challenge_id = self.delivery.as_ref().map_or_else(
            || format!("edge_{seq}_{}", challenge.token().as_str()),
            |(id, _)| id.clone(),
        );

        let lease = ChallengeLease::new(
            CleanupAction::new(ClusterChallengeCleanup {
                hub: self.hub.clone(),
                challenge_id: challenge_id.clone(),
            }),
            self.reaper.clone(),
        );

        let subject = challenge.subject().to_string();
        let token = challenge.token().as_str().to_owned();
        let key_authorization = challenge.key_authorization().as_str().to_owned();
        let ttl_secs = self.ttl_secs;
        let op = if TLS {
            ChallengeOp::UpsertTlsAlpn01 {
                subject,
                token,
                key_authorization,
                ttl_secs,
            }
        } else {
            ChallengeOp::UpsertHttp01 {
                subject,
                token,
                key_authorization,
                ttl_secs,
            }
        };
        let result = self
            .hub
            .broadcast_scoped_challenge(
                challenge_id,
                op,
                self.quorum.unwrap_or(self.hub.config().challenge_quorum),
                self.ack_timeout
                    .unwrap_or(self.hub.config().challenge_ack_timeout),
                self.delivery.as_ref().map(|(_, targets)| targets),
            )
            .await;
        if let Err(err) = result {
            let mapped = map_hub_err(challenge, &err);
            drop(lease);
            return Err(mapped);
        }

        Ok(lease)
    }
}

struct ClusterChallengeCleanup {
    hub: WatchHub,
    challenge_id: String,
}

impl fmt::Debug for ClusterChallengeCleanup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClusterChallengeCleanup")
            .field("challenge_id", &self.challenge_id)
            .finish_non_exhaustive()
    }
}

impl Cleanup for ClusterChallengeCleanup {
    async fn cleanup(self) -> Result<(), SolverError> {
        self.hub
            .remove_challenge(&self.challenge_id)
            .await
            .map_err(|err| SolverError::Tls(rustls::Error::General(err.to_string())))
    }
}

fn map_hub_err(challenge: &ChallengeContext, err: &HubError) -> SolverError {
    match err {
        HubError::ChallengeAckTimeout { timeout_ms, .. } => SolverError::PropagationTimeout {
            record: challenge.subject().to_string(),
            timeout: Duration::from_millis(*timeout_ms),
            reason: err.to_string(),
        },
        _ => SolverError::Tls(rustls::Error::General(err.to_string())),
    }
}

/// Self-hosted distributed `DNS-01` [`ChallengeSolver`] publishing ephemeral `_acme-challenge`
/// `TXT` leases across connected DNS nodes and/or embedded DNS via [`WatchHub`].
///
/// Supports both directly hosted authoritative zones in `CtrlStore` and external `_acme-challenge`
/// `CNAME` delegations resolved through `lers::dns::ZoneLocator`.
#[derive(Clone, Debug)]
pub struct SelfHostedDns01Solver {
    pub(crate) owner: Option<String>,
    tenant: nozdormu_proto::TenantId,
    hub: WatchHub,
    reaper: CleanupReaper,
    ttl_secs: u64,
    zone_locator: Option<Arc<ZoneLocator>>,
    quorum: Option<ChallengeQuorumPolicy>,
    ack_timeout: Option<Duration>,
}

impl SelfHostedDns01Solver {
    /// Creates a new [`SelfHostedDns01Solver`] dispatching `DNS-01` leases through `hub`.
    #[must_use]
    pub fn new(hub: WatchHub, reaper: CleanupReaper, tenant: nozdormu_proto::TenantId) -> Self {
        Self {
            tenant,
            owner: None,
            hub,
            reaper,
            ttl_secs: 300,
            zone_locator: None,
            quorum: None,
            ack_timeout: None,
        }
    }

    /// Sets the `TXT` record lease TTL advertised to DNS nodes in seconds.
    #[must_use]
    pub fn with_ttl_secs(mut self, ttl_secs: u64) -> Self {
        self.ttl_secs = ttl_secs.max(1);
        self
    }

    /// Attaches a [`ZoneLocator`] for resolving `_acme-challenge` `CNAME` delegations.
    #[must_use]
    pub fn with_zone_locator(mut self, zone_locator: Arc<ZoneLocator>) -> Self {
        self.zone_locator = Some(zone_locator);
        self
    }

    /// Overrides the [`WatchHub`] challenge quorum policy for this solver.
    #[must_use]
    pub fn with_quorum(mut self, quorum: ChallengeQuorumPolicy) -> Self {
        self.quorum = Some(quorum);
        self
    }

    /// Overrides the DNS node ACK timeout for this solver.
    #[must_use]
    pub fn with_ack_timeout(mut self, timeout: Duration) -> Self {
        self.ack_timeout = Some(timeout);
        self
    }

    pub(crate) async fn resolve_target_fqdn(&self, initial: &Fqdn) -> Result<Fqdn, SolverError> {
        Ok(crate::delegation::target(
            self.hub.store().as_ref(),
            &self.tenant,
            initial,
            self.zone_locator.as_deref(),
        )
        .await?)
    }
}

impl ChallengeSolver for SelfHostedDns01Solver {
    fn challenge_type(&self) -> ChallengeType {
        ChallengeType::Dns01
    }

    async fn present(&self, challenge: &ChallengeContext) -> Result<ChallengeLease, SolverError> {
        let Some(name) = challenge.subject().as_dns() else {
            return Err(SolverError::UnsupportedSubject {
                challenge: "dns-01",
                subject: challenge.subject().to_string(),
            });
        };

        let initial_fqdn = name.acme_challenge_fqdn()?;
        let target_fqdn = self.resolve_target_fqdn(&initial_fqdn).await?;

        let seq = NEXT_CHALLENGE_SEQ.fetch_add(1, Ordering::Relaxed);
        let challenge_id = self
            .owner
            .clone()
            .unwrap_or_else(|| format!("dns01_{seq}_{}", challenge.token().as_str()));

        let lease = ChallengeLease::new(
            CleanupAction::new(SelfHostedDns01Cleanup {
                hub: self.hub.clone(),
                challenge_id: challenge_id.clone(),
            }),
            self.reaper.clone(),
        );

        let op = Dns01ChallengeOp::Upsert(Dns01ChallengeLease {
            challenge_id: challenge_id.clone(),
            fqdn: target_fqdn.as_str().to_owned(),
            txt_value: challenge.dns01_txt_value().as_str().to_owned(),
            ttl_secs: self.ttl_secs,
        });

        let result = match (self.quorum, self.ack_timeout) {
            (Some(quorum), timeout) => {
                self.hub
                    .broadcast_dns_challenge_with_policy(
                        challenge_id,
                        op,
                        quorum,
                        timeout.unwrap_or(self.hub.config().challenge_ack_timeout),
                    )
                    .await
            }
            (None, Some(timeout)) => {
                self.hub
                    .broadcast_dns_challenge_with_policy(
                        challenge_id,
                        op,
                        self.hub.config().challenge_quorum,
                        timeout,
                    )
                    .await
            }
            (None, None) => self.hub.broadcast_dns_challenge(challenge_id, op).await,
        };

        if let Err(err) = result {
            let mapped = map_dns_hub_err(&target_fqdn, &err);
            drop(lease);
            return Err(mapped);
        }

        Ok(lease)
    }
}

struct SelfHostedDns01Cleanup {
    hub: WatchHub,
    challenge_id: String,
}

impl fmt::Debug for SelfHostedDns01Cleanup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SelfHostedDns01Cleanup")
            .field("challenge_id", &self.challenge_id)
            .finish_non_exhaustive()
    }
}

impl Cleanup for SelfHostedDns01Cleanup {
    async fn cleanup(self) -> Result<(), SolverError> {
        self.hub
            .remove_dns_challenge(&self.challenge_id)
            .await
            .map_err(|err| {
                SolverError::Dns(DnsError::Resolve {
                    name: self.challenge_id,
                    message: err.to_string(),
                })
            })
    }
}

fn map_dns_hub_err(fqdn: &Fqdn, err: &HubError) -> SolverError {
    match err {
        HubError::ChallengeAckTimeout { timeout_ms, .. } => SolverError::PropagationTimeout {
            record: fqdn.to_string(),
            timeout: Duration::from_millis(*timeout_ms),
            reason: err.to_string(),
        },
        _ => SolverError::Dns(DnsError::Resolve {
            name: fqdn.to_string(),
            message: err.to_string(),
        }),
    }
}

//! Distributed `lers::solver::ChallengeSolver` implementations backed by [`WatchHub`].

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use lers::dns::{DnsError, ZoneLocator};
use lers::proto::{ChallengeType, Fqdn};
use lers::solver::{
    ChallengeContext, ChallengeLease, ChallengeSolver, Cleanup, CleanupAction, CleanupReaper,
    SolverError,
};
use nozdormu_ctrl_hub::{ChallengeQuorumPolicy, HubError, WatchHub};
use nozdormu_proto::{ChallengeOp, Dns01ChallengeLease, Dns01ChallengeOp, DnsZoneConfig};

static NEXT_CHALLENGE_SEQ: AtomicU64 = AtomicU64::new(1);

/// Distributed HTTP-01 [`ChallengeSolver`] broadcasting challenge tokens across [`WatchHub`]
/// (with control-plane fallback when configured).
#[derive(Clone, Debug)]
pub struct ClusterHttp01Solver {
    hub: WatchHub,
    reaper: CleanupReaper,
    ttl_secs: u64,
    quorum: Option<ChallengeQuorumPolicy>,
    ack_timeout: Option<Duration>,
}

impl ClusterHttp01Solver {
    /// Creates a new [`ClusterHttp01Solver`] dispatching challenges through `hub`.
    #[must_use]
    pub fn new(hub: WatchHub, reaper: CleanupReaper) -> Self {
        Self {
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

impl ChallengeSolver for ClusterHttp01Solver {
    fn challenge_type(&self) -> ChallengeType {
        ChallengeType::Http01
    }

    async fn present(&self, challenge: &ChallengeContext) -> Result<ChallengeLease, SolverError> {
        if challenge.subject().is_wildcard() {
            return Err(SolverError::UnsupportedSubject {
                challenge: "http-01",
                subject: challenge.subject().to_string(),
            });
        }
        let seq = NEXT_CHALLENGE_SEQ.fetch_add(1, Ordering::Relaxed);
        let challenge_id = format!("http01_{seq}_{}", challenge.token().as_str());

        let lease = ChallengeLease::new(
            CleanupAction::new(ClusterChallengeCleanup {
                hub: self.hub.clone(),
                challenge_id: challenge_id.clone(),
            }),
            self.reaper.clone(),
        );

        let op = ChallengeOp::UpsertHttp01 {
            subject: challenge.subject().to_string(),
            token: challenge.token().as_str().to_owned(),
            key_authorization: challenge.key_authorization().as_str().to_owned(),
            ttl_secs: self.ttl_secs,
        };

        let result = match (self.quorum, self.ack_timeout) {
            (Some(quorum), timeout) => {
                self.hub
                    .broadcast_challenge_with_policy(
                        challenge_id,
                        op,
                        quorum,
                        timeout.unwrap_or(self.hub.config().challenge_ack_timeout),
                    )
                    .await
            }
            (None, Some(timeout)) => {
                self.hub
                    .broadcast_challenge_with_policy(
                        challenge_id,
                        op,
                        self.hub.config().challenge_quorum,
                        timeout,
                    )
                    .await
            }
            (None, None) => self.hub.broadcast_challenge(challenge_id, op).await,
        };

        if let Err(err) = result {
            let mapped = map_hub_err(challenge, &err);
            drop(lease);
            return Err(mapped);
        }

        Ok(lease)
    }
}

/// Distributed TLS-ALPN-01 (`acme-tls/1`) [`ChallengeSolver`] broadcasting challenge certificates
/// across connected edge nodes via [`WatchHub`].
#[derive(Clone, Debug)]
pub struct ClusterTlsAlpn01Solver {
    hub: WatchHub,
    reaper: CleanupReaper,
    ttl_secs: u64,
    quorum: Option<ChallengeQuorumPolicy>,
    ack_timeout: Option<Duration>,
}

impl ClusterTlsAlpn01Solver {
    /// Creates a new [`ClusterTlsAlpn01Solver`] dispatching challenges through `hub`.
    #[must_use]
    pub fn new(hub: WatchHub, reaper: CleanupReaper) -> Self {
        Self {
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

impl ChallengeSolver for ClusterTlsAlpn01Solver {
    fn challenge_type(&self) -> ChallengeType {
        ChallengeType::TlsAlpn01
    }

    async fn present(&self, challenge: &ChallengeContext) -> Result<ChallengeLease, SolverError> {
        if challenge.subject().is_wildcard() {
            return Err(SolverError::UnsupportedSubject {
                challenge: "tls-alpn-01",
                subject: challenge.subject().to_string(),
            });
        }
        let seq = NEXT_CHALLENGE_SEQ.fetch_add(1, Ordering::Relaxed);
        let challenge_id = format!("tlsalpn01_{seq}_{}", challenge.token().as_str());

        let lease = ChallengeLease::new(
            CleanupAction::new(ClusterChallengeCleanup {
                hub: self.hub.clone(),
                challenge_id: challenge_id.clone(),
            }),
            self.reaper.clone(),
        );

        let op = ChallengeOp::UpsertTlsAlpn01 {
            subject: challenge.subject().to_string(),
            token: challenge.token().as_str().to_owned(),
            key_authorization: challenge.key_authorization().as_str().to_owned(),
            ttl_secs: self.ttl_secs,
        };

        let result = match (self.quorum, self.ack_timeout) {
            (Some(quorum), timeout) => {
                self.hub
                    .broadcast_challenge_with_policy(
                        challenge_id,
                        op,
                        quorum,
                        timeout.unwrap_or(self.hub.config().challenge_ack_timeout),
                    )
                    .await
            }
            (None, Some(timeout)) => {
                self.hub
                    .broadcast_challenge_with_policy(
                        challenge_id,
                        op,
                        self.hub.config().challenge_quorum,
                        timeout,
                    )
                    .await
            }
            (None, None) => self.hub.broadcast_challenge(challenge_id, op).await,
        };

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
    pub fn new(hub: WatchHub, reaper: CleanupReaper) -> Self {
        Self {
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

    async fn resolve_target_fqdn(&self, initial_fqdn: &Fqdn) -> Result<Fqdn, SolverError> {
        let zones = self.hub.store().list_dns_zones(None).await.map_err(|err| {
            SolverError::Dns(DnsError::Resolve {
                name: initial_fqdn.to_string(),
                message: format!("failed to list managed DNS zones: {err}"),
            })
        })?;

        let direct_hosted = is_fqdn_in_managed_zones(initial_fqdn, &zones);

        if direct_hosted {
            if let Some(locator) = &self.zone_locator
                && let Ok(target) = locator.follow_cname(initial_fqdn).await
                && &target != initial_fqdn
                && is_fqdn_in_managed_zones(&target, &zones)
            {
                return Ok(target);
            }
            return Ok(initial_fqdn.clone());
        }

        let Some(locator) = &self.zone_locator else {
            return Err(SolverError::Dns(DnsError::Resolve {
                name: initial_fqdn.to_string(),
                message:
                    "domain is not hosted in any managed DNS zone and no ZoneLocator is configured"
                        .to_owned(),
            }));
        };

        let target = locator.follow_cname(initial_fqdn).await?;
        if !is_fqdn_in_managed_zones(&target, &zones) {
            return Err(SolverError::Dns(DnsError::Resolve {
                name: initial_fqdn.to_string(),
                message: format!(
                    "CNAME delegation target `{target}` is not within any managed DNS zone"
                ),
            }));
        }
        Ok(target)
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
        let challenge_id = format!("dns01_{seq}_{}", challenge.token().as_str());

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

fn is_fqdn_in_managed_zones(fqdn: &Fqdn, zones: &[DnsZoneConfig]) -> bool {
    let fqdn_no_dot = fqdn.without_trailing_dot().to_ascii_lowercase();
    zones.iter().filter(|z| z.enabled).any(|zone| {
        let origin = zone.canonical_origin();
        if origin == "." {
            return true;
        }
        fqdn_no_dot == origin || fqdn_no_dot.ends_with(&format!(".{origin}"))
    })
}

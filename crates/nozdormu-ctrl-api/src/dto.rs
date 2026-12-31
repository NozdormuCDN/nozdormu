//! REST API request, response, and query DTOs for [`nozdormu-ctrl-api`](crate).
//!
//! Pure DTO types live in [`nozdormu_proto::ctrl_api`] and are re-exported here alongside
//! control-plane conversion helpers.

pub use nozdormu_proto::ctrl_api::*;

use nozdormu_ctrl_store::{CertificateLifecycle, UpstreamPoolConfig};
use nozdormu_proto::CertificateBundleDto;

/// Builds a public [`UpstreamPoolResponse`] from a stored [`UpstreamPoolConfig`].
#[must_use]
pub fn upstream_pool_response(pool: &UpstreamPoolConfig) -> UpstreamPoolResponse {
    UpstreamPoolResponse {
        id: pool.id.clone(),
        tenant_id: pool.tenant_id.clone(),
        endpoints: pool.endpoints.clone(),
        lb_policy: pool.lb_policy,
        health_check: pool.health_check.clone(),
        origin_sni: pool.origin_sni.clone(),
        origin_mtls: pool.origin_mtls.as_ref().map(|m| OriginMtlsSummary {
            managed: pool.managed_origin().cloned(),
            client_cert_pem: m.client().map(|(chain, _)| chain.to_owned()),
            ca_pem: m.ca_pem().map(str::to_owned),
            has_client_key: m.client().is_some(),
        }),
        pqc_strict: pool.pqc_strict,
    }
}

/// Builds a public [`CertSummaryDto`] from a stored [`CertificateBundleDto`].
#[must_use]
pub fn cert_summary_dto(cert: &CertificateBundleDto) -> CertSummaryDto {
    CertSummaryDto {
        id: cert.id.clone(),
        tenant_id: cert.tenant_id.clone(),
        subjects: cert.subjects.clone(),
        chain_pem: cert.chain_pem.clone(),
        not_after_unix: cert.not_after_unix,
        source: cert.source,
        key_algorithm: nozdormu_ctrl_acme::detect_cert_key_algorithm_from_pem(&cert.chain_pem),
    }
}

/// Converts a stored [`CertificateLifecycle`] into a public [`CertificateStatus`].
#[must_use]
pub fn certificate_status_from_lifecycle(record: CertificateLifecycle) -> CertificateStatus {
    let id = record.id();
    let tenant_id = record.tenant();
    let state = record.state;
    let pending_targets = state.pending_targets().map(str::to_owned).collect();
    let next_action = state
        .next_action
        .into_iter()
        .chain(state.revocations.values().filter_map(|r| r.retry_at))
        .min();
    CertificateStatus::Managed(Box::new(ManagedCertificateStatus {
        id,
        tenant_id,
        version: record.version,
        revision: record.revision,
        intent: state.intent,
        generation: state.generation,
        deployment: state.deployment,
        operation: state.pending.as_ref().map(|p| p.operation.clone()),
        order: state.pending.and_then(|p| p.order),
        active: state.active.map(|m| m.version),
        staged: state.staged.map(|m| m.version),
        observations: state.observations.into_values().collect(),
        pending_targets,
        next_action,
        activity: record.activity,
        failures: state.failures,
        failure: state.failure,
        withdrawn: state.withdrawn,
        revocations: state
            .revocations
            .into_iter()
            .map(|(id, r)| (id, r.confirmed_at))
            .collect(),
    }))
}

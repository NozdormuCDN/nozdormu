#![forbid(unsafe_code)]
//! Authoritative `DNS` zone engine, dynamic `ACME` `DNS-01` `TXT` overlay, Zone Apex `ALIAS`
//! flattening, dynamic `HTTPS` synthesis, multi-tier `GSLB` scheduler, and active `VIP` prober.

pub mod challenge;
pub mod engine;
pub mod error;
pub mod metrics;
pub mod prober;
pub mod scheduler;
pub mod snapshot;

pub use challenge::{ActiveChallengeEntry, ChallengeOverlay, current_unix_secs};
pub use engine::{AuthoritativeEngine, MAX_ALIAS_HOPS, QueryContext};
pub use error::GslbError;
pub use metrics::{EngineMetrics, EngineMetricsSnapshot};
pub use prober::{
    ActiveVipProber, ActiveVipProberConfig, ProberEndpointStatus, ProberHealthMap,
    min_pool_probe_interval,
};
pub use scheduler::{
    GslbQueryKind, ScheduleOutcome, compute_ecs_scope_prefix_len, query_kind_from_rtype,
    schedule_gslb_pool, schedule_gslb_pool_ref,
};
pub use snapshot::{
    GslbHealthIndex, OwnerRecordSet, PrecompiledRrset, StoredRecord, StoredRecordPayload,
    ZoneEntry, ZoneSnapshot, geo_override_entry_from_rule,
};

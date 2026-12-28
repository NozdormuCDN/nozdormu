//! Authoritative `DNS`, `GSLB`, `DNSSEC`, geo-override, and `WatchHub` stream contracts.

use std::net::{Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

use crate::domain::HealthCheckConfig;
use crate::ids::{DnsRecordId, DnsZoneId, GslbPoolId, NodeId, Revision, TenantId};
use crate::mesh::MeshGslbHealthSnapshotV1;
use crate::secret::{SealedBlob, SecretBytes, SecretText};

/// Normalizes a DNS zone origin to lowercase without a trailing dot, keeping `"."` for the root.
#[must_use]
pub fn canonicalize_origin(origin: &str) -> String {
    let trimmed = origin.trim();
    if trimmed == "." {
        return ".".to_owned();
    }
    let stripped = trimmed.trim_end_matches('.');
    if stripped.is_empty() {
        ".".to_owned()
    } else {
        stripped.to_ascii_lowercase()
    }
}

/// Authoritative DNS zone configuration managed by the control plane.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsZoneConfig {
    /// Unique authoritative zone identifier.
    pub id: DnsZoneId,
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Zone origin domain name (normalized via [`DnsZoneConfig::canonical_origin`]).
    pub origin: String,
    /// Primary authoritative nameserver hostname for `SOA` `MNAME`.
    pub primary_ns: String,
    /// Administrator mailbox in DNS `RNAME` format for `SOA`.
    pub admin_mbox: String,
    /// `SOA` serial number.
    pub soa_serial: u32,
    /// `SOA` refresh interval in seconds.
    pub refresh_secs: u32,
    /// `SOA` retry interval in seconds.
    pub retry_secs: u32,
    /// `SOA` expire limit in seconds.
    pub expire_secs: u32,
    /// `SOA` minimum / negative caching TTL in seconds.
    pub minimum_ttl_secs: u32,
    /// Authoritative `NS` target hostnames synthesized at the zone apex.
    pub ns_records: Vec<String>,
    /// Whether online `DNSSEC` (`ECDSAP256SHA256`) signing is enabled for this zone.
    pub dnssec_enabled: bool,
    /// Whether this zone is actively served.
    pub enabled: bool,
}

impl DnsZoneConfig {
    /// Returns the zone origin normalized to lowercase without a trailing dot (`"."` for root).
    #[must_use]
    pub fn canonical_origin(&self) -> String {
        canonicalize_origin(&self.origin)
    }
}

/// Authoritative DNS resource record configuration within a [`DnsZoneConfig`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsRecordConfig {
    /// Unique DNS record identifier.
    pub id: DnsRecordId,
    /// Parent authoritative zone identifier.
    pub zone_id: DnsZoneId,
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Owner name (`"@"`, `"*"`, relative label such as `"www"`, or FQDN).
    pub name: String,
    /// Record TTL in seconds.
    pub ttl: u32,
    /// Optional geo-view tag for split-horizon / routing override selection.
    pub geo_view: Option<String>,
    /// Optional client ASN filter list; empty matches any ASN.
    pub asn_filter: Vec<u32>,
    /// Whether this record is active.
    pub enabled: bool,
    /// Typed resource record payload.
    pub data: DnsRecordData,
}

/// Typed authoritative DNS record payload, including `ALIAS` flattening and `GSLB` pool bindings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DnsRecordData {
    /// IPv4 address (`A`, type 1).
    A(Ipv4Addr),
    /// IPv6 address (`AAAA`, type 28).
    AAAA(Ipv6Addr),
    /// Canonical name alias (`CNAME`, type 5).
    CNAME(String),
    /// Text strings (`TXT`, type 16).
    TXT(Vec<String>),
    /// Nameserver delegation (`NS`, type 2).
    NS(String),
    /// Mail exchange (`MX`, type 15).
    MX {
        /// Preference value (lower is preferred).
        preference: u16,
        /// Mail exchanger hostname.
        exchange: String,
    },
    /// Service locator (`SRV`, type 33).
    SRV {
        /// Service priority (lower is preferred).
        priority: u16,
        /// Relative weight among equal-priority targets.
        weight: u16,
        /// Target TCP/UDP port.
        port: u16,
        /// Target hostname.
        target: String,
    },
    /// Certification Authority Authorization (`CAA`, type 257).
    CAA {
        /// Property flags byte.
        flags: u8,
        /// Property tag (e.g. `"issue"`, `"issuewild"`, `"iodef"`).
        tag: String,
        /// Property value.
        value: String,
    },
    /// `HTTPS` service binding (`HTTPS`, type 65, RFC 9460).
    HTTPS {
        /// Service priority (`0` for alias mode, `>= 1` for service mode).
        priority: u16,
        /// Target hostname (`"."` for same-origin).
        target: String,
        /// Advertised `ALPN` protocol identifiers (e.g. `["h3", "h2"]`).
        alpn: Vec<String>,
        /// Optional alternative port.
        port: Option<u16>,
        /// Optional IPv4 address hints.
        ipv4_hints: Vec<Ipv4Addr>,
        /// Optional IPv6 address hints.
        ipv6_hints: Vec<Ipv6Addr>,
    },
    /// Zone-apex flattening `ALIAS` binding to a `GSLB` pool or static target record.
    Alias {
        /// Optional in-zone target name flattened to `A`/`AAAA` answers.
        target_name: Option<String>,
        /// Optional `GSLB` pool identifier flattened directly to `A`/`AAAA`/`HTTPS` answers.
        gslb_pool_id: Option<GslbPoolId>,
    },
    /// Dynamic `GSLB` pool record supporting `A`, `AAAA`, and synthesized `HTTPS` responses.
    GslbPool {
        /// Target `GSLB` pool identifier.
        pool_id: GslbPoolId,
        /// Whether `HTTPS` (type 65) queries should be dynamically synthesized from pool VIPs.
        synthesize_https: bool,
        /// `ALPN` list included in synthesized `HTTPS` records.
        https_alpn: Vec<String>,
        /// Optional port included in synthesized `HTTPS` records.
        https_port: Option<u16>,
    },
}

/// Candidate endpoint VIP in a `GSLB` pool with fixed-point coordinates for deterministic `Eq`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct GslbEndpoint {
    /// Stable endpoint identifier within the pool.
    pub id: String,
    /// Optional IPv4 address.
    pub ipv4: Option<Ipv4Addr>,
    /// Optional IPv6 address.
    pub ipv6: Option<Ipv6Addr>,
    /// Optional enrolled edge [`NodeId`] bound to this VIP for heartbeat/`5xx` correlation.
    pub node_id: Option<NodeId>,
    /// Optional ISO 3166-1 alpha-2 country code (e.g. `"CN"`, `"US"`).
    pub country: Option<String>,
    /// Optional state/province region code.
    pub region: Option<String>,
    /// Latitude scaled by `1e7` degrees (approximately 1.1 cm resolution).
    pub lat_e7: i32,
    /// Longitude scaled by `1e7` degrees (approximately 1.1 cm resolution).
    pub lon_e7: i32,
    /// Preferred client Autonomous System Numbers served by this endpoint.
    pub asns: Vec<u32>,
    /// Preferred ISP / routing view tags.
    pub isp_tags: Vec<String>,
    /// Relative scheduling weight (`>= 1`).
    pub weight: u32,
    /// Maximum concurrent connection capacity used for load-watermark circuit breaking.
    pub max_conns: u64,
    /// Optional TCP/TLS port probed by the active VIP prober.
    pub probe_port: Option<u16>,
    /// Whether active VIP probing uses TLS.
    pub probe_tls: bool,
    /// Whether this endpoint is administratively enabled.
    pub enabled: bool,
}

impl GslbEndpoint {
    /// Converts floating-point degrees `(lat_deg, lon_deg)` to fixed-point `(lat_e7, lon_e7)`.
    ///
    /// Non-finite inputs clamp to `0`.
    #[must_use]
    #[allow(clippy::cast_possible_truncation)]
    pub fn from_degrees(lat_deg: f64, lon_deg: f64) -> (i32, i32) {
        let lat_scaled = if lat_deg.is_finite() {
            (lat_deg.clamp(-90.0, 90.0) * 10_000_000.0).round()
        } else {
            0.0
        };
        let lon_scaled = if lon_deg.is_finite() {
            (lon_deg.clamp(-180.0, 180.0) * 10_000_000.0).round()
        } else {
            0.0
        };
        (lat_scaled as i32, lon_scaled as i32)
    }

    /// Returns endpoint latitude in degrees.
    #[must_use]
    pub fn lat_degrees(&self) -> f64 {
        f64::from(self.lat_e7) / 10_000_000.0
    }

    /// Returns endpoint longitude in degrees.
    #[must_use]
    pub fn lon_degrees(&self) -> f64 {
        f64::from(self.lon_e7) / 10_000_000.0
    }
}

const fn default_gslb_max_answers() -> usize {
    2
}

const fn default_gslb_ttl_secs() -> u32 {
    30
}

const fn default_gslb_overload_threshold_bps() -> u32 {
    9000
}

const fn default_gslb_error_5xx_threshold_bps() -> u32 {
    1000
}

const fn default_true() -> bool {
    true
}

/// Global Server Load Balancing (`GSLB`) routing pool configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GslbPoolConfig {
    /// Unique `GSLB` pool identifier.
    pub id: GslbPoolId,
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Candidate VIP endpoints in this pool.
    pub endpoints: Vec<GslbEndpoint>,
    /// Optional fallback pool identifier used when all primary endpoints are unhealthy.
    pub backup_pool_id: Option<GslbPoolId>,
    /// Maximum number of answers returned per DNS response (defaults to `2`).
    #[serde(default = "default_gslb_max_answers")]
    pub max_answers: usize,
    /// Answer TTL in seconds when healthy (defaults to `30`).
    #[serde(default = "default_gslb_ttl_secs")]
    pub ttl_secs: u32,
    /// Capacity utilization circuit-breaker threshold in basis points (defaults to `9000`, i.e. 90%).
    #[serde(default = "default_gslb_overload_threshold_bps")]
    pub overload_threshold_bps: u32,
    /// `5xx` error-rate circuit-breaker threshold in basis points (defaults to `1000`, i.e. 10%).
    #[serde(default = "default_gslb_error_5xx_threshold_bps")]
    pub error_5xx_threshold_bps: u32,
    /// Active health check configuration for pool endpoints.
    #[serde(default)]
    pub health_check: HealthCheckConfig,
    /// Whether to fail open with all enabled endpoints (short TTL) if primary & backup pools fail.
    #[serde(default = "default_true")]
    pub fail_open: bool,
}

/// Control-plane `DNSSEC` key material stored at rest with `ML-KEM-1024` envelope sealing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnssecKeyMaterial {
    /// Canonical key identifier formatted as `"{zone_id}:{ksk|zsk}:{key_tag}"`.
    pub key_id: String,
    /// Owning authoritative zone identifier.
    pub zone_id: DnsZoneId,
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// RFC 4034 key tag.
    pub key_tag: u16,
    /// DNSSEC algorithm number (`13` for `ECDSAP256SHA256`).
    pub algorithm: u8,
    /// `true` for Key Signing Key (`KSK`, flags 257); `false` for Zone Signing Key (`ZSK`, flags 256).
    pub is_ksk: bool,
    /// Whether this key participates in active signing/publication.
    pub active: bool,
    /// Canonical `DNSKEY` `RDATA` wire bytes (4-byte header + 64-byte `X || Y`).
    pub dnskey_rdata: Vec<u8>,
    /// RFC 4509 `SHA-256` (`Digest Type 2`) `DS` digest bytes.
    pub ds_sha256_digest: [u8; 32],
    /// Private key (`PKCS#8` DER) sealed by the control-plane envelope cipher.
    pub encrypted_private_key: SealedBlob,
}

impl DnssecKeyMaterial {
    /// Formats a canonical `DNSSEC` key identifier `"{zone_id}:{ksk|zsk}:{key_tag}"`.
    #[must_use]
    pub fn format_key_id(zone_id: &DnsZoneId, is_ksk: bool, key_tag: u16) -> String {
        let role = if is_ksk { "ksk" } else { "zsk" };
        format!("{zone_id}:{role}:{key_tag}")
    }
}

/// Edge-projected `DNSSEC` key material delivered over the mTLS `WatchHub` stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EdgeDnssecKeyMaterial {
    /// Canonical key identifier formatted as `"{zone_id}:{ksk|zsk}:{key_tag}"`.
    pub key_id: String,
    /// Owning authoritative zone identifier.
    pub zone_id: DnsZoneId,
    /// RFC 4034 key tag.
    pub key_tag: u16,
    /// DNSSEC algorithm number (`13` for `ECDSAP256SHA256`).
    pub algorithm: u8,
    /// `true` for `KSK` (`flags = 257`); `false` for `ZSK` (`flags = 256`).
    pub is_ksk: bool,
    /// Whether this key participates in active signing/publication.
    pub active: bool,
    /// Canonical `DNSKEY` `RDATA` wire bytes (4-byte header + 64-byte `X || Y`).
    pub dnskey_rdata: Vec<u8>,
    /// Unwrapped `PKCS#8` DER private key bytes (redacted in `Debug`, zeroized on drop).
    pub private_key_pkcs8_der: SecretBytes,
}

/// Custom CIDR/ASN geo-routing override rule evaluated ahead of `.mmdb` lookups.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeoOverrideRule {
    /// Unique override rule identifier.
    pub id: String,
    /// IPv4 or IPv6 CIDR prefix (e.g. `"203.0.113.0/24"` or `"2001:db8::/32"`).
    pub cidr: String,
    /// Overridden ISO 3166-1 alpha-2 country code.
    pub country: Option<String>,
    /// Overridden region/province code.
    pub region: Option<String>,
    /// Overridden Autonomous System Number.
    pub asn: Option<u32>,
    /// Overridden ISP / view tag.
    pub isp_tag: Option<String>,
    /// Optional overridden latitude scaled by `1e7` degrees.
    pub lat_e7: Option<i32>,
    /// Optional overridden longitude scaled by `1e7` degrees.
    pub lon_e7: Option<i32>,
}

/// Real-time health and load telemetry for a single `GSLB` endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GslbEndpointHealth {
    /// Owning `GSLB` pool identifier.
    pub pool_id: GslbPoolId,
    /// Endpoint identifier within the pool.
    pub endpoint_id: String,
    /// Optional bound edge [`NodeId`].
    pub node_id: Option<NodeId>,
    /// Combined health state across heartbeat liveness, `5xx` budget, and active probing.
    pub healthy: bool,
    /// Current active connections reported for the endpoint/node.
    pub active_conns: u64,
    /// Configured maximum connection capacity.
    pub max_conns: u64,
    /// Observed HTTP `5xx` error rate in basis points (`0..=10_000`).
    pub error_5xx_rate_bps: u32,
    /// Observed probe round-trip latency in milliseconds.
    pub rtt_ms: u32,
}

/// Control-plane aggregated `GSLB` health snapshot pushed to DNS servers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GslbHealthSnapshot {
    /// Snapshot generation timestamp in Unix milliseconds.
    pub timestamp_ms: u64,
    /// Per-endpoint health and load metrics.
    pub endpoints: Vec<GslbEndpointHealth>,
}

/// Ephemeral ACME `DNS-01` `TXT` challenge lease pushed to authoritative DNS nodes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Dns01ChallengeLease {
    /// Unique challenge identifier correlated with [`DnsToCtrlFrame::Dns01ChallengeAck`].
    pub challenge_id: String,
    /// Normalized `_acme-challenge.<domain>` FQDN.
    pub fqdn: String,
    /// Base64url-encoded `SHA-256` key-authorization `TXT` digest value.
    pub txt_value: String,
    /// Lease time-to-live in seconds.
    pub ttl_secs: u64,
}

/// Distributed ACME `DNS-01` challenge operation dispatched to DNS nodes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Dns01ChallengeOp {
    /// Present or refresh an ephemeral `_acme-challenge` `TXT` record.
    Upsert(Dns01ChallengeLease),
    /// Withdraw an active ACME `DNS-01` challenge lease.
    Remove {
        /// Challenge identifier to remove.
        challenge_id: String,
    },
}

/// Complete consistent DNS/`GSLB`/`DNSSEC` configuration snapshot projected to DNS nodes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsClusterSnapshot {
    /// Control-plane DNS revision represented by this snapshot.
    pub revision: Revision,
    /// All active authoritative zones.
    pub zones: Vec<DnsZoneConfig>,
    /// All active authoritative records.
    pub records: Vec<DnsRecordConfig>,
    /// All `GSLB` routing pools.
    pub gslb_pools: Vec<GslbPoolConfig>,
    /// All projected `DNSSEC` signing keys.
    pub dnssec_keys: Vec<EdgeDnssecKeyMaterial>,
    /// All custom CIDR/ASN geo-override rules.
    pub geo_overrides: Vec<GeoOverrideRule>,
    /// Optional latest `GSLB` endpoint health snapshot.
    pub health: Option<GslbHealthSnapshot>,
}

/// Epoch-aware DNS snapshot used after `D3` `migration_committed` is active.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsClusterSnapshotV2 {
    /// Base `O`-compatible DNS snapshot payload.
    pub snapshot: DnsClusterSnapshot,
    /// Monotonic control-plane epoch.
    pub cache_epoch: u64,
}

/// Atomic incremental DNS/`GSLB`/`DNSSEC` mutation projected to DNS nodes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DnsConfigDeltaOp {
    /// Create or replace an authoritative zone.
    UpsertZone(Box<DnsZoneConfig>),
    /// Delete an authoritative zone by identifier.
    DeleteZone(DnsZoneId),
    /// Create or replace an authoritative DNS record.
    UpsertRecord(Box<DnsRecordConfig>),
    /// Delete an authoritative DNS record by identifier.
    DeleteRecord(DnsRecordId),
    /// Create or replace a `GSLB` routing pool.
    UpsertGslbPool(Box<GslbPoolConfig>),
    /// Delete a `GSLB` routing pool by identifier.
    DeleteGslbPool(GslbPoolId),
    /// Create or replace a projected `DNSSEC` signing key.
    UpsertDnssecKey(Box<EdgeDnssecKeyMaterial>),
    /// Delete a `DNSSEC` signing key by its canonical `key_id`.
    DeleteDnssecKey(String),
    /// Delete all `DNSSEC` signing keys belonging to a zone.
    DeleteDnssecKeysForZone(DnsZoneId),
    /// Create or replace a geo-override rule.
    UpsertGeoOverride(GeoOverrideRule),
    /// Delete a geo-override rule by identifier.
    DeleteGeoOverride(String),
}

/// A single revision-stamped DNS delta event delivered on `POST /hub/v1/dns-stream`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsRevisionEvent {
    /// Monotonic DNS revision assigned when this mutation committed.
    pub revision: Revision,
    /// Event commit timestamp in Unix milliseconds.
    pub timestamp_ms: u64,
    /// Projected delta operation.
    pub op: DnsConfigDeltaOp,
}

/// Frames sent from the control plane (`WatchHub`) to a DNS node over HTTP/2.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CtrlToDnsFrame {
    /// Full consistent DNS configuration snapshot.
    FullSnapshot(DnsClusterSnapshot),
    /// Ordered batch of incremental DNS delta events advancing `from_rev` to `to_rev`.
    DeltaBatch {
        /// Revision immediately preceding the first event in `events`.
        from_rev: Revision,
        /// Revision reached after applying the last event in `events`.
        to_rev: Revision,
        /// Ordered incremental DNS mutations.
        events: Vec<DnsRevisionEvent>,
    },
    /// Updated `GSLB` endpoint health and load snapshot.
    HealthSnapshot(GslbHealthSnapshot),
    /// Distributed ACME `DNS-01` challenge lease command.
    Dns01ChallengeCommand {
        /// Unique challenge identifier correlated with [`DnsToCtrlFrame::Dns01ChallengeAck`].
        challenge_id: String,
        /// Challenge operation to apply or remove.
        op: Dns01ChallengeOp,
    },
    /// Rotated DNS node mTLS client certificate and private key.
    RenewNodeCert {
        /// New leaf certificate chain in PEM format.
        chain_pem: String,
        /// New private key in PEM format (redacted in `Debug`, zeroized on drop).
        key_pem: SecretText,
    },
    /// Keepalive pong matching a client [`DnsToCtrlFrame::Ping`].
    Pong(u64),
    /// Epoch-aware full DNS snapshot (only emitted after `migration_committed`).
    FullSnapshotV2(DnsClusterSnapshotV2),
    /// Epoch-aware incremental DNS delta batch (only emitted after `migration_committed`).
    DeltaBatchV2 {
        /// Revision immediately preceding the first event in `events`.
        from_rev: Revision,
        /// Revision reached after applying the last event in `events`.
        to_rev: Revision,
        /// Ordered incremental DNS mutations.
        events: Vec<DnsRevisionEvent>,
        /// Active control-plane epoch.
        cache_epoch: u64,
    },
    /// Control-plane epoch & migration gate state notification (only emitted after `migration_committed`).
    CacheEpochUpdate {
        /// Current control-plane epoch.
        cache_epoch: u64,
        /// Whether `D3` `migration_committed` has been lifted.
        migration_committed: bool,
    },
    /// Aggregated directional mesh health snapshot (only sent to DNS nodes advertising `CAP_MESH_GSLB_V1`).
    MeshGslbHealthV1(MeshGslbHealthSnapshotV1),
}

/// Frames sent from a DNS node to the control plane (`WatchHub`) over HTTP/2.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DnsToCtrlFrame {
    /// Initial handshake frame sent after opening `POST /hub/v1/dns-stream`.
    Hello {
        /// Authenticated node identifier (verified against peer mTLS SAN).
        node_id: NodeId,
        /// Latest DNS configuration revision persisted on the DNS node.
        last_seen_rev: Revision,
        /// DNS feature capabilities (e.g. `["udp", "tcp", "dot", "doh", "dnssec", "gslb"]`).
        capabilities: Vec<String>,
    },
    /// Acknowledgement of a [`CtrlToDnsFrame::Dns01ChallengeCommand`].
    Dns01ChallengeAck {
        /// Challenge identifier from the corresponding command.
        challenge_id: String,
        /// Whether the `DNS-01` challenge lease was applied or removed successfully.
        ok: bool,
        /// Optional failure reason when `ok` is `false`.
        error: Option<String>,
    },
    /// Periodic liveness and query counter heartbeat.
    Heartbeat {
        /// Node identifier.
        node_id: NodeId,
        /// Latest DNS configuration revision applied in the DNS data plane.
        applied_rev: Revision,
        /// DNS process uptime in seconds.
        uptime_secs: u64,
        /// Cumulative DNS queries processed by this node.
        queries_total: u64,
    },
    /// Keepalive ping sent to the control plane.
    Ping(u64),
    /// Confirmation that the DNS node observed `cache_epoch` (post-`migration_committed`).
    CacheEpochAck {
        /// Node identifier.
        node_id: NodeId,
        /// Confirmed active epoch.
        cache_epoch: u64,
        /// Applied DNS revision at acknowledgement time.
        applied_rev: Revision,
    },
}

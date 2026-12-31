#![forbid(unsafe_code)]
//! Administrative and CI/CD CLI library and command runner for NozdormuCDN.

pub mod client;
pub mod manifest;

use std::fs;
use std::io::Write;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};

use clap::{Args, Parser, Subcommand, ValueEnum};
use nozdormu_proto::ctrl_api::{
    CertificateAction, DnsRecordUpsertRequest, DnsZoneUpsertRequest, GeoOverrideUpsertRequest,
    GslbPoolUpsertRequest, IssueCertRequest, UploadCertRequest,
};
use nozdormu_proto::{
    CertId, DnsRecordData, DnsRecordId, DnsZoneId, GslbEndpoint, GslbPoolId, HealthCheckConfig,
    NodeId, PurgeKind, PurgeMode, SecretText, SiteId, TenantId,
};
use serde::de::DeserializeOwned;
use zeroize::Zeroizing;

pub use client::{ClusterStatusReport, CtrlClient};
pub use manifest::{
    ApplyManifest, ApplyReport, CliError, CustomCertApplySpec, DnsRecordApplySpec,
    WafDirectiveSpec, WafProfileApplySpec,
};

/// Top-level `nozdormu-cli` arguments and subcommands (zero environment variable reads).
#[derive(Debug, Parser)]
#[command(
    name = "nozdormu-cli",
    version,
    about = "NozdormuCDN control-plane administrative and CI CLI"
)]
pub struct Cli {
    /// Control-plane REST API base URL (e.g. `https://127.0.0.1:8443`).
    #[arg(long, global = true, value_name = "URL")]
    pub endpoint: Option<String>,

    /// Bearer API token secret.
    #[arg(
        long,
        global = true,
        conflicts_with = "token_file",
        value_name = "TOKEN"
    )]
    pub token: Option<String>,

    /// Path to a file containing the Bearer API token secret.
    #[arg(long, global = true, conflicts_with = "token", value_name = "PATH")]
    pub token_file: Option<PathBuf>,

    /// Optional PEM root CA certificate path for verifying HTTPS endpoints.
    #[arg(long, global = true, value_name = "PATH")]
    pub ca_cert: Option<PathBuf>,

    /// Enforce strict post-quantum key exchange only (`ML-KEM` / hybrid) when connecting to API.
    #[arg(long, global = true)]
    pub pqc_strict: bool,

    /// Emit machine-readable JSON output.
    #[arg(long, global = true)]
    pub json: bool,

    /// Subcommand to execute.
    #[command(subcommand)]
    pub command: Command,
}

/// Top-level CLI subcommands.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Declaratively apply tenants, upstreams, WAF profiles, certs, and sites from TOML or YAML.
    Apply {
        /// Path to a `.toml`, `.yaml`, or `.yml` manifest file.
        #[arg(short = 'f', long = "file", value_name = "PATH")]
        file: PathBuf,
    },
    /// Manage edge nodes and enrollment join tokens.
    Nodes(NodesArgs),
    /// Purge cached objects across edge nodes.
    Purge {
        /// Target site identifier.
        #[arg(long, value_name = "SITE_ID")]
        site: String,
        /// Invalidation selector kind.
        #[arg(long, value_enum)]
        kind: CliPurgeKind,
        /// Invalidation semantics (`delete` or `expire`).
        #[arg(long, value_enum, default_value = "delete")]
        mode: CliPurgeMode,
        /// Target URL, prefix, or cache tag (required unless `--kind site`).
        #[arg(long, value_name = "TARGET")]
        target: Option<String>,
    },
    /// Prefetch URLs into edge caches.
    Prefetch {
        /// Target site identifier.
        #[arg(long, value_name = "SITE_ID")]
        site: String,
        /// One or more URLs to prefetch.
        #[arg(long = "url", required = true, value_name = "URL")]
        urls: Vec<String>,
    },
    /// Issue, upload, or list TLS certificates.
    Certs(CertsArgs),
    /// Query WAF audit logs.
    Waf(WafArgs),
    /// Manage authoritative DNS zones, records, `DNSSEC`, and geo-overrides.
    Dns(DnsArgs),
    /// Manage `GSLB` routing pools and health status.
    Gslb(GslbArgs),
    /// Display control-plane health, nodes, and aggregated metrics summary.
    Status,
}

/// Arguments for `nozdormu-cli nodes`.
#[derive(Debug, Args)]
pub struct NodesArgs {
    /// Node management subcommand.
    #[command(subcommand)]
    pub command: NodesCommand,
}

/// Subcommands under `nozdormu-cli nodes`.
#[derive(Debug, Subcommand)]
pub enum NodesCommand {
    /// Manage node enrollment join tokens.
    Token(NodesTokenArgs),
    #[doc = "List enrolled nodes and live connection status."]
    List,
    #[doc = "Withdraw the current certificate and require fresh enrollment."]
    RevokeCert {
        #[doc = "Registered Edge or DNS node."]
        node_id: String,
        #[doc = "SHA-256 fingerprint from nodes list."]
        #[arg(long)]
        fingerprint: String,
    },
    #[doc = "Request a new agent-owned CSR."]
    RenewCert {
        /// Target node identifier.
        node_id: String,
    },
}

/// Arguments for `nozdormu-cli nodes token`.
#[derive(Debug, Args)]
pub struct NodesTokenArgs {
    /// Token subcommand.
    #[command(subcommand)]
    pub command: NodesTokenCommand,
}

/// Subcommands under `nozdormu-cli nodes token`.
#[derive(Debug, Subcommand)]
pub enum NodesTokenCommand {
    /// Create a single-use time-limited node enrollment join token.
    Create {
        /// Optional expected `NodeId` bound to this token.
        #[arg(long, value_name = "NODE_ID")]
        node_id: Option<String>,
        #[doc = "Agent role (edge or dns)."]
        #[arg(long, default_value_t)]
        role: nozdormu_proto::NodeRole,
        /// Token lifetime in seconds (defaults to `3600`).
        #[arg(long, default_value_t = 3600)]
        ttl_secs: u64,
    },
}

/// Arguments for `nozdormu-cli certs`.
#[derive(Debug, Args)]
pub struct CertsArgs {
    /// Certificate management subcommand.
    #[command(subcommand)]
    pub command: CertsCommand,
}

/// Subcommands under `nozdormu-cli certs`.
#[derive(Debug, Subcommand)]
pub enum CertsCommand {
    #[doc = "Get issuance, deployment and pending targets."]
    Status {
        #[doc = "Certificate identifier."]
        id: String,
    },
    #[doc = "Request one renewal per request ID."]
    Renew {
        #[doc = "Certificate identifier."]
        id: String,
        #[doc = "Stable retry identifier."]
        #[arg(long)]
        request_id: String,
    },
    #[doc = "Revoke a certificate by its leaf fingerprint."]
    Revoke {
        #[doc = "Certificate identifier."]
        id: String,
        #[doc = "SHA-256 leaf fingerprint."]
        #[arg(long)]
        fingerprint: String,
    },
    #[doc = "Republish the last valid version."]
    Rollback {
        #[doc = "Certificate identifier."]
        id: String,
    },
    #[doc = "Recover the original ACME order."]
    Resolve {
        #[doc = "Certificate identifier."]
        id: String,
        #[doc = "Pending operation identifier."]
        #[arg(long)]
        operation: String,
        #[doc = "Original order URL returned by the issuer."]
        #[arg(long)]
        order_url: String,
    },
    #[doc = "Adopt a verified existing ACME identity."]
    Adopt {
        #[doc = "Certificate identifier."]
        id: String,
        #[doc = "Expected SHA-256 leaf fingerprint."]
        #[arg(long)]
        fingerprint: String,
        #[doc = "Proof method for renewal."]
        #[arg(long,default_value="auto", value_parser=["auto","http-01","dns-01","tls-alpn-01"])]
        challenge: String,
        #[doc = "Previously registered account key algorithm."]
        #[arg(long)]
        account_key_algorithm: Option<String>,
    },
    #[doc = "Export the private root or CRL in PEM format."]
    Trust {
        #[doc = "Owning tenant."]
        #[arg(long)]
        tenant: String,
        #[doc = "Select the tenant's origin client trust domain."]
        #[arg(long)]
        origins: bool,
        #[doc = "Export the signed revocation list."]
        #[arg(long)]
        crl: bool,
    },
    #[doc = "Ensure a managed public or private certificate."]
    Issue {
        #[doc = "Use private trust for all subjects."]
        #[arg(long,conflicts_with_all=["challenge","directory_url","account_key_algorithm"])]
        private: bool,
        /// Owning tenant identifier.
        #[arg(long, value_name = "TENANT_ID")]
        tenant: String,
        /// Subject DNS names or IP addresses (repeatable).
        #[arg(long = "subject", required = true, value_name = "SUBJECT")]
        subjects: Vec<String>,
        /// Optional certificate identifier.
        #[arg(long, value_name = "CERT_ID")]
        cert_id: Option<String>,
        /// Challenge type (`http-01`, `tls-alpn-01`, or `dns-01`).
        #[arg(long)]
        challenge: Option<String>,
        /// Optional ACME directory URL override.
        #[arg(long, value_name = "URL")]
        directory_url: Option<String>,
        /// Optional certificate key algorithm (`ml-dsa-44`, `ml-dsa-65`, `ml-dsa-87`, `ec-p384`, `rsa2048`, ...).
        #[arg(long, value_name = "ALG")]
        key_algorithm: Option<String>,
        /// Optional ACME account key algorithm (`ml-dsa-65`, `ec-p256`, ...).
        #[arg(long, value_name = "ALG")]
        account_key_algorithm: Option<String>,
    },
    /// Upload and validate a custom PEM certificate chain and private key.
    Upload {
        /// Owning tenant identifier.
        #[arg(long, value_name = "TENANT_ID")]
        tenant: String,
        /// Path to PEM certificate chain file.
        #[arg(long, value_name = "PATH")]
        chain: PathBuf,
        /// Path to PEM private key file.
        #[arg(long, value_name = "PATH")]
        key: PathBuf,
        /// Optional certificate identifier.
        #[arg(long, value_name = "CERT_ID")]
        cert_id: Option<String>,
        /// Optional subject override list.
        #[arg(long = "subject", value_name = "SUBJECT")]
        subjects: Vec<String>,
    },
    /// List stored certificates.
    List {
        /// Optional tenant identifier filter.
        #[arg(long, value_name = "TENANT_ID")]
        tenant: Option<String>,
    },
}

/// Arguments for `nozdormu-cli waf`.
#[derive(Debug, Args)]
pub struct WafArgs {
    /// WAF subcommand.
    #[command(subcommand)]
    pub command: WafCommand,
}

/// Subcommands under `nozdormu-cli waf`.
#[derive(Debug, Subcommand)]
pub enum WafCommand {
    /// Query recent OCSF WAF audit events.
    Query {
        /// Filter by site identifier.
        #[arg(long, value_name = "SITE_ID")]
        site: Option<String>,
        /// Filter by edge node identifier.
        #[arg(long, value_name = "NODE_ID")]
        node: Option<String>,
        /// Maximum number of events to fetch.
        #[arg(long, default_value_t = 100)]
        limit: usize,
    },
}

/// Purge selector kind CLI value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CliPurgeKind {
    /// Exact URL invalidation.
    Exact,
    /// Prefix invalidation.
    Prefix,
    /// `Cache-Tag` invalidation.
    Tag,
    /// Entire site invalidation.
    Site,
}

/// Purge mode CLI value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CliPurgeMode {
    /// Hard-delete cached entries.
    Delete,
    /// Mark cached entries stale for revalidation.
    Expire,
}

/// Arguments for `nozdormu-cli dns`.
#[derive(Debug, Args)]
pub struct DnsArgs {
    /// DNS subcommand.
    #[command(subcommand)]
    pub command: DnsCommand,
}

/// Subcommands under `nozdormu-cli dns`.
#[derive(Debug, Subcommand)]
pub enum DnsCommand {
    /// Manage authoritative DNS zones.
    Zone(DnsZoneArgs),
    /// Manage authoritative DNS resource records.
    Record(DnsRecordArgs),
    /// Manage `ECDSAP256SHA256` `DNSSEC` keys and `DS` export.
    Dnssec(DnsDnssecArgs),
    /// Manage CIDR/ASN geo-routing override rules.
    GeoOverride(DnsGeoOverrideArgs),
}

/// Arguments for `nozdormu-cli dns zone`.
#[derive(Debug, Args)]
pub struct DnsZoneArgs {
    /// DNS zone subcommand.
    #[command(subcommand)]
    pub command: DnsZoneCommand,
}

/// Subcommands under `nozdormu-cli dns zone`.
#[derive(Debug, Subcommand)]
pub enum DnsZoneCommand {
    /// List authoritative DNS zones.
    List {
        /// Optional tenant identifier filter.
        #[arg(long, value_name = "TENANT_ID")]
        tenant: Option<String>,
    },
    /// Create or update an authoritative DNS zone.
    Upsert {
        /// Optional path to a `.json`, `.toml`, or `.yaml` payload file.
        #[arg(short = 'f', long = "file", value_name = "PATH")]
        file: Option<PathBuf>,
        /// Unique zone identifier.
        #[arg(long, value_name = "ZONE_ID")]
        id: Option<String>,
        /// Owning tenant identifier.
        #[arg(long, value_name = "TENANT_ID")]
        tenant: Option<String>,
        /// Zone origin domain name.
        #[arg(long, value_name = "ORIGIN")]
        origin: Option<String>,
        /// Primary nameserver hostname (`SOA` `MNAME`).
        #[arg(long, value_name = "NS")]
        primary_ns: Option<String>,
        /// Administrator mailbox (`SOA` `RNAME`).
        #[arg(long, value_name = "MBOX")]
        admin_mbox: Option<String>,
        /// Authoritative `NS` target hostnames (repeatable).
        #[arg(long = "ns", value_name = "NS")]
        ns_records: Vec<String>,
        /// `SOA` serial number.
        #[arg(long, default_value_t = 1)]
        soa_serial: u32,
        /// Enable `DNSSEC` flag on the zone.
        #[arg(long)]
        dnssec_enabled: bool,
    },
    /// Delete an authoritative DNS zone (cascades records and `DNSSEC` keys).
    Delete {
        /// Target zone identifier.
        zone_id: String,
    },
}

/// Arguments for `nozdormu-cli dns record`.
#[derive(Debug, Args)]
pub struct DnsRecordArgs {
    /// DNS record subcommand.
    #[command(subcommand)]
    pub command: DnsRecordCommand,
}

/// Subcommands under `nozdormu-cli dns record`.
#[derive(Debug, Subcommand)]
pub enum DnsRecordCommand {
    /// List authoritative DNS records in a zone.
    List {
        /// Parent zone identifier.
        #[arg(long, value_name = "ZONE_ID")]
        zone: String,
        /// Optional tenant identifier filter.
        #[arg(long, value_name = "TENANT_ID")]
        tenant: Option<String>,
    },
    /// Create or update an authoritative DNS record.
    Upsert {
        /// Optional path to a `.json`, `.toml`, or `.yaml` payload file.
        #[arg(short = 'f', long = "file", value_name = "PATH")]
        file: Option<PathBuf>,
        /// Parent zone identifier.
        #[arg(long, value_name = "ZONE_ID")]
        zone: Option<String>,
        /// Unique record identifier.
        #[arg(long, value_name = "RECORD_ID")]
        id: Option<String>,
        /// Owning tenant identifier.
        #[arg(long, value_name = "TENANT_ID")]
        tenant: Option<String>,
        /// Owner name (`"@"`, `"*"`, relative label, or FQDN).
        #[arg(long, value_name = "NAME")]
        name: Option<String>,
        /// Record TTL in seconds.
        #[arg(long, default_value_t = 300)]
        ttl: u32,
        /// Simple record type (`A`, `AAAA`, `CNAME`, `TXT`, `NS`).
        #[arg(long = "type", value_name = "TYPE")]
        record_type: Option<String>,
        /// Simple record value corresponding to `--type`.
        #[arg(long, value_name = "VALUE")]
        value: Option<String>,
        /// Raw JSON `DnsRecordData` payload (supports `HTTPS`, `Alias`, `GslbPool`, `MX`, `SRV`, `CAA`).
        #[arg(long, value_name = "JSON")]
        data_json: Option<String>,
        /// Optional geo-view tag.
        #[arg(long, value_name = "VIEW")]
        geo_view: Option<String>,
    },
    /// Delete an authoritative DNS record.
    Delete {
        /// Target record identifier.
        record_id: String,
    },
}

/// Arguments for `nozdormu-cli dns dnssec`.
#[derive(Debug, Args)]
pub struct DnsDnssecArgs {
    /// `DNSSEC` subcommand.
    #[command(subcommand)]
    pub command: DnsDnssecCommand,
}

/// Subcommands under `nozdormu-cli dns dnssec`.
#[derive(Debug, Subcommand)]
pub enum DnsDnssecCommand {
    /// Enable (or rotate) `ECDSAP256SHA256` `DNSSEC` signing keys for a zone.
    Enable {
        /// Target zone identifier.
        zone_id: String,
        /// Force generating a fresh `KSK` and `ZSK` pair.
        #[arg(long)]
        rotate: bool,
    },
    /// Export `DS` (`SHA-256` Digest Type 2) records for a zone.
    Ds {
        /// Target zone identifier.
        zone_id: String,
    },
}

/// Arguments for `nozdormu-cli dns geo-override`.
#[derive(Debug, Args)]
pub struct DnsGeoOverrideArgs {
    /// Geo-override subcommand.
    #[command(subcommand)]
    pub command: DnsGeoOverrideCommand,
}

/// Subcommands under `nozdormu-cli dns geo-override`.
#[derive(Debug, Subcommand)]
pub enum DnsGeoOverrideCommand {
    /// List CIDR/ASN geo-override rules.
    List,
    /// Create or update a CIDR/ASN geo-override rule.
    Upsert {
        /// Optional path to a `.json`, `.toml`, or `.yaml` payload file.
        #[arg(short = 'f', long = "file", value_name = "PATH")]
        file: Option<PathBuf>,
        /// Unique override rule identifier.
        #[arg(long, value_name = "ID")]
        id: Option<String>,
        /// IPv4 or IPv6 CIDR prefix.
        #[arg(long, value_name = "CIDR")]
        cidr: Option<String>,
        /// ISO 3166-1 alpha-2 country code.
        #[arg(long, value_name = "COUNTRY")]
        country: Option<String>,
        /// Region/province code.
        #[arg(long, value_name = "REGION")]
        region: Option<String>,
        /// Autonomous System Number.
        #[arg(long, value_name = "ASN")]
        asn: Option<u32>,
        /// ISP / view tag.
        #[arg(long, value_name = "ISP_TAG")]
        isp_tag: Option<String>,
    },
    /// Delete a geo-override rule.
    Delete {
        /// Target override rule identifier.
        id: String,
    },
}

/// Arguments for `nozdormu-cli gslb`.
#[derive(Debug, Args)]
pub struct GslbArgs {
    /// `GSLB` subcommand.
    #[command(subcommand)]
    pub command: GslbCommand,
}

/// Subcommands under `nozdormu-cli gslb`.
#[derive(Debug, Subcommand)]
pub enum GslbCommand {
    /// Manage `GSLB` routing pools.
    Pool(GslbPoolArgs),
    /// Display the live control-plane `GSLB` health snapshot.
    Health {
        /// Optional tenant identifier filter.
        #[arg(long, value_name = "TENANT_ID")]
        tenant: Option<String>,
    },
}

/// Arguments for `nozdormu-cli gslb pool`.
#[derive(Debug, Args)]
pub struct GslbPoolArgs {
    /// `GSLB` pool subcommand.
    #[command(subcommand)]
    pub command: GslbPoolCommand,
}

/// Subcommands under `nozdormu-cli gslb pool`.
#[derive(Debug, Subcommand)]
pub enum GslbPoolCommand {
    /// List `GSLB` pools.
    List {
        /// Optional tenant identifier filter.
        #[arg(long, value_name = "TENANT_ID")]
        tenant: Option<String>,
    },
    /// Create or update a `GSLB` pool.
    Upsert {
        /// Optional path to a `.json`, `.toml`, or `.yaml` payload file.
        #[arg(short = 'f', long = "file", value_name = "PATH")]
        file: Option<PathBuf>,
        /// Unique `GSLB` pool identifier.
        #[arg(long, value_name = "POOL_ID")]
        id: Option<String>,
        /// Owning tenant identifier.
        #[arg(long, value_name = "TENANT_ID")]
        tenant: Option<String>,
        /// JSON array of [`GslbEndpoint`] objects.
        #[arg(long, value_name = "JSON")]
        endpoints_json: Option<String>,
        /// Optional backup pool identifier.
        #[arg(long, value_name = "POOL_ID")]
        backup_pool: Option<String>,
        /// Maximum answers returned per DNS response.
        #[arg(long, default_value_t = 2)]
        max_answers: usize,
        /// Healthy answer TTL in seconds.
        #[arg(long, default_value_t = 30)]
        ttl: u32,
    },
    /// Delete a `GSLB` pool.
    Delete {
        /// Target `GSLB` pool identifier.
        pool_id: String,
    },
}

/// Executes a parsed [`Cli`] command and writes formatted output to `out`.
///
/// # Errors
///
/// Returns [`CliError`] if required connection flags are missing, manifest/PEM files fail to
/// load, or any control-plane API request fails.
#[allow(clippy::too_many_lines)]
pub async fn execute_cli<W: Write>(cli: Cli, out: &mut W) -> Result<(), CliError> {
    let endpoint = cli
        .endpoint
        .as_deref()
        .ok_or_else(|| CliError::InvalidInput("--endpoint <URL> is required".to_owned()))?;
    let token = resolve_token(cli.token, cli.token_file)?;
    let client = CtrlClient::new_with_pqc(endpoint, token, cli.ca_cert.as_deref(), cli.pqc_strict)?;

    match cli.command {
        Command::Apply { file } => {
            let manifest = ApplyManifest::from_file(&file)?;
            let base_dir = file
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| std::path::Path::new("."));
            let report = client.apply_manifest(manifest, base_dir).await?;
            if cli.json {
                write_json(out, &report)?;
            } else {
                writeln!(
                    out,
                    "applied tenants={} upstreams={} waf_profiles={} certs={} sites={} dns_zones={} dns_records={} gslb_pools={} geo_overrides={} revision={}",
                    report.tenants_applied,
                    report.upstreams_applied,
                    report.waf_profiles_applied,
                    report.certs_applied,
                    report.sites_applied,
                    report.dns_zones_applied,
                    report.dns_records_applied,
                    report.gslb_pools_applied,
                    report.geo_overrides_applied,
                    report
                        .latest_revision
                        .map_or_else(|| "-".to_owned(), |r| r.to_string())
                )?;
                for (pool, id) in &report.origin_clients {
                    writeln!(out, "{pool}\t{id}")?;
                }
                for (name, id) in &report.automatic_https {
                    writeln!(out, "{name}\t{id}")?;
                }
            }
        }
        Command::Nodes(nodes) => match nodes.command {
            NodesCommand::Token(tok) => match tok.command {
                NodesTokenCommand::Create {
                    node_id,
                    role,
                    ttl_secs,
                } => {
                    let resp = client
                        .create_join_token(node_id.map(NodeId::new), role, Some(ttl_secs))
                        .await?;
                    if cli.json {
                        write_json(out, &resp)?;
                    } else {
                        writeln!(
                            out,
                            "token_id={} node_id={} role={} expires_at_ms={} join_token={}",
                            resp.info.token_id,
                            resp.info.node_id.as_ref().map_or("-", NodeId::as_str),
                            resp.info.role,
                            resp.info.expires_at_ms,
                            resp.join_token.expose_secret()
                        )?;
                    }
                }
            },
            NodesCommand::List => {
                let list = client.list_nodes().await?;
                if cli.json {
                    write_json(out, &list)?;
                } else if list.is_empty() {
                    writeln!(out, "no enrolled nodes")?;
                } else {
                    for n in list {
                        writeln!(
                            out,
                            "{}\trole={}\tconnected={}\trev={}\tuptime_s={}\tactive_conns={}\tfingerprint={}\trevoked={}",
                            n.node_id,
                            n.role,
                            n.connected,
                            n.applied_rev,
                            n.uptime_secs,
                            n.active_conns,
                            n.certificate_fingerprint.as_deref().unwrap_or("-"),
                            n.certificate_revoked
                        )?;
                    }
                }
            }
            NodesCommand::RevokeCert {
                node_id,
                fingerprint,
            } => write_json(
                out,
                &client
                    .revoke_node_cert(&NodeId::new(node_id), &fingerprint)
                    .await?,
            )?,
            NodesCommand::RenewCert { node_id } => {
                let resp = client.renew_node_cert(&NodeId::new(node_id)).await?;
                if cli.json {
                    write_json(out, &resp)?;
                } else {
                    writeln!(
                        out,
                        "node={} renewal_requested={}",
                        resp.node_id, resp.renewal_requested
                    )?;
                }
            }
        },
        Command::Purge {
            site,
            kind,
            mode,
            target,
        } => {
            let purge_kind = build_purge_kind(kind, target)?;
            let purge_mode = match mode {
                CliPurgeMode::Delete => PurgeMode::Delete,
                CliPurgeMode::Expire => PurgeMode::Expire,
            };
            let resp = client
                .purge(SiteId::new(site), purge_kind, purge_mode)
                .await?;
            if cli.json {
                write_json(out, &resp)?;
            } else {
                writeln!(
                    out,
                    "purge id={} site={} revision={}",
                    resp.purge.id, resp.purge.site_id, resp.revision
                )?;
            }
        }
        Command::Prefetch { site, urls } => {
            let resp = client.prefetch(SiteId::new(site), urls).await?;
            if cli.json {
                write_json(out, &resp)?;
            } else {
                writeln!(
                    out,
                    "prefetch id={} site={} urls={} revision={}",
                    resp.prefetch.id,
                    resp.prefetch.site_id,
                    resp.prefetch.urls.len(),
                    resp.revision
                )?;
            }
        }
        Command::Certs(certs) => match certs.command {
            CertsCommand::Status { id } => write_json(out, &client.certificate(&id, None).await?)?,
            CertsCommand::Renew { id, request_id } => write_json(
                out,
                &client
                    .certificate(&id, Some(CertificateAction::Renew { request_id }))
                    .await?,
            )?,
            CertsCommand::Revoke { id, fingerprint } => write_json(
                out,
                &client
                    .certificate(&id, Some(CertificateAction::Revoke { fingerprint }))
                    .await?,
            )?,
            CertsCommand::Rollback { id } => write_json(
                out,
                &client
                    .certificate(&id, Some(CertificateAction::Rollback))
                    .await?,
            )?,
            CertsCommand::Resolve {
                id,
                operation,
                order_url,
            } => write_json(
                out,
                &client
                    .certificate(
                        &id,
                        Some(CertificateAction::Resolve {
                            operation,
                            order_url,
                        }),
                    )
                    .await?,
            )?,
            CertsCommand::Adopt {
                id,
                fingerprint,
                challenge,
                account_key_algorithm,
            } => write_json(
                out,
                &client
                    .certificate(
                        &id,
                        Some(CertificateAction::Adopt {
                            fingerprint,
                            challenge: serde_json::from_value(serde_json::Value::String(challenge))
                                .map_err(|e| CliError::InvalidInput(e.to_string()))?,
                            account_key_algorithm,
                        }),
                    )
                    .await?,
            )?,
            CertsCommand::Trust {
                tenant,
                crl,
                origins,
            } => {
                let trust = client.tenant_trust(&tenant, origins).await?;
                if cli.json {
                    write_json(out, &trust)?;
                } else {
                    let pem = if crl { trust.crl_pem } else { trust.root_pem };
                    out.write_all(pem.as_bytes())?;
                }
            }
            CertsCommand::Issue {
                private,
                tenant,
                subjects,
                cert_id,
                challenge,
                directory_url,
                key_algorithm,
                account_key_algorithm,
            } => {
                let req = IssueCertRequest {
                    private,
                    tenant_id: Some(TenantId::new(tenant)),
                    cert_id: cert_id.map(CertId::new),
                    subjects,
                    directory_url,
                    challenge_type: challenge,
                    key_algorithm,
                    account_key_algorithm,
                };
                let resp = client.issue_cert(&req).await?;
                if cli.json {
                    write_json(out, &resp)?;
                } else {
                    writeln!(
                        out,
                        "issued cert={} tenant={} revision={} not_after_unix={}",
                        resp.certificate.id,
                        resp.certificate.tenant_id,
                        resp.revision,
                        resp.certificate.not_after_unix
                    )?;
                }
            }
            CertsCommand::Upload {
                tenant,
                chain,
                key,
                cert_id,
                subjects,
            } => {
                let chain_pem = fs::read_to_string(&chain)?;
                let key_pem = SecretText::new(fs::read_to_string(&key)?);
                let req = UploadCertRequest {
                    tenant_id: Some(TenantId::new(tenant)),
                    cert_id: cert_id.map(CertId::new),
                    subjects,
                    chain_pem,
                    key_pem,
                };
                let resp = client.upload_cert(&req).await?;
                if cli.json {
                    write_json(out, &resp)?;
                } else {
                    writeln!(
                        out,
                        "uploaded cert={} tenant={} revision={} not_after_unix={}",
                        resp.certificate.id,
                        resp.certificate.tenant_id,
                        resp.revision,
                        resp.certificate.not_after_unix
                    )?;
                }
            }
            CertsCommand::List { tenant } => {
                let list = client
                    .list_certs(tenant.map(TenantId::new).as_ref())
                    .await?;
                if cli.json {
                    write_json(out, &list)?;
                } else if list.is_empty() {
                    writeln!(out, "no certificates")?;
                } else {
                    for c in list {
                        writeln!(
                            out,
                            "{}\ttenant={}\tsource={:?}\tsubjects={}\tnot_after={}",
                            c.id,
                            c.tenant_id,
                            c.source,
                            c.subjects.join(","),
                            c.not_after_unix
                        )?;
                    }
                }
            }
        },
        Command::Waf(waf) => match waf.command {
            WafCommand::Query { site, node, limit } => {
                let events = client
                    .query_waf(
                        site.map(SiteId::new).as_ref(),
                        node.map(NodeId::new).as_ref(),
                        Some(limit),
                    )
                    .await?;
                if cli.json {
                    write_json(out, &events)?;
                } else if events.is_empty() {
                    writeln!(out, "no waf audit events")?;
                } else {
                    for ev in events {
                        writeln!(
                            out,
                            "{}\treceived_at_ms={}\t{}",
                            ev.node_id, ev.received_at_ms, ev.event
                        )?;
                    }
                }
            }
        },
        Command::Dns(dns) => execute_dns_cli(&client, dns, cli.json, out).await?,
        Command::Gslb(gslb) => execute_gslb_cli(&client, gslb, cli.json, out).await?,
        Command::Status => {
            let report = client.status().await?;
            if cli.json {
                write_json(out, &report)?;
            } else {
                writeln!(
                    out,
                    "status={} revision={} nodes={} metrics_sites={}",
                    report.health.status,
                    report.health.revision,
                    report
                        .nodes
                        .as_ref()
                        .map_or_else(|| "restricted".to_owned(), |n| n.len().to_string()),
                    report.metrics.sites.len()
                )?;
            }
        }
    }

    Ok(())
}

fn resolve_token(
    token: Option<String>,
    token_file: Option<PathBuf>,
) -> Result<SecretText, CliError> {
    if let Some(tok) = token {
        let trimmed = tok.trim();
        if trimmed.is_empty() {
            return Err(CliError::InvalidInput(
                "--token must not be empty".to_owned(),
            ));
        }
        return Ok(SecretText::new(trimmed.to_owned()));
    }
    if let Some(path) = token_file {
        let raw = Zeroizing::new(fs::read_to_string(&path)?);
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(CliError::InvalidInput(format!(
                "token file `{}` is empty",
                path.display()
            )));
        }
        return Ok(SecretText::new(trimmed.to_owned()));
    }
    Err(CliError::InvalidInput(
        "either --token <TOKEN> or --token-file <PATH> is required".to_owned(),
    ))
}

fn build_purge_kind(kind: CliPurgeKind, target: Option<String>) -> Result<PurgeKind, CliError> {
    match kind {
        CliPurgeKind::Exact => {
            let t = target.ok_or_else(|| {
                CliError::InvalidInput("--target <URL> is required for --kind exact".to_owned())
            })?;
            Ok(PurgeKind::ExactUrl(t))
        }
        CliPurgeKind::Prefix => {
            let t = target.ok_or_else(|| {
                CliError::InvalidInput("--target <PREFIX> is required for --kind prefix".to_owned())
            })?;
            Ok(PurgeKind::Prefix(t))
        }
        CliPurgeKind::Tag => {
            let t = target.ok_or_else(|| {
                CliError::InvalidInput("--target <TAG> is required for --kind tag".to_owned())
            })?;
            Ok(PurgeKind::CacheTag(t))
        }
        CliPurgeKind::Site => {
            if target.is_some() {
                return Err(CliError::InvalidInput(
                    "--target must not be provided with --kind site".to_owned(),
                ));
            }
            Ok(PurgeKind::EntireSite)
        }
    }
}

fn write_json<W: Write, T: serde::Serialize>(out: &mut W, value: &T) -> Result<(), CliError> {
    let pretty = serde_json::to_string_pretty(value)?;
    writeln!(out, "{pretty}")?;
    Ok(())
}

#[allow(clippy::too_many_lines)]
async fn execute_dns_cli<W: Write>(
    client: &CtrlClient,
    dns: DnsArgs,
    json: bool,
    out: &mut W,
) -> Result<(), CliError> {
    match dns.command {
        DnsCommand::Zone(z) => match z.command {
            DnsZoneCommand::List { tenant } => {
                let zones = client
                    .list_dns_zones(tenant.map(TenantId::new).as_ref())
                    .await?;
                if json {
                    write_json(out, &zones)?;
                } else if zones.is_empty() {
                    writeln!(out, "no dns zones")?;
                } else {
                    for zone in zones {
                        writeln!(
                            out,
                            "{}\torigin={}\ttenant={}\tdnssec={}\tenabled={}",
                            zone.id, zone.origin, zone.tenant_id, zone.dnssec_enabled, zone.enabled
                        )?;
                    }
                }
            }
            DnsZoneCommand::Upsert {
                file,
                id,
                tenant,
                origin,
                primary_ns,
                admin_mbox,
                ns_records,
                soa_serial,
                dnssec_enabled,
            } => {
                let req = if let Some(path) = file {
                    load_structured_file::<DnsZoneUpsertRequest>(&path)?
                } else {
                    let id = id.ok_or_else(|| {
                        CliError::InvalidInput("--id or --file is required".to_owned())
                    })?;
                    let origin = origin.ok_or_else(|| {
                        CliError::InvalidInput("--origin or --file is required".to_owned())
                    })?;
                    let primary_ns = primary_ns.ok_or_else(|| {
                        CliError::InvalidInput("--primary-ns or --file is required".to_owned())
                    })?;
                    let admin_mbox = admin_mbox.ok_or_else(|| {
                        CliError::InvalidInput("--admin-mbox or --file is required".to_owned())
                    })?;
                    DnsZoneUpsertRequest {
                        id: DnsZoneId::new(id),
                        tenant_id: tenant.map(TenantId::new),
                        origin,
                        primary_ns,
                        admin_mbox,
                        soa_serial,
                        refresh_secs: 3600,
                        retry_secs: 600,
                        expire_secs: 86_400,
                        minimum_ttl_secs: 60,
                        ns_records,
                        dnssec_enabled,
                        enabled: true,
                    }
                };
                let resp = client.upsert_dns_zone(&req).await?;
                if json {
                    write_json(out, &resp)?;
                } else {
                    writeln!(
                        out,
                        "zone={} origin={} revision={}",
                        resp.item.id, resp.item.origin, resp.revision
                    )?;
                }
            }
            DnsZoneCommand::Delete { zone_id } => {
                let resp = client.delete_dns_zone(&DnsZoneId::new(zone_id)).await?;
                if json {
                    write_json(out, &resp)?;
                } else {
                    writeln!(
                        out,
                        "deleted={} id={} revision={}",
                        resp.deleted,
                        resp.id,
                        resp.revision
                            .map_or_else(|| "-".to_owned(), |r| r.to_string())
                    )?;
                }
            }
        },
        DnsCommand::Record(r) => match r.command {
            DnsRecordCommand::List { zone, tenant } => {
                let records = client
                    .list_dns_records(&DnsZoneId::new(zone), tenant.map(TenantId::new).as_ref())
                    .await?;
                if json {
                    write_json(out, &records)?;
                } else if records.is_empty() {
                    writeln!(out, "no dns records")?;
                } else {
                    for rec in records {
                        writeln!(
                            out,
                            "{}\tzone={}\tname={}\tttl={}\tenabled={}",
                            rec.id, rec.zone_id, rec.name, rec.ttl, rec.enabled
                        )?;
                    }
                }
            }
            DnsRecordCommand::Upsert {
                file,
                zone,
                id,
                tenant,
                name,
                ttl,
                record_type,
                value,
                data_json,
                geo_view,
            } => {
                let (zone_id, req) = if let Some(path) = file {
                    let spec = load_structured_file::<DnsRecordApplySpec>(&path)?;
                    spec.into_request()
                } else {
                    let zone = zone.ok_or_else(|| {
                        CliError::InvalidInput("--zone or --file is required".to_owned())
                    })?;
                    let id = id.ok_or_else(|| {
                        CliError::InvalidInput("--id or --file is required".to_owned())
                    })?;
                    let name = name.ok_or_else(|| {
                        CliError::InvalidInput("--name or --file is required".to_owned())
                    })?;
                    let data = if let Some(raw_json) = data_json {
                        serde_json::from_str::<DnsRecordData>(&raw_json)?
                    } else {
                        let rtype = record_type.ok_or_else(|| {
                            CliError::InvalidInput(
                                "--type + --value, --data-json, or --file is required".to_owned(),
                            )
                        })?;
                        let val = value.ok_or_else(|| {
                            CliError::InvalidInput("--value is required with --type".to_owned())
                        })?;
                        parse_simple_record_data(&rtype, &val)?
                    };
                    (
                        DnsZoneId::new(zone),
                        DnsRecordUpsertRequest {
                            id: DnsRecordId::new(id),
                            tenant_id: tenant.map(TenantId::new),
                            name,
                            ttl,
                            geo_view,
                            asn_filter: Vec::new(),
                            enabled: true,
                            data,
                        },
                    )
                };
                let resp = client.upsert_dns_record(&zone_id, &req).await?;
                if json {
                    write_json(out, &resp)?;
                } else {
                    writeln!(
                        out,
                        "record={} zone={} name={} revision={}",
                        resp.item.id, resp.item.zone_id, resp.item.name, resp.revision
                    )?;
                }
            }
            DnsRecordCommand::Delete { record_id } => {
                let resp = client
                    .delete_dns_record(&DnsRecordId::new(record_id))
                    .await?;
                if json {
                    write_json(out, &resp)?;
                } else {
                    writeln!(
                        out,
                        "deleted={} id={} revision={}",
                        resp.deleted,
                        resp.id,
                        resp.revision
                            .map_or_else(|| "-".to_owned(), |r| r.to_string())
                    )?;
                }
            }
        },
        DnsCommand::Dnssec(sec) => match sec.command {
            DnsDnssecCommand::Enable { zone_id, rotate } => {
                let resp = client
                    .enable_zone_dnssec(&DnsZoneId::new(zone_id), rotate)
                    .await?;
                if json {
                    write_json(out, &resp)?;
                } else {
                    writeln!(
                        out,
                        "zone={} dnssec_enabled={} revision={} keys={}",
                        resp.zone.id,
                        resp.zone.dnssec_enabled,
                        resp.revision,
                        resp.key_ids.join(",")
                    )?;
                    for ds in &resp.ds_records {
                        writeln!(out, "DS\t{}", ds.ds_rdata_text)?;
                    }
                }
            }
            DnsDnssecCommand::Ds { zone_id } => {
                let resp = client.get_zone_dnssec_ds(&DnsZoneId::new(zone_id)).await?;
                if json {
                    write_json(out, &resp)?;
                } else if resp.ds_records.is_empty() {
                    writeln!(out, "no active DS records for zone {}", resp.zone_id)?;
                } else {
                    for ds in &resp.ds_records {
                        writeln!(out, "{}\t{}", resp.origin, ds.ds_rdata_text)?;
                    }
                }
            }
        },
        DnsCommand::GeoOverride(ov) => match ov.command {
            DnsGeoOverrideCommand::List => {
                let list = client.list_geo_overrides().await?;
                if json {
                    write_json(out, &list)?;
                } else if list.is_empty() {
                    writeln!(out, "no geo-overrides")?;
                } else {
                    for r in list {
                        writeln!(
                            out,
                            "{}\tcidr={}\tcountry={}\tasn={}",
                            r.id,
                            r.cidr,
                            r.country.as_deref().unwrap_or("-"),
                            r.asn.map_or_else(|| "-".to_owned(), |a| a.to_string())
                        )?;
                    }
                }
            }
            DnsGeoOverrideCommand::Upsert {
                file,
                id,
                cidr,
                country,
                region,
                asn,
                isp_tag,
            } => {
                let req = if let Some(path) = file {
                    load_structured_file::<GeoOverrideUpsertRequest>(&path)?
                } else {
                    let id = id.ok_or_else(|| {
                        CliError::InvalidInput("--id or --file is required".to_owned())
                    })?;
                    let cidr = cidr.ok_or_else(|| {
                        CliError::InvalidInput("--cidr or --file is required".to_owned())
                    })?;
                    GeoOverrideUpsertRequest {
                        id,
                        cidr,
                        country,
                        region,
                        asn,
                        isp_tag,
                        lat_e7: None,
                        lon_e7: None,
                    }
                };
                let resp = client.upsert_geo_override(&req).await?;
                if json {
                    write_json(out, &resp)?;
                } else {
                    writeln!(
                        out,
                        "geo_override={} cidr={} revision={}",
                        resp.item.id, resp.item.cidr, resp.revision
                    )?;
                }
            }
            DnsGeoOverrideCommand::Delete { id } => {
                let resp = client.delete_geo_override(&id).await?;
                if json {
                    write_json(out, &resp)?;
                } else {
                    writeln!(
                        out,
                        "deleted={} id={} revision={}",
                        resp.deleted,
                        resp.id,
                        resp.revision
                            .map_or_else(|| "-".to_owned(), |r| r.to_string())
                    )?;
                }
            }
        },
    }
    Ok(())
}

#[allow(clippy::too_many_lines)]
async fn execute_gslb_cli<W: Write>(
    client: &CtrlClient,
    gslb: GslbArgs,
    json: bool,
    out: &mut W,
) -> Result<(), CliError> {
    match gslb.command {
        GslbCommand::Pool(pool) => match pool.command {
            GslbPoolCommand::List { tenant } => {
                let list = client
                    .list_gslb_pools(tenant.map(TenantId::new).as_ref())
                    .await?;
                if json {
                    write_json(out, &list)?;
                } else if list.is_empty() {
                    writeln!(out, "no gslb pools")?;
                } else {
                    for p in list {
                        writeln!(
                            out,
                            "{}\ttenant={}\tendpoints={}\tttl={}",
                            p.id,
                            p.tenant_id,
                            p.endpoints.len(),
                            p.ttl_secs
                        )?;
                    }
                }
            }
            GslbPoolCommand::Upsert {
                file,
                id,
                tenant,
                endpoints_json,
                backup_pool,
                max_answers,
                ttl,
            } => {
                let req = if let Some(path) = file {
                    load_structured_file::<GslbPoolUpsertRequest>(&path)?
                } else {
                    let id = id.ok_or_else(|| {
                        CliError::InvalidInput("--id or --file is required".to_owned())
                    })?;
                    let ep_json = endpoints_json.ok_or_else(|| {
                        CliError::InvalidInput("--endpoints-json or --file is required".to_owned())
                    })?;
                    let endpoints: Vec<GslbEndpoint> = serde_json::from_str(&ep_json)?;
                    GslbPoolUpsertRequest {
                        id: GslbPoolId::new(id),
                        tenant_id: tenant.map(TenantId::new),
                        endpoints,
                        backup_pool_id: backup_pool.map(GslbPoolId::new),
                        max_answers,
                        ttl_secs: ttl,
                        overload_threshold_bps: 9000,
                        error_5xx_threshold_bps: 1000,
                        health_check: HealthCheckConfig::default(),
                        fail_open: true,
                    }
                };
                let resp = client.upsert_gslb_pool(&req).await?;
                if json {
                    write_json(out, &resp)?;
                } else {
                    writeln!(
                        out,
                        "gslb_pool={} endpoints={} revision={}",
                        resp.item.id,
                        resp.item.endpoints.len(),
                        resp.revision
                    )?;
                }
            }
            GslbPoolCommand::Delete { pool_id } => {
                let resp = client.delete_gslb_pool(&GslbPoolId::new(pool_id)).await?;
                if json {
                    write_json(out, &resp)?;
                } else {
                    writeln!(
                        out,
                        "deleted={} id={} revision={}",
                        resp.deleted,
                        resp.id,
                        resp.revision
                            .map_or_else(|| "-".to_owned(), |r| r.to_string())
                    )?;
                }
            }
        },
        GslbCommand::Health { tenant } => {
            let health = client
                .get_gslb_health(tenant.map(TenantId::new).as_ref())
                .await?;
            if json {
                write_json(out, &health)?;
            } else if health.endpoints.is_empty() {
                writeln!(out, "no gslb endpoints")?;
            } else {
                for ep in &health.endpoints {
                    writeln!(
                        out,
                        "pool={}\tep={}\thealthy={}\tactive_conns={}/{}\t5xx_bps={}\trtt_ms={}",
                        ep.pool_id,
                        ep.endpoint_id,
                        ep.healthy,
                        ep.active_conns,
                        ep.max_conns,
                        ep.error_5xx_rate_bps,
                        ep.rtt_ms
                    )?;
                }
            }
        }
    }
    Ok(())
}

fn parse_simple_record_data(rtype: &str, value: &str) -> Result<DnsRecordData, CliError> {
    match rtype.trim().to_ascii_uppercase().as_str() {
        "A" => {
            let ip: Ipv4Addr = value
                .trim()
                .parse()
                .map_err(|_| CliError::InvalidInput(format!("invalid IPv4 address `{value}`")))?;
            Ok(DnsRecordData::A(ip))
        }
        "AAAA" => {
            let ip: Ipv6Addr = value
                .trim()
                .parse()
                .map_err(|_| CliError::InvalidInput(format!("invalid IPv6 address `{value}`")))?;
            Ok(DnsRecordData::AAAA(ip))
        }
        "CNAME" => Ok(DnsRecordData::CNAME(value.trim().to_owned())),
        "NS" => Ok(DnsRecordData::NS(value.trim().to_owned())),
        "TXT" => Ok(DnsRecordData::TXT(vec![value.to_owned()])),
        other => Err(CliError::InvalidInput(format!(
            "unsupported --type `{other}`; use A, AAAA, CNAME, NS, TXT, or pass --data-json"
        ))),
    }
}

fn load_structured_file<T: DeserializeOwned>(path: &Path) -> Result<T, CliError> {
    let raw = fs::read_to_string(path)?;
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);
    match ext.as_deref() {
        Some("json") => Ok(serde_json::from_str(&raw)?),
        Some("toml") => Ok(toml::from_str(&raw)?),
        Some("yaml" | "yml") => {
            serde_saphyr::from_str(&raw).map_err(|e| CliError::Yaml(e.to_string()))
        }
        _ => Err(CliError::InvalidInput(format!(
            "unsupported file extension for `{}`; expected .json, .toml, .yaml, or .yml",
            path.display()
        ))),
    }
}

//! Typed HTTP/HTTPS client for `nozdormu-ctrl-api` backed by `reqwest` (`rustls-no-provider`
//! + `aws-lc-rs`, zero environment variable reads).

use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use nozdormu_ctrl_api::ApiErrorBody;
use nozdormu_ctrl_api::dto::{
    CertMutationResponse, CertSummaryDto, CertificateAction, CertificateStatus,
    CreateJoinTokenRequest, CreateJoinTokenResponse, DeleteRevisionResponse,
    DnsRecordUpsertRequest, DnsZoneUpsertRequest, EnableDnssecRequest, EnableDnssecResponse,
    GeoOverrideUpsertRequest, GslbPoolUpsertRequest, HealthResponse, IssueCertRequest,
    MetricsSummaryResponse, PrefetchApiRequest, PrefetchApiResponse, PurgeApiRequest,
    PurgeApiResponse, RenewNodeCertResponse, SiteResponse, TenantTrustBundle, UploadCertRequest,
    UpsertRevisionResponse, UpstreamPoolResponse, WafAuditEventDto, ZoneDnssecDsResponse,
};
use nozdormu_proto::tls::provider_for_pqc_strict;
use nozdormu_proto::{
    DnsRecordConfig, DnsRecordId, DnsZoneConfig, DnsZoneId, GeoOverrideRule, GslbHealthSnapshot,
    GslbPoolConfig, GslbPoolId, NodeId, NodeStatusDto, PurgeKind, PurgeMode, SecretText, SiteId,
    TenantConfig, TenantId, WafProfileConfig,
};
use reqwest::{Method, StatusCode};
use rustls::client::WebPkiServerVerifier;
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject as _;
use rustls::{ClientConfig, RootCertStore};
use rustls_platform_verifier::Verifier;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use url::Url;

use crate::manifest::{ApplyManifest, ApplyReport, CliError};

/// Combined cluster status payload returned by `nozdormu-cli status`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClusterStatusReport {
    /// Control-plane `/healthz` response.
    pub health: HealthResponse,
    /// Enrolled edge nodes (`None` when authenticated with a non-admin token).
    pub nodes: Option<Vec<NodeStatusDto>>,
    /// Aggregated per-site metrics summary.
    pub metrics: MetricsSummaryResponse,
}

/// Authenticated REST client for `nozdormu-ctrl-api`.
#[derive(Clone)]
pub struct CtrlClient {
    base_url: Url,
    token: SecretText,
    http: reqwest::Client,
}

impl std::fmt::Debug for CtrlClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CtrlClient")
            .field("base_url", &self.base_url.as_str())
            .field("token", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

impl CtrlClient {
    /// Creates a new [`CtrlClient`] targeting `endpoint` with `token` and an optional custom
    /// PEM root CA file `ca_cert_path`, using post-quantum priority TLS key exchange
    /// (`pqc_strict = false`).
    ///
    /// # Errors
    ///
    /// Returns [`CliError`] if `endpoint` is invalid, `ca_cert_path` cannot be parsed, or
    /// `reqwest`/`rustls` setup fails.
    pub fn new(
        endpoint: &str,
        token: SecretText,
        ca_cert_path: Option<&Path>,
    ) -> Result<Self, CliError> {
        Self::new_with_pqc(endpoint, token, ca_cert_path, false)
    }

    /// Creates a new [`CtrlClient`] targeting `endpoint` with `token`, an optional custom PEM
    /// root CA file `ca_cert_path`, and configurable `pqc_strict` TLS key-exchange policy.
    ///
    /// # Errors
    ///
    /// Returns [`CliError`] if `endpoint` is invalid, `ca_cert_path` cannot be parsed, or
    /// `reqwest`/`rustls` setup fails.
    pub fn new_with_pqc(
        endpoint: &str,
        token: SecretText,
        ca_cert_path: Option<&Path>,
        pqc_strict: bool,
    ) -> Result<Self, CliError> {
        let base_url = Url::parse(endpoint).map_err(|e| {
            CliError::InvalidInput(format!("invalid endpoint URL `{endpoint}`: {e}"))
        })?;

        let provider = provider_for_pqc_strict(pqc_strict);
        let tls_config = if let Some(path) = ca_cert_path {
            let pem = fs::read(path)?;
            let certs = CertificateDer::pem_slice_iter(&pem)
                .collect::<Result<Vec<CertificateDer<'static>>, _>>()
                .map_err(|e| {
                    CliError::Tls(format!(
                        "invalid CA certificate PEM `{}`: {e}",
                        path.display()
                    ))
                })?;
            if certs.is_empty() {
                return Err(CliError::Tls(format!(
                    "CA certificate file `{}` contained zero certificates",
                    path.display()
                )));
            }
            let mut roots = RootCertStore::empty();
            for cert in certs {
                roots
                    .add(cert)
                    .map_err(|e| CliError::Tls(format!("invalid CA certificate: {e}")))?;
            }
            let verifier =
                WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone())
                    .build()
                    .map_err(|e| CliError::Tls(format!("failed to build TLS verifier: {e}")))?;
            ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(|e| CliError::Tls(format!("TLS protocol setup failed: {e}")))?
                .dangerous()
                .with_custom_certificate_verifier(verifier)
                .with_no_client_auth()
        } else {
            let verifier = Arc::new(
                Verifier::new(provider.clone())
                    .map_err(|e| CliError::Tls(format!("platform TLS verifier error: {e}")))?,
            );
            ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(|e| CliError::Tls(format!("TLS protocol setup failed: {e}")))?
                .dangerous()
                .with_custom_certificate_verifier(verifier)
                .with_no_client_auth()
        };

        let http = reqwest::Client::builder()
            .no_proxy()
            .tls_backend_preconfigured(tls_config)
            .timeout(Duration::from_secs(30))
            .build()?;

        Ok(Self {
            base_url,
            token,
            http,
        })
    }

    /// Declaratively applies tenants, upstreams, WAF profiles, custom certificates, and sites in
    /// dependency order.
    ///
    /// # Errors
    ///
    /// Returns [`CliError`] if resolving file references or any API call fails.
    pub async fn apply_manifest(
        &self,
        manifest: ApplyManifest,
        base_dir: &Path,
    ) -> Result<ApplyReport, CliError> {
        let mut latest_revision = None;

        let mut tenants_applied = 0usize;
        for tenant in manifest.tenants {
            let _: TenantConfig = self
                .send_json(Method::POST, "/api/v1/tenants", Some(&tenant))
                .await?;
            tenants_applied += 1;
        }

        let mut upstreams_applied = 0usize;
        let mut origin_clients = std::collections::BTreeMap::new();
        for upstream in manifest.upstreams {
            let resp: UpsertRevisionResponse<UpstreamPoolResponse> = self
                .send_json(Method::POST, "/api/v1/upstreams", Some(&upstream))
                .await?;
            latest_revision = Some(resp.revision);
            if let Some(id) = resp.item.origin_mtls.and_then(|tls| tls.managed) {
                origin_clients.insert(resp.item.id, id);
            } else {
                origin_clients.remove(&resp.item.id);
            }
            upstreams_applied += 1;
        }

        let mut waf_profiles_applied = 0usize;
        for waf in manifest.waf_profiles {
            let req = waf.into_request(base_dir)?;
            let resp: UpsertRevisionResponse<WafProfileConfig> = self
                .send_json(Method::POST, "/api/v1/waf-profiles", Some(&req))
                .await?;
            latest_revision = Some(resp.revision);
            waf_profiles_applied += 1;
        }

        let mut certs_applied = 0usize;
        for cert in manifest.certs {
            let req = cert.into_request(base_dir)?;
            let resp: CertMutationResponse = self
                .send_json(Method::POST, "/api/v1/certs/upload", Some(&req))
                .await?;
            latest_revision = Some(resp.revision);
            certs_applied += 1;
        }

        let mut automatic_https = std::collections::BTreeMap::new();
        let mut sites_applied = 0usize;
        for site in manifest.sites {
            let resp: UpsertRevisionResponse<SiteResponse> = self
                .send_json(Method::POST, "/api/v1/sites", Some(&site))
                .await?;
            latest_revision = Some(resp.revision);
            automatic_https.extend(resp.item.automatic_https);
            sites_applied += 1;
        }

        let mut geo_overrides_applied = 0usize;
        for rule in manifest.geo_overrides {
            let resp = self.upsert_geo_override(&rule).await?;
            latest_revision = Some(resp.revision);
            geo_overrides_applied += 1;
        }

        let mut gslb_pools_applied = 0usize;
        for pool in manifest.gslb_pools {
            let resp = self.upsert_gslb_pool(&pool).await?;
            latest_revision = Some(resp.revision);
            gslb_pools_applied += 1;
        }

        let mut dns_zones_applied = 0usize;
        for zone in manifest.dns_zones {
            let resp = self.upsert_dns_zone(&zone).await?;
            latest_revision = Some(resp.revision);
            dns_zones_applied += 1;
        }

        let mut dns_records_applied = 0usize;
        for record_spec in manifest.dns_records {
            let (zone_id, req) = record_spec.into_request();
            let resp = self.upsert_dns_record(&zone_id, &req).await?;
            latest_revision = Some(resp.revision);
            dns_records_applied += 1;
        }

        Ok(ApplyReport {
            origin_clients,
            automatic_https,
            tenants_applied,
            upstreams_applied,
            waf_profiles_applied,
            certs_applied,
            sites_applied,
            dns_zones_applied,
            dns_records_applied,
            gslb_pools_applied,
            geo_overrides_applied,
            latest_revision,
        })
    }

    /// Creates a single-use node enrollment join token (`POST /api/v1/nodes/join-tokens`).
    ///
    /// # Errors
    ///
    /// Returns [`CliError`] if the API call fails.
    pub async fn create_join_token(
        &self,
        node_id: Option<NodeId>,
        role: nozdormu_proto::NodeRole,
        ttl_secs: Option<u64>,
    ) -> Result<CreateJoinTokenResponse, CliError> {
        self.send_json(
            Method::POST,
            "/api/v1/nodes/join-tokens",
            Some(&CreateJoinTokenRequest {
                node_id,
                role,
                ttl_secs,
            }),
        )
        .await
    }

    /// Lists enrolled edge nodes (`GET /api/v1/nodes`).
    ///
    /// # Errors
    ///
    /// Returns [`CliError`] if the API call fails.
    pub async fn list_nodes(&self) -> Result<Vec<NodeStatusDto>, CliError> {
        self.send_json::<(), _>(Method::GET, "/api/v1/nodes", None)
            .await
    }

    #[doc = "Withdraw an exact node certificate and its unconfirmed successor."]
    #[doc = "# Errors"]
    #[doc = "Returns a controller or network error if revocation fails."]
    pub async fn revoke_node_cert(
        &self,
        node_id: &NodeId,
        fingerprint: &str,
    ) -> Result<NodeStatusDto, CliError> {
        let mut url = self.endpoint_url("/api/v1/nodes")?;
        url.path_segments_mut()
            .map_err(|()| CliError::InvalidInput("invalid base URL".into()))?
            .extend([node_id.as_str(), "certs", fingerprint]);
        self.send_url::<(), _>(Method::DELETE, url, None).await
    }

    /// Rotates the mTLS certificate for an enrolled edge node (`POST /api/v1/nodes/{id}/renew-cert`).
    ///
    /// # Errors
    ///
    /// Returns [`CliError`] if the API call fails.
    pub async fn renew_node_cert(
        &self,
        node_id: &NodeId,
    ) -> Result<RenewNodeCertResponse, CliError> {
        let path = format!("/api/v1/nodes/{}/renew-cert", node_id.as_str());
        self.send_json::<(), _>(Method::POST, &path, None).await
    }

    /// Dispatches a cache purge (`POST /api/v1/purge`).
    ///
    /// # Errors
    ///
    /// Returns [`CliError`] if the API call fails.
    pub async fn purge(
        &self,
        site_id: SiteId,
        kind: PurgeKind,
        mode: PurgeMode,
    ) -> Result<PurgeApiResponse, CliError> {
        self.send_json(
            Method::POST,
            "/api/v1/purge",
            Some(&PurgeApiRequest {
                site_id,
                kind,
                mode,
            }),
        )
        .await
    }

    /// Dispatches a background cache prefetch (`POST /api/v1/prefetch`).
    ///
    /// # Errors
    ///
    /// Returns [`CliError`] if the API call fails.
    pub async fn prefetch(
        &self,
        site_id: SiteId,
        urls: Vec<String>,
    ) -> Result<PrefetchApiResponse, CliError> {
        self.send_json(
            Method::POST,
            "/api/v1/prefetch",
            Some(&PrefetchApiRequest { site_id, urls }),
        )
        .await
    }

    #[doc = "Get a binding or apply a single lifecycle operation."]
    #[doc = "# Errors"]
    #[doc = "Returns an error if the controller rejects the request."]
    pub async fn certificate(
        &self,
        id: &str,
        action: Option<CertificateAction>,
    ) -> Result<CertificateStatus, CliError> {
        let mut url = self.endpoint_url("/api/v1/certs")?;
        url.path_segments_mut()
            .map_err(|()| CliError::InvalidInput("invalid base URL".into()))?
            .push(id);
        let method = if action.is_some() {
            Method::POST
        } else {
            Method::GET
        };
        self.send_url(method, url, action.as_ref()).await
    }

    #[doc = "Export private trust and revocation data for one tenant."]
    #[doc = "# Errors"]
    #[doc = "Returns an error if the authority does not exist or access is denied."]
    pub async fn tenant_trust(
        &self,
        tenant: &str,
        origins: bool,
    ) -> Result<TenantTrustBundle, CliError> {
        let mut url = self.endpoint_url("/api/v1/tenants")?;
        url.path_segments_mut()
            .map_err(|()| CliError::InvalidInput("invalid base URL".into()))?
            .extend([
                tenant,
                if origins {
                    "origin-trust"
                } else {
                    "site-trust"
                },
            ]);
        self.send_url::<(), _>(Method::GET, url, None).await
    }

    #[doc = "Ensure a private or public certificate."]
    ///
    /// # Errors
    ///
    /// Returns [`CliError`] if the API call fails.
    pub async fn issue_cert(
        &self,
        req: &IssueCertRequest,
    ) -> Result<CertMutationResponse, CliError> {
        self.send_json(Method::POST, "/api/v1/certs/issue", Some(req))
            .await
    }

    /// Uploads a custom PEM certificate bundle (`POST /api/v1/certs/upload`).
    ///
    /// # Errors
    ///
    /// Returns [`CliError`] if the API call fails.
    pub async fn upload_cert(
        &self,
        req: &UploadCertRequest,
    ) -> Result<CertMutationResponse, CliError> {
        self.send_json(Method::POST, "/api/v1/certs/upload", Some(req))
            .await
    }

    /// Lists TLS certificates (`GET /api/v1/certs`).
    ///
    /// # Errors
    ///
    /// Returns [`CliError`] if the API call fails.
    pub async fn list_certs(
        &self,
        tenant_id: Option<&TenantId>,
    ) -> Result<Vec<CertSummaryDto>, CliError> {
        let mut url = self.endpoint_url("/api/v1/certs")?;
        if let Some(tid) = tenant_id {
            url.query_pairs_mut().append_pair("tenant_id", tid.as_str());
        }
        self.send_url::<(), _>(Method::GET, url, None).await
    }

    /// Queries WAF OCSF audit events (`GET /api/v1/audit/waf`).
    ///
    /// # Errors
    ///
    /// Returns [`CliError`] if the API call fails.
    pub async fn query_waf(
        &self,
        site_id: Option<&SiteId>,
        node_id: Option<&NodeId>,
        limit: Option<usize>,
    ) -> Result<Vec<WafAuditEventDto>, CliError> {
        let mut url = self.endpoint_url("/api/v1/audit/waf")?;
        {
            let mut pairs = url.query_pairs_mut();
            if let Some(sid) = site_id {
                pairs.append_pair("site_id", sid.as_str());
            }
            if let Some(nid) = node_id {
                pairs.append_pair("node_id", nid.as_str());
            }
            if let Some(lim) = limit {
                pairs.append_pair("limit", &lim.to_string());
            }
        }
        self.send_url::<(), _>(Method::GET, url, None).await
    }

    /// Queries control-plane health, nodes (when admin), and metrics summary.
    ///
    /// # Errors
    ///
    /// Returns [`CliError`] if `/healthz` or `/api/v1/metrics/summary` fails.
    pub async fn status(&self) -> Result<ClusterStatusReport, CliError> {
        let health: HealthResponse = self.send_unauth_get("/healthz").await?;
        let nodes = match self.list_nodes().await {
            Ok(list) => Some(list),
            Err(CliError::Api { status: 403, .. }) => None,
            Err(err) => return Err(err),
        };
        let metrics: MetricsSummaryResponse = self
            .send_json::<(), _>(Method::GET, "/api/v1/metrics/summary", None)
            .await?;
        Ok(ClusterStatusReport {
            health,
            nodes,
            metrics,
        })
    }

    /// Lists authoritative DNS zones (`GET /api/v1/dns/zones`).
    ///
    /// # Errors
    ///
    /// Returns [`CliError`] if the API call fails.
    pub async fn list_dns_zones(
        &self,
        tenant_id: Option<&TenantId>,
    ) -> Result<Vec<DnsZoneConfig>, CliError> {
        let mut url = self.endpoint_url("/api/v1/dns/zones")?;
        if let Some(tid) = tenant_id {
            url.query_pairs_mut().append_pair("tenant_id", tid.as_str());
        }
        self.send_url::<(), _>(Method::GET, url, None).await
    }

    /// Creates or updates an authoritative DNS zone (`POST /api/v1/dns/zones`).
    ///
    /// # Errors
    ///
    /// Returns [`CliError`] if the API call fails.
    pub async fn upsert_dns_zone(
        &self,
        req: &DnsZoneUpsertRequest,
    ) -> Result<UpsertRevisionResponse<DnsZoneConfig>, CliError> {
        self.send_json(Method::POST, "/api/v1/dns/zones", Some(req))
            .await
    }

    /// Deletes an authoritative DNS zone (`DELETE /api/v1/dns/zones/{id}`).
    ///
    /// # Errors
    ///
    /// Returns [`CliError`] if the API call fails.
    pub async fn delete_dns_zone(
        &self,
        zone_id: &DnsZoneId,
    ) -> Result<DeleteRevisionResponse, CliError> {
        let path = format!("/api/v1/dns/zones/{}", zone_id.as_str());
        self.send_json::<(), _>(Method::DELETE, &path, None).await
    }

    /// Lists authoritative DNS records in a zone (`GET /api/v1/dns/zones/{zone_id}/records`).
    ///
    /// # Errors
    ///
    /// Returns [`CliError`] if the API call fails.
    pub async fn list_dns_records(
        &self,
        zone_id: &DnsZoneId,
        tenant_id: Option<&TenantId>,
    ) -> Result<Vec<DnsRecordConfig>, CliError> {
        let mut url =
            self.endpoint_url(&format!("/api/v1/dns/zones/{}/records", zone_id.as_str()))?;
        if let Some(tid) = tenant_id {
            url.query_pairs_mut().append_pair("tenant_id", tid.as_str());
        }
        self.send_url::<(), _>(Method::GET, url, None).await
    }

    /// Creates or updates an authoritative DNS record (`POST /api/v1/dns/zones/{zone_id}/records`).
    ///
    /// # Errors
    ///
    /// Returns [`CliError`] if the API call fails.
    pub async fn upsert_dns_record(
        &self,
        zone_id: &DnsZoneId,
        req: &DnsRecordUpsertRequest,
    ) -> Result<UpsertRevisionResponse<DnsRecordConfig>, CliError> {
        let path = format!("/api/v1/dns/zones/{}/records", zone_id.as_str());
        self.send_json(Method::POST, &path, Some(req)).await
    }

    /// Deletes an authoritative DNS record (`DELETE /api/v1/dns/records/{id}`).
    ///
    /// # Errors
    ///
    /// Returns [`CliError`] if the API call fails.
    pub async fn delete_dns_record(
        &self,
        record_id: &DnsRecordId,
    ) -> Result<DeleteRevisionResponse, CliError> {
        let path = format!("/api/v1/dns/records/{}", record_id.as_str());
        self.send_json::<(), _>(Method::DELETE, &path, None).await
    }

    /// Enables or rotates `ECDSAP256SHA256` `DNSSEC` keys for a zone
    /// (`POST /api/v1/dns/zones/{zone_id}/dnssec/enable`).
    ///
    /// # Errors
    ///
    /// Returns [`CliError`] if the API call fails.
    pub async fn enable_zone_dnssec(
        &self,
        zone_id: &DnsZoneId,
        rotate: bool,
    ) -> Result<EnableDnssecResponse, CliError> {
        let path = format!("/api/v1/dns/zones/{}/dnssec/enable", zone_id.as_str());
        self.send_json(Method::POST, &path, Some(&EnableDnssecRequest { rotate }))
            .await
    }

    /// Exports `DS` (`SHA-256` Digest Type 2) records for a zone
    /// (`GET /api/v1/dns/zones/{zone_id}/dnssec/ds`).
    ///
    /// # Errors
    ///
    /// Returns [`CliError`] if the API call fails.
    pub async fn get_zone_dnssec_ds(
        &self,
        zone_id: &DnsZoneId,
    ) -> Result<ZoneDnssecDsResponse, CliError> {
        let path = format!("/api/v1/dns/zones/{}/dnssec/ds", zone_id.as_str());
        self.send_json::<(), _>(Method::GET, &path, None).await
    }

    /// Lists `GSLB` pools (`GET /api/v1/gslb/pools`).
    ///
    /// # Errors
    ///
    /// Returns [`CliError`] if the API call fails.
    pub async fn list_gslb_pools(
        &self,
        tenant_id: Option<&TenantId>,
    ) -> Result<Vec<GslbPoolConfig>, CliError> {
        let mut url = self.endpoint_url("/api/v1/gslb/pools")?;
        if let Some(tid) = tenant_id {
            url.query_pairs_mut().append_pair("tenant_id", tid.as_str());
        }
        self.send_url::<(), _>(Method::GET, url, None).await
    }

    /// Creates or updates a `GSLB` pool (`POST /api/v1/gslb/pools`).
    ///
    /// # Errors
    ///
    /// Returns [`CliError`] if the API call fails.
    pub async fn upsert_gslb_pool(
        &self,
        req: &GslbPoolUpsertRequest,
    ) -> Result<UpsertRevisionResponse<GslbPoolConfig>, CliError> {
        self.send_json(Method::POST, "/api/v1/gslb/pools", Some(req))
            .await
    }

    /// Deletes a `GSLB` pool (`DELETE /api/v1/gslb/pools/{id}`).
    ///
    /// # Errors
    ///
    /// Returns [`CliError`] if the API call fails.
    pub async fn delete_gslb_pool(
        &self,
        pool_id: &GslbPoolId,
    ) -> Result<DeleteRevisionResponse, CliError> {
        let path = format!("/api/v1/gslb/pools/{}", pool_id.as_str());
        self.send_json::<(), _>(Method::DELETE, &path, None).await
    }

    /// Queries the current control-plane `GSLB` health snapshot (`GET /api/v1/gslb/health`).
    ///
    /// # Errors
    ///
    /// Returns [`CliError`] if the API call fails.
    pub async fn get_gslb_health(
        &self,
        tenant_id: Option<&TenantId>,
    ) -> Result<GslbHealthSnapshot, CliError> {
        let mut url = self.endpoint_url("/api/v1/gslb/health")?;
        if let Some(tid) = tenant_id {
            url.query_pairs_mut().append_pair("tenant_id", tid.as_str());
        }
        self.send_url::<(), _>(Method::GET, url, None).await
    }

    /// Lists CIDR/ASN geo-override rules (`GET /api/v1/dns/geo-overrides`).
    ///
    /// # Errors
    ///
    /// Returns [`CliError`] if the API call fails.
    pub async fn list_geo_overrides(&self) -> Result<Vec<GeoOverrideRule>, CliError> {
        self.send_json::<(), _>(Method::GET, "/api/v1/dns/geo-overrides", None)
            .await
    }

    /// Creates or updates a CIDR/ASN geo-override rule (`POST /api/v1/dns/geo-overrides`).
    ///
    /// # Errors
    ///
    /// Returns [`CliError`] if the API call fails.
    pub async fn upsert_geo_override(
        &self,
        req: &GeoOverrideUpsertRequest,
    ) -> Result<UpsertRevisionResponse<GeoOverrideRule>, CliError> {
        self.send_json(Method::POST, "/api/v1/dns/geo-overrides", Some(req))
            .await
    }

    /// Deletes a CIDR/ASN geo-override rule (`DELETE /api/v1/dns/geo-overrides/{id}`).
    ///
    /// # Errors
    ///
    /// Returns [`CliError`] if the API call fails.
    pub async fn delete_geo_override(&self, id: &str) -> Result<DeleteRevisionResponse, CliError> {
        let path = format!("/api/v1/dns/geo-overrides/{id}");
        self.send_json::<(), _>(Method::DELETE, &path, None).await
    }

    fn endpoint_url(&self, path: &str) -> Result<Url, CliError> {
        self.base_url
            .join(path.trim_start_matches('/'))
            .map_err(|e| CliError::InvalidInput(format!("invalid API path `{path}`: {e}")))
    }

    async fn send_unauth_get<R: DeserializeOwned>(&self, path: &str) -> Result<R, CliError> {
        let url = self.endpoint_url(path)?;
        let resp = self.http.get(url).send().await?;
        parse_json_response(resp).await
    }

    async fn send_json<B: Serialize, R: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        body: Option<&B>,
    ) -> Result<R, CliError> {
        let url = self.endpoint_url(path)?;
        self.send_url(method, url, body).await
    }

    async fn send_url<B: Serialize, R: DeserializeOwned>(
        &self,
        method: Method,
        url: Url,
        body: Option<&B>,
    ) -> Result<R, CliError> {
        let mut req = self
            .http
            .request(method, url)
            .bearer_auth(self.token.expose_secret());
        if let Some(payload) = body {
            req = req.json(payload);
        }
        let resp = req.send().await?;
        parse_json_response(resp).await
    }
}

async fn parse_json_response<R: DeserializeOwned>(resp: reqwest::Response) -> Result<R, CliError> {
    let status = resp.status();
    let bytes = resp.bytes().await?;
    if !status.is_success() {
        let msg = serde_json::from_slice::<ApiErrorBody>(&bytes).map_or_else(
            |_| String::from_utf8_lossy(&bytes).into_owned(),
            |b| b.error,
        );
        return Err(CliError::Api {
            status: status.as_u16(),
            message: msg,
        });
    }
    if status == StatusCode::NO_CONTENT {
        return serde_json::from_slice(b"null").map_err(CliError::Json);
    }
    serde_json::from_slice(&bytes).map_err(CliError::Json)
}

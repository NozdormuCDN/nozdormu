# Automatic HTTPS

Point your hostname at Edge and start an HTTP origin on `127.0.0.1:8080`. Save the following as `gateway.toml` with your own hostname. For a local installation, use `localhost` as the name.

```toml
[reverse_proxy]
"app.example.com" = "127.0.0.1:8080"
```

```sh
nozdormu-edge --gateway-file gateway.toml --check
nozdormu-edge --gateway-file gateway.toml
```

Grant access to the displayed TCP ports and to UDP on the HTTPS port for HTTP/3. Persist the reported state directory. Give clients only the public root printed for a private site. The [site syntax, CA terms and DNS hook contract](https://github.com/NozdormuCDN/zilliax/blob/main/docs/automatic-https-261228.md) also apply to this entry point. [Edge compiler](../crates/nozdormu-gateway-file/src/schema.rs) · [Zilliax dependency](../Cargo.toml)

For a full gateway configuration use `[auto_tls]`. For standalone Edge use `[tls.auto_tls]`. Set `enabled = true` and supply `storage_dir`. Omit `domains` for separate identities or specify one authorized SAN group. Keep a single owner per state directory. Use `[features]` with `auto_tls = "off"` to disable local management. [Policy fields](../crates/nozdormu-gateway-ir/src/types.rs) · [Ownership](../crates/nozdormu-edge-acme/src/subsystem.rs)

For externally issued certificates, set `cert_path` and `key_path` in `[[certificates]]`. List each authorized name in `subjects`. Replace the pair together. A rejected pair can be repaired at the same paths without editing the gateway file. [File inputs](../crates/nozdormu-gateway-file/src/schema.rs) · [Reload](../crates/nozdormu-gateway-file/src/watcher.rs)

For standalone Edge, use `[[tls.certificates]]` for named identities. Use `[tls.fallback_cert]` or `[[tls.fallback_certs]]` for local defaults in any mode. Supply one identity per signature family for each binding. [Listener settings](../crates/nozdormu-edge/src/config.rs) · [Rotation](../crates/nozdormu-edge/src/runtime/credentials.rs)

Keep the TLS and HTTP/3 listeners reachable from the Edge process for each [activation check](../crates/nozdormu-gateway-l4/src/listener_manager.rs). Use the tenant, domain, name and state from the check with the Zilliax CLI. For example, inspect and renew a local site with a persistent request ID.

```sh
zilliax --state .zilliax --tenant standalone --domain sites status localhost
zilliax --state .zilliax --tenant standalone --domain sites renew localhost --request rotate-1
```

## Control plane

Back up the complete Ctrl store and the matching envelope key together. Treat managed bindings, deployment cursors and the Edge changelog as one recovery unit. [Binding ownership](../crates/nozdormu-ctrl-store/src/certificates.rs) · [redb transactions](../crates/nozdormu-ctrl-store/src/redb_store/certificates.rs) · [PostgreSQL transactions](../crates/nozdormu-ctrl-store/src/pg_store/certificates.rs)

Give each tenant an administrator-approved `certificates` policy. A domain grant covers its apex and DNS descendants. An IP grant covers a single address. Use `targets` to restrict key delivery to named Edge nodes. [Tenant policy](../crates/nozdormu-proto/src/domain.rs) · [Domain delegation](../crates/nozdormu-ctrl-acme/src/delegation.rs)

```json
{"id":"shop","name":"Shop","certificates":{"domains":["shop.example.org"],"targets":["pop-a","pop-b"]}}
```

For a private ACME service, set `acme.ca_cert_path` for transport authentication and `acme.leaf_ca_cert_path` for the issued chain. Keep account and certificate keys under the same Ctrl envelope configuration on every replica. Supply DNS or IP SANs when uploading an external server certificate. [ACME settings](../crates/nozdormu-ctrl/src/config.rs) · [Account registration](../crates/nozdormu-ctrl-acme/src/manager/account.rs) · [Order recovery](../crates/nozdormu-ctrl-acme/src/manager/lifecycle.rs)

Apply a site through `POST /api/v1/sites` or the CLI manifest. The response maps accepted hostnames to certificate IDs. Use `automatic_https = "private"` for public names under tenant trust and `automatic_https = false` to opt out. [Site input](../crates/nozdormu-ctrl-api/src/dto.rs) · [Binding policy](../crates/nozdormu-ctrl-acme/src/manager/operations.rs)

```sh
nozdormu-cli certs status "$id"
nozdormu-cli certs renew "$id" --request-id "$request_id"
nozdormu-cli certs trust --tenant shop > sites.pem
nozdormu-cli certs trust --tenant shop --crl > revoked.pem
```

For handoff, freeze the old writer and verify the original directory, account, contact and observed SHA-256 fingerprint. Use `certs adopt` with that fingerprint. Recover an uncertain order with `certs resolve` and the original operation and order URL. [Lifecycle commands](../crates/nozdormu-cli/src/lib.rs) · [HTTP endpoints](../crates/nozdormu-ctrl-api/src/routes/certificates.rs)

Deploy matching [WatchHub stream schemas](../crates/nozdormu-proto/src/framing.rs) on Ctrl and agents together. Keep a recovery copy of each agent's identity and previous offline snapshot. Arrange connectivity to Ctrl on first startup with a new schema. An incompatible authenticated snapshot requires a full sync before serving. [Offline recovery](../crates/nozdormu-edge-agent/src/applier.rs) [Recipient filtering and acknowledgements](../crates/nozdormu-ctrl-hub/src/hub/delivery.rs)

An automatic binding returns 503 with `Retry-After` until the worker verifies the distributed leaf on the enabled HTTPS and QUIC endpoints. Follow `pending_targets` and `observations` in `certs status` during rollout. [Handshake checks](../crates/nozdormu-edge-tls/src/probe.rs) · [Deployment receipts](../crates/nozdormu-edge-tls/src/router.rs)

Use `activity` in `certs status` for cumulative [per-binding measurements](../crates/nozdormu-ctrl-store/src/certificates/metrics.rs). Compare `orders` with saved ACME receipts. Divide `queue_delay_ms` by `claims` and `delivery_lag_ms` by `deliveries` when the denominator is positive. For a controller interval, compare the `certificate_*_total` counters from `POST` and `DELETE /obs/{session_id}` on the same replica. [Observation sessions](../crates/nozdormu-ctrl-api/src/routes.rs)

## Origin clients

For standalone Edge, set `client_cert_path`, `client_key_path` and optionally `ca_path` under `upstreams.origin_mtls`. For server-only private trust supply just `ca_path`. Each pool accepts a matching key and valid chain together. [Local reload](../crates/nozdormu-edge/src/runtime/credentials.rs)

Set `origin_mtls = { issuer = "private" }` on a manifest upstream with TLS endpoints. Set `ca_pem` inside that table for a private origin server. To hand an existing external client over to Ctrl, include `takeover = true`. [Pool authentication](../crates/nozdormu-ctrl-api/src/dto.rs) · [Authority selection](../crates/nozdormu-ctrl-acme/src/manager/lifecycle.rs)

Use the certificate ID in `origin_clients` from `apply` with the same `certs` operations. Install the tenant's client trust on the origin, require a client certificate and authorize the pool URI `urn:nozdormu:origin:<tenant>:<pool>`. Refresh the signed CRL after a revocation. [Trust endpoint](../crates/nozdormu-ctrl-api/src/routes/certificates.rs)

```sh
nozdormu-cli certs trust --tenant shop --origins > clients.pem
nozdormu-cli certs trust --tenant shop --origins --crl > clients.crl.pem
```

Send a request through each assigned Edge to the origin. A recipient stays pending until its first HTTP response over a connection presenting that identity. Compare the [receipt](../crates/nozdormu-edge-upstream/src/tls.rs) with the client leaf SHA-256 in the origin log. Edit or remove the pool to release its binding.

## Private trust

Ctrl keeps independent, sealed server identities for enrollment and authenticated streams. Replicas sharing the same authority and names reuse each identity through restart. Set `api.tls_sans = ["admin.internal"]` to enable private HTTPS for the REST API. An empty list includes loopback and the specific bind address. External PEM pairs are watched for replacement. Set `hub.mtls_cert_path` and `hub.mtls_key_path` for a separate external stream identity. [Service credentials](../crates/nozdormu-ctrl-pki/src/service.rs)

Create a token for each node with `nozdormu-cli nodes token create --node-id pop-1 --role edge`. Use `--role dns` for a DNS agent. The assigned role limits the authenticated node to its [WatchHub stream](../crates/nozdormu-ctrl-hub/src/server.rs). Check the assignment with `nozdormu-cli nodes list`.

On the first CSR-based deployment, give each existing node a fresh bound token and install the verified server trust bundle. Persist the agent state directory across restarts. The [agent](../crates/nozdormu-node/src/client/mod.rs) generates the private key locally. Preserve `identity/pending` after an interrupted registration. To trigger renewal use `nozdormu-cli nodes renew-cert pop-1` and inspect `nozdormu-cli --json nodes list` for the [confirmed fingerprint](../crates/nozdormu-node/src/client/watch.rs).

To disconnect a node use `nozdormu-cli nodes revoke-cert pop-1 --fingerprint "$fingerprint"`. Check the revoked flag and stream state on each controller. Restore access with a new node-bound token and a fresh identity directory. [Registration state](../crates/nozdormu-node/src/registration.rs) · [Registry](../crates/nozdormu-ctrl-store/src/nodes.rs) · [Active sessions](../crates/nozdormu-ctrl-hub/src/server.rs)

Keep the enrollment CA separate from tenant site roots. For a cluster using a direct-signing root, take an offline backup with the envelope keys and stop writers. Prepare the verification bundle, distribute it to agents and verify the SHA-256 digest of the installed PEM on each node. Activate the delegated signer with that digest. [Trust operations](../crates/nozdormu-ctrl-pki/src/authority.rs) · [CLI](../crates/nozdormu-ctrl/src/main.rs)

```sh
nozdormu-ctrl --config ctrl.toml trust prepare > roots.pem
sha256sum roots.pem
nozdormu-ctrl --config ctrl.toml trust activate --digest "$verified_digest"
```

PostgreSQL replicas pick up trust edits on new connections. Stop the embedded redb writer for offline trust commands, then restart it. Use `trust rollback --digest` during overlap. A direct-signing root requires the matching original server for rollback. Use `trust retire --digest` after all clients have rotated and the rollback window has closed. Export the final bundle with `trust show`.

## Encrypted DNS

For standalone DNS, add the encrypted listeners and one resolver identity to your zone configuration. Run `nozdormu-dns --config dns.toml --check-config` before startup. Keep the state directory across restarts and give private clients `.zilliax-dns/trust/resolver/root.pem`.

```toml
[listeners]
dot = ["127.0.0.1:853"]
doh = ["127.0.0.1:443"]

[tls.automatic]
names = ["dns.internal"]
```

For public DNS names, configure `[tls.automatic.acme]` with a DNS-01 hook. Use `[[tls.identities]]` for externally managed PEM pairs. Both transports share the same [resolver](../crates/nozdormu-dns-server/src/tls.rs). [Resolver policy](../crates/nozdormu-dns/src/config.rs) · [Activation](../crates/nozdormu-dns/src/runtime.rs)

In Ctrl, enable `[embedded_dns]` with `dot_addrs` or `doh_addrs`. Add client-facing names to `tls_sans` and distribute the cluster trust bundle. Ctrl seals a separate resolver key and rotates both transports with the cluster authority. For external PEM, supply `tls_cert_path` and `tls_key_path` together. [Embedded service configuration](../crates/nozdormu-ctrl/src/config.rs) · [Reload](../crates/nozdormu-ctrl/src/services.rs)

To use public trust on the embedded listeners, set `tls_acme_tenant` and give `tls_sans` an explicit list of DNS names. Configure the same identity on all replicas sharing a Ctrl store. Grant the tenant those names and serve the DNS-01 zones, including any CNAME targets. Use the certificate ID in the Ctrl startup log with `certs status`. The `embedded-dns` target acknowledges a deployment after verifying all encrypted listeners. [Public DNS ownership](../crates/nozdormu-ctrl-acme/src/manager/resolver.rs)

## Kubernetes Gateway

Install the [Gateway API CRDs](https://gateway-api.sigs.k8s.io/guides/) and the [chart](../deploy/helm/nozdormu-gateway/values.yaml). Attach an HTTPRoute with an explicit hostname and a valid backend to the chart Gateway in the release namespace. Point the name at the Service. Set `automaticHttps.domains` to the delegated zones, `automaticHttps.privateDomains` for private trust and `automaticHttps.acme` for a custom directory or DNS hook. [Gateway scope](../deploy/helm/nozdormu-gateway/templates/default-gateway.yaml) · [Policy](../crates/nozdormu-gateway-k8s/src/https/policy.rs)

Use `kubectl get secrets -n "$namespace"` to locate the serving `kubernetes.io/tls` Secret. Its Gateway owner UID identifies the deployment. For private sites, distribute the public `ca.crt` from that Secret. Limit access to the account, issuer and operation records to the controller. [RBAC](../deploy/helm/nozdormu-gateway/templates/rbac.yaml) · [Replica verification](../crates/nozdormu-gateway-k8s/src/https/job.rs)

Supply an existing `kubernetes.io/tls` Secret through `certificateRefs` to retain external ownership. For a cross-namespace reference, add the target to `extraSecretNamespaces` and create a ReferenceGrant there. A listener without a hostname uses the certificate's server SANs. [Reference authorization](../crates/nozdormu-gateway-k8s/src/reference_grant.rs) · [Secret validation](../crates/nozdormu-gateway-k8s/src/https.rs)

The [K3s gateway benchmark](../scripts/bench/k3s_gateway_bench.py) uses the Zilliax CLI on the control VM to create one disposable TLS Secret shared by the measured gateways.

For a TLS backend, set the Service port name in `BackendTLSPolicy.spec.targetRefs[].sectionName`. During CA rotation, reference both local `ca.crt` bundles until all Pods serve the new chain. Use `wellKnownCACertificates: System` for public WebPKI roots. Inspect `ResolvedRefs` on the Route when a reference fails. [Backend validation](../crates/nozdormu-gateway-k8s/src/translator/backend.rs)

For a separate Kubernetes WatchHub, give Edge `mode = "kubernetes"` and a `[cluster]` connection. For direct API access use `[kubernetes]`. Both receive Gateway revisions through the [same applier](../crates/nozdormu-edge/src/applier.rs). The [WatchHub stream](../crates/nozdormu-k8s-ctrl/src/stream.rs) requires the Edge node URI and the Gateway V3 capability.

Set `watchHub.enabled=true` for controller replicas with a dedicated ServiceAccount. Edge uses its projected Pod token only for bootstrap. The deployment projects the public `-trust` Secret and stores each node's public receipt under the Pod UID. Keep the `-issuer` and `-trust` Secrets together when restoring the deployment. [Service and role bindings](../deploy/helm/nozdormu-gateway/templates/watch-hub.yaml) · [Registration](../crates/nozdormu-gateway-k8s/src/https/watch.rs) · [TLS and renewal](../crates/nozdormu-k8s-ctrl/src/tls.rs)

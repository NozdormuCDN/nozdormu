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

Use the tenant, domain, name and state from the check with the Zilliax CLI. For example, inspect and renew a local site with a persistent request ID.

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

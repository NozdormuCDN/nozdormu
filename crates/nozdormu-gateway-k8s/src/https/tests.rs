use super::*;
use std::collections::BTreeMap;
use zilliax::{Algorithm, Authority, Identity};

#[test]
fn external_secret_is_limited_to_usable_sans_and_its_matching_key() {
    let now = OffsetDateTime::now_utc();
    let authority = Authority::generate("fixtures", Algorithm::P256, now).unwrap();
    let identity = Identity::server(["*.example.net", "service.internal"]).unwrap();
    let bundle = authority.issuer.issue(&identity, now).unwrap();
    let mut secret = Secret {
        secret_type: Some("kubernetes.io/tls".into()),
        data: BTreeMap::from([
            ("tls.crt".into(), BASE64_STANDARD.encode(bundle.chain.pem())),
            ("tls.key".into(), BASE64_STANDARD.encode(bundle.key_pem())),
        ]),
        ..Default::default()
    };
    let external = decode_and_validate_tls_secret(&secret, None, "secret").unwrap();
    assert_eq!(external.subjects, ["*.example.net", "service.internal"]);
    assert_eq!(
        external.not_after_unix,
        bundle.chain.info().unwrap().not_after
    );
    let narrowed =
        decode_and_validate_tls_secret(&secret, Some("app.example.net"), "secret").unwrap();
    assert_eq!(narrowed.subjects, ["app.example.net"]);
    for unauthorized in ["www.app.example.net", "unknown.example.org", "example.net"] {
        assert!(decode_and_validate_tls_secret(&secret, Some(unauthorized), "secret").is_none());
    }
    secret
        .metadata
        .annotations
        .insert("gateway.nozdormu.io/managed-by".into(), "zilliax".into());
    assert!(decode_and_validate_tls_secret(&secret, None, "secret").is_none());
    secret.metadata.annotations.clear();
    secret.data.insert(
        "tls.key".into(),
        BASE64_STANDARD.encode(Algorithm::P256.private_key_pem().unwrap().as_bytes()),
    );
    assert!(decode_and_validate_tls_secret(&secret, None, "secret").is_none());
}
use crate::{CONTROLLER_NAME, ClusterSnapshotInput, GatewayTranslator, TranslatorConfig};
use nozdormu_gateway_ir::{
    GlobalFeatureGates, GlobalFeatureMode, ListenerProtocol, RouteFeatureFlags,
};
use serde_json::json;

fn fixture() -> (ClusterSnapshotInput, TranslatorConfig) {
    let cfg = TranslatorConfig {
        controller_name: CONTROLLER_NAME.into(),
        global_features: GlobalFeatureGates::on_demand(),
        pod_ip: None,
        auto_tls: Some(serde_json::from_value(json!({
            "namespace":"gw", "gateway":"public", "service":"edge", "grants":{"tenant":["example.org"]}
        })).unwrap()),
        shield_headless_service: None,
        gateway_addresses: Vec::new(),
        auto_provision_service: false,
        service_type: "ClusterIP".into(),
        service_namespace: Some("gw".into()),
    };
    let input = ClusterSnapshotInput {
        gateway_classes: vec![serde_json::from_value(json!({"metadata":{"name":"noz"},"spec":{"controllerName":CONTROLLER_NAME}})).unwrap()],
        gateways: vec![serde_json::from_value(json!({
            "metadata":{"name":"public","namespace":"gw","uid":"original","generation":1,"annotations":{"gateway.nozdormu.io/automatic-https":"true", "gateway.nozdormu.io/https-port":"8443"}},
            "spec":{"gatewayClassName":"noz", "listeners":[{"name":"http","protocol":"HTTP","port":8080,"allowedRoutes":{"namespaces":{"from":"All"}}}]}
        })).unwrap()],
        http_routes: vec![serde_json::from_value(json!({
            "metadata":{"namespace":"tenant","name":"web"},
            "spec":{"parentRefs":[{"name":"public","namespace":"gw"}],"hostnames":["app.example.org", "forbidden.org"], "rules":[{"backendRefs":[{"name":"origin","port":80}]}]}
        })).unwrap()],
        services:vec![serde_json::from_value(json!({"metadata":{"name":"origin","namespace":"tenant"},"spec":{"ports":[{"port":80}]}})).unwrap()],
        endpoint_slices:vec![serde_json::from_value(json!({
            "metadata":{"namespace":"gw","name":"targets","labels":{"kubernetes.io/service-name":"edge"}},
            "addressType":"IPv4", "endpoints":[{"addresses":["127.0.0.1"], "targetRef":{"uid":"a"}}, {"addresses":["127.0.0.2"], "conditions":{"ready":false}}]
        })).unwrap()],
        ..Default::default()
    };
    (input, cfg)
}

#[test]
fn automatic_binding_requires_an_accepted_granted_route_and_uses_scoped_ports() {
    let (mut input, mut cfg) = fixture();
    input.services.push(serde_json::from_value(json!({"metadata":{"namespace":"gw","name":"edge"},"spec":{"type":"LoadBalancer","clusterIP":"10.0.0.2"},"status":{"loadBalancer":{"ingress":[{"ip":"192.0.2.1"}]}}})).unwrap());
    let out = GatewayTranslator::translate(&input, &cfg, 1, 1);
    assert_eq!(
        out.gateway_statuses[0].status_json["status"]["addresses"][0]["value"],
        "192.0.2.1"
    );
    assert_eq!(out.bindings.len(), 1);
    let binding = out.bindings.values().next().unwrap();
    assert_eq!(binding.host, "app.example.org");
    assert_eq!(binding.replicas.len(), 1);
    assert_eq!(binding.intent.challenge, zilliax::Challenge::Http01);
    assert_eq!(out.snapshot.listeners.len(), 2);
    let tls = out
        .snapshot
        .listeners
        .iter()
        .find(|l| l.protocol == ListenerProtocol::Https)
        .unwrap();
    assert_eq!(tls.port, 8443);
    assert_eq!(tls.hostnames, ["app.example.org"]);
    assert_eq!(out.snapshot.http_routes.len(), 2);
    assert_eq!(
        out.snapshot.http_routes[1].matches[0].hostnames,
        ["app.example.org"]
    );
    assert_eq!(out.snapshot.certificates.len(), 0);
    for route in out.snapshot.http_routes {
        assert_eq!(route.policy.automatic_https.len(), 1);
        assert!(!route.flags.contains(RouteFeatureFlags::DIRECT_H1_ELIGIBLE));
    }
    cfg.auto_provision_service = true;
    let out = GatewayTranslator::translate(&input, &cfg, 2, 2);
    let (_, internal, _) = out.managed_services[0]
        .ports
        .iter()
        .find(|p| p.0 == 8443)
        .unwrap();
    assert_ne!(*internal, 8443);
    assert_eq!(out.snapshot.http_routes[1].listener_port, Some(*internal));
    let id = out.bindings.keys().next().unwrap();
    input.gateways[0].metadata.uid = Some("replacement".into());
    assert!(
        !GatewayTranslator::translate(&input, &cfg, 3, 3)
            .bindings
            .contains_key(id)
    );
}

#[test]
fn rejected_routes_external_tls_and_unqualified_wildcards_cannot_order() {
    let (input, cfg) = fixture();
    let rejected = |input: &ClusterSnapshotInput, cfg: &TranslatorConfig| {
        let out = GatewayTranslator::translate(input, cfg, 1, 1);
        assert!(out.bindings.is_empty());
        assert!(
            out.snapshot
                .http_routes
                .iter()
                .all(|route| route.policy.automatic_https.is_empty())
        );
    };
    let mut gated = cfg.clone();
    gated.global_features.auto_tls = GlobalFeatureMode::Off;
    rejected(&input, &gated);
    let mut bad = input.clone();
    bad.gateways[0].metadata.annotations.clear();
    rejected(&bad, &cfg);
    let mut bad = input.clone();
    bad.gateways[0].spec.listeners[0].allowed_routes = None;
    rejected(&bad, &cfg);
    let mut bad = input.clone();
    bad.gateways[0].spec.listeners[0].hostname = Some("unrelated.net".into());
    rejected(&bad, &cfg);
    let mut bad = input.clone();
    bad.services.clear();
    rejected(&bad, &cfg);
    let mut bad = input.clone();
    bad.http_routes[0].spec.hostnames.clear();
    rejected(&bad, &cfg);
    bad.http_routes[0].spec.hostnames = vec!["*.example.org".into()];
    rejected(&bad, &cfg);
    let mut bad = input.clone();
    bad.http_routes[0].spec.rules[0].filters = serde_json::from_value(
        json!([{"type":"RequestRedirect","requestRedirect":{"scheme":"https"}}]),
    )
    .unwrap();
    rejected(&bad, &cfg);
    let mut bad = input;
    bad.gateways[0].spec.listeners.push(serde_json::from_value(json!({"name":"external","port":8443,"protocol":"HTTPS","tls":{"certificateRefs":[{"name":"external"}]}})).unwrap());
    rejected(&bad, &cfg);
}

#[test]
fn serving_projection_binds_owner_uid_resource_version_and_live_observations() {
    use super::secrets::{Journal, Key, Version};
    use zilliax::hosted::{Managed, Observation};
    let (mut input, mut cfg) = fixture();
    let policy = cfg.auto_tls.as_mut().unwrap();
    policy.private_domains.insert("example.org".to_owned());
    let out = GatewayTranslator::translate(&input, &cfg, 1, 1);
    let policy = cfg.auto_tls.as_ref().unwrap();
    let (id, binding) = out.bindings.first_key_value().unwrap();
    let mut state = Managed::new(binding.intent.clone());
    let now = OffsetDateTime::now_utc();
    let key = Algorithm::P256.private_key_pem().unwrap();
    let epoch = state.claim("pod-a", now.unix_timestamp(), 60).unwrap();
    state
        .prepare(
            epoch,
            SecretText::new(key.to_string()),
            now.unix_timestamp(),
        )
        .unwrap();
    let authority = Authority::generate("private", Algorithm::P256, now).unwrap();
    state
        .issue_private(epoch, &authority.issuer, key, now)
        .unwrap();
    let serving = Key::serving(policy, id, &binding.gateway_uid);
    let mut tls = serving.certificate(state.serving().unwrap());
    tls.metadata.uid = Some("tls-a".into());
    tls.metadata.resource_version = Some("7".into());
    let mut foreign = tls.clone();
    foreign.metadata.owner_references[0].uid = "replacement".into();
    assert!(serving.check(&foreign).is_err());
    foreign = tls.clone();
    foreign.metadata.annotations.clear();
    assert!(serving.check(&foreign).is_err());
    let journal_key = Key::state(policy, "gw", id, &binding.gateway_uid);
    let mut journal = Journal {
        state,
        published: None,
    };
    let mut record = journal_key.encode(&journal).unwrap();
    record.metadata.uid = Some("plan-a".into());
    record.metadata.resource_version = Some("4".into());
    input.secrets = vec![record.clone(), tls.clone()];
    let desired = |secrets: &[Secret]| Desired::build(policy, "gw", out.bindings.clone(), secrets);
    assert!(desired(&input.secrets[..1]) != desired(&input.secrets));
    let pending = GatewayTranslator::translate(&input, &cfg, 2, 2).snapshot;
    assert_eq!(pending.certificates.len(), 1);
    assert!(pending.https.verified.is_empty());
    let mut observed = journal.state.clone();
    let version = &journal.state.serving().unwrap().version;
    observed
        .observe(
            Observation {
                target: binding.replicas.keys().next().unwrap().clone(),
                operation: version.operation.clone(),
                deployment: journal.state.deployment,
                fingerprint: version.info.fingerprint.clone(),
                listener: "127.0.0.1:8443".into(),
                protocol: "h2".into(),
            },
            now.unix_timestamp(),
        )
        .unwrap();
    journal.state = observed;
    journal.published = Some(Version::read(&tls).unwrap());
    record.data = journal_key.encode(&journal).unwrap().data;
    input.secrets[0] = record;
    assert_eq!(
        GatewayTranslator::translate(&input, &cfg, 3, 3)
            .snapshot
            .https
            .verified
            .values()
            .next(),
        Some(&8443)
    );
    input.secrets[1].metadata.resource_version = Some("8".into());
    assert!(
        GatewayTranslator::translate(&input, &cfg, 4, 4)
            .snapshot
            .https
            .verified
            .is_empty()
    );
    input.secrets[1] = foreign;
    assert_eq!(
        GatewayTranslator::translate(&input, &cfg, 5, 5)
            .snapshot
            .certificates
            .len(),
        0
    );
}

#[test]
fn watch_hub_accepts_only_live_edge_pods_with_a_bound_audience() {
    use super::watch::{Pod, Review};
    use nozdormu_proto::NodeId;
    use serde_json::json;
    let options = WatchConfig {
        service: "hub".into(),
        edge_account: "edge".into(),
        lifetime_seconds: 600,
    };
    let node = NodeId::new("edge-1");
    let mut pod = json!({
        "metadata":{"name": "edge-1", "namespace":"ns", "uid":"uid-1"},
        "spec":{"serviceAccountName":"edge"}
    });
    let live: Pod = serde_json::from_value(pod.clone()).unwrap();
    let mut review = json!({"status":{
        "authenticated": true, "audiences":["https://hub.ns.svc"],
        "user":{"username":"system:serviceaccount:ns:edge","extra":{
            "authentication.kubernetes.io/pod-name":["edge-1"],
            "authentication.kubernetes.io/pod-uid":["uid-1"]
        }}
    }});
    let check = |value: &serde_json::Value| {
        serde_json::from_value::<Review>(value.clone())
            .unwrap()
            .authorizes(&options, "ns", &node, "uid-1")
    };
    assert!(check(&review));
    assert_eq!(live.uid(&options, "ns", &node).unwrap(), "uid-1");
    assert!(live.uid(&options, "ns", &NodeId::new("edge-2")).is_err());
    pod["metadata"]["deletionTimestamp"] = json!("2026-12-28T00:00:00Z");
    let terminating: Pod = serde_json::from_value(pod).unwrap();
    assert!(terminating.uid(&options, "ns", &node).is_err());
    for (pointer, rejected) in [
        ("/status/authenticated", json!(false)),
        (
            "/status/audiences",
            json!(["https://kubernetes.default.svc"]),
        ),
        (
            "/status/user/username",
            json!("system:serviceaccount:other:edge"),
        ),
        (
            "/status/user/extra/authentication.kubernetes.io~1pod-name",
            json!(["edge-2"]),
        ),
        (
            "/status/user/extra/authentication.kubernetes.io~1pod-uid",
            json!(["uid-2"]),
        ),
    ] {
        let mut modified = review.clone();
        *modified.pointer_mut(pointer).unwrap() = rejected;
        assert!(!check(&modified));
    }
    review["status"]["user"]["extra"] = json!({});
    assert!(!check(&review));
}

#[test]
fn backend_tls_uses_local_trust_and_the_selected_port_for_every_endpoint_update() {
    use nozdormu_gateway_ir::EndpointDelta;
    use nozdormu_proto::EdgeOriginMtls;

    let (mut input, cfg) = fixture();
    let ca = || {
        Authority::generate("origin", Algorithm::P256, OffsetDateTime::now_utc())
            .unwrap()
            .issuer
            .root_pem()
            .to_owned()
    };
    let (current, next) = (ca(), ca());
    input.services[0].spec.ports = serde_json::from_value(json!([
        {"port":80, "name":"secure"}, {"port":90, "name":"plain"}
    ]))
    .unwrap();
    input.endpoint_slices[0] = serde_json::from_value(json!({
        "metadata":{"namespace":"tenant","name":"origin-1","labels":{"kubernetes.io/service-name":"origin"}},
        "ports":[{"name":"plain","port":9090}, {"name":"secure","port":8443}],
        "endpoints":[{"addresses":["127.0.0.1"]}]
    })).unwrap();
    input.config_maps.push(
        serde_json::from_value(json!({
            "metadata":{"namespace":"tenant","name":"roots"},"data":{"ca.crt":current}
        }))
        .unwrap(),
    );
    input.secrets.push(serde_json::from_value(json!({
        "metadata":{"namespace":"tenant","name":"rotation"},"data":{"ca.crt":BASE64_STANDARD.encode(&next)}
    })).unwrap());
    input.backend_tls_policies.push(serde_json::from_value(json!({
        "metadata":{"namespace":"tenant","name":"verify"},
        "spec":{"targetRefs":[{"group":"","kind":"Service","name":"origin","sectionName":"secure"}],
            "validation":{"hostname":"origin.example.org","caCertificateRefs":[
                {"group":"","kind":"ConfigMap","name":"roots"},
                {"group":"","kind":"Secret","name":"rotation"}]}}
    })).unwrap());
    let translate = |src: &ClusterSnapshotInput| GatewayTranslator::translate(src, &cfg, 1, 1);
    let out = translate(&input);
    let pool = &out.snapshot.upstreams[0];
    assert_eq!(pool.origin_sni.as_deref(), Some("origin.example.org"));
    let Some(EdgeOriginMtls::ServerAuth(roots)) = &pool.origin_mtls else {
        panic!("missing backend trust")
    };
    assert!(roots.contains(&current) && roots.contains(&next));
    assert!(pool.endpoints[0].tls);
    assert_eq!(pool.endpoints[0].addr, "127.0.0.1:8443");
    let deltas =
        GatewayTranslator::translate_endpoint_slice_deltas(&input, &input.endpoint_slices[0]);
    assert!(
        matches!(&deltas[0], EndpointDelta::UpsertPoolEndpoints { endpoints, .. } if endpoints == &pool.endpoints)
    );
    assert!(
        matches!(&deltas[1], EndpointDelta::UpsertPoolEndpoints { endpoints, .. } if !endpoints[0].tls)
    );
    let invalid = |src: &ClusterSnapshotInput| {
        let rejected = translate(src);
        assert_eq!(rejected.snapshot.upstreams.len(), 0);
        assert_eq!(
            rejected.snapshot.http_routes[0].backends[0]
                .pool_id
                .as_str(),
            nozdormu_gateway_ir::INVALID_BACKEND_POOL_ID
        );
        assert_eq!(
            rejected.route_statuses[0].status_json["status"]["parents"][0]["conditions"][1]["status"],
            "False"
        );
    };
    input.secrets[0].metadata.namespace = Some("other".into());
    invalid(&input);
    input.backend_tls_policies[0]
        .spec
        .validation
        .as_mut()
        .unwrap()
        .ca_certificate_refs[1]
        .namespace = Some("other".into());
    invalid(&input);
    input.secrets[0].metadata.namespace = Some("tenant".into());
    input.backend_tls_policies[0]
        .spec
        .validation
        .as_mut()
        .unwrap()
        .ca_certificate_refs
        .pop();
    input.config_maps[0]
        .data
        .insert("ca.crt".into(), "garbage".into());
    invalid(&input);
}

#[test]
fn backend_tls_rejects_ambiguous_or_unsupported_trust() {
    let (mut input, cfg) = fixture();
    input.backend_tls_policies.push(
        serde_json::from_value(json!({
            "metadata":{"namespace":"tenant","name":"verify"},
            "spec":{"targetRefs":[{"group":"","kind":"Service","name":"origin"}]}
        }))
        .unwrap(),
    );
    input.endpoint_slices[0] = serde_json::from_value(json!({
        "metadata":{"namespace":"tenant","name":"origin-a","labels":{"kubernetes.io/service-name":"origin"}},
        "endpoints":[{"addresses":["127.0.0.1"]}]
    })).unwrap();
    let translate = |src: &ClusterSnapshotInput| GatewayTranslator::translate(src, &cfg, 1, 1);
    for validation in [
        json!({"hostname":"origin.example.org"}),
        json!({"hostname":"origin.example.org", "wellKnownCACertificates":"Unknown"}),
        json!({"hostname":"*.example.org", "wellKnownCACertificates":"System"}),
        json!({"hostname":"origin.example.org", "wellKnownCACertificates":"System", "caCertificateRefs":[{"name":"roots"}]}),
        json!({"hostname":"origin.example.org", "wellKnownCACertificates":"System", "subjectAltNames":[{"type":"URI", "uri":"urn:tenant:other"}]}),
    ] {
        input.backend_tls_policies[0].spec.validation = serde_json::from_value(validation).unwrap();
        assert_eq!(translate(&input).snapshot.upstreams.len(), 0);
    }
    input.backend_tls_policies[0].spec.validation = serde_json::from_value(
        json!({"hostname":"origin.example.org", "wellKnownCACertificates":"System"}),
    )
    .unwrap();
    let system = translate(&input);
    assert!(system.snapshot.upstreams[0].origin_mtls.is_none());
    assert!(system.snapshot.upstreams[0].endpoints[0].tls);
}

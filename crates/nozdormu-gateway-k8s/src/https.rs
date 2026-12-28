use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use nozdormu_proto::{CertId, CertSource, EdgeCertificateBundle, SecretText, TenantId};
use time::OffsetDateTime;
use zeroize::Zeroizing;
use zilliax::{Bundle, Chain, normalize_name};

use crate::Secret;

fn covers(pattern: &str, host: &str) -> bool {
    pattern == host
        || pattern.strip_prefix("*.").is_some_and(|suffix| {
            host.split_once('.')
                .is_some_and(|(_, domain)| domain == suffix)
        })
}

pub(crate) fn decode_and_validate_tls_secret(
    secret: &Secret,
    hostname: Option<&str>,
    cert_id: &str,
) -> Option<EdgeCertificateBundle> {
    if secret.secret_type.as_deref() != Some("kubernetes.io/tls") {
        return None;
    }
    let decode =
        |key| String::from_utf8(BASE64_STANDARD.decode(secret.data.get(key)?.trim()).ok()?).ok();
    let bundle = Bundle::from_pem(
        Chain::from_pem(decode("tls.crt")?).ok()?,
        Zeroizing::new(decode("tls.key")?),
    )
    .ok()?;
    let names = bundle.chain.server_names(OffsetDateTime::now_utc()).ok()?;
    let subjects = if let Some(raw) = hostname {
        let name = normalize_name(raw).ok()?;
        if names.iter().any(|san| covers(san, &name)) {
            vec![name]
        } else {
            names.into_iter().filter(|san| covers(&name, san)).collect()
        }
    } else {
        names.into_iter().collect()
    };
    if subjects.is_empty() {
        return None;
    }
    Some(EdgeCertificateBundle {
        delivery: None,
        id: CertId::new(cert_id.to_owned()),
        tenant_id: TenantId::new(
            secret
                .metadata
                .namespace
                .as_deref()
                .unwrap_or("default")
                .to_owned(),
        ),
        subjects,
        chain_pem: bundle.chain.pem().to_owned(),
        key_pem: SecretText::new(bundle.key_pem()),
        not_after_unix: bundle.chain.info().ok()?.not_after,
        source: CertSource::Custom,
    })
}

#[cfg(test)]
mod tests {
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
            assert!(
                decode_and_validate_tls_secret(&secret, Some(unauthorized), "secret").is_none()
            );
        }
        secret.data.insert(
            "tls.key".into(),
            BASE64_STANDARD.encode(Algorithm::P256.private_key_pem().unwrap().as_bytes()),
        );
        assert!(decode_and_validate_tls_secret(&secret, None, "secret").is_none());
    }
}

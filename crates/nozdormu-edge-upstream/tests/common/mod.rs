use nozdormu_proto::{
    CertId, CertSource, CertificateDelivery, EdgeCertificateBundle, EdgeOriginMtls, SecretText,
};

pub(crate) fn managed(client: &zilliax::Bundle, root: &str, pool: &str) -> EdgeOriginMtls {
    EdgeOriginMtls::Managed {
        certificate: Box::new(EdgeCertificateBundle {
            id: CertId::new(format!("origin:customer:{pool}")),
            tenant_id: "customer".into(),
            subjects: Vec::new(),
            chain_pem: client.chain.pem().to_owned(),
            key_pem: SecretText::new(client.key_pem()),
            not_after_unix: client.chain.info().unwrap().not_after,
            source: CertSource::Private,
            delivery: Some(CertificateDelivery {
                operation: "rollout".into(),
                deployment: 2,
                targets: ["pop-a".to_owned()].into(),
            }),
        }),
        ca_pem: Some(root.to_owned()),
    }
}

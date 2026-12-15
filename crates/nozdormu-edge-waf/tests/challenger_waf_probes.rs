#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]
//! Gate 2 Challenger empirical probes for `nozdormu-edge-waf`:
//! - Concurrent transactions on a single shared `WafProfilePool` with conflicting per-site
//!   exemptions (`On`, `DetectionOnly`, `Off`, `disabled_rule_ids`, `disabled_rule_ranges`,
//!   `disabled_tags`) across 8 concurrent Tokio tasks.

use std::sync::Arc;

use http::{HeaderMap, Method, Uri, Version};
use nozdormu_edge_waf::{
    MemoryWafAuditSink, WafAuditSink, WafConnInfo, WafProfilePool, compute_bundle_sha256,
};
use nozdormu_proto::{SiteId, SiteWafBinding, WafMode, WafProfileConfig, WafProfileId};

#[tokio::test]
async fn shared_waf_profile_pool_isolates_conflicting_site_exemptions_concurrently() {
    let pool = Arc::new(WafProfilePool::new());
    let bundle = vec![(
        "/rules.conf".to_owned(),
        br#"
SecRuleEngine On
SecRequestBodyAccess On
SecRule ARGS:q "@contains sqli" "id:7001,phase:2,deny,status:403,tag:'sqli',msg:'SQLi'"
SecRule ARGS:x "@contains xss" "id:7002,phase:2,deny,status:403,tag:'xss',msg:'XSS'"
SecRule REQUEST_HEADERS:X-Evil "@streq 1" "id:7003,phase:1,deny,status:403,tag:'hdr',msg:'BadHdr'"
"#
        .to_vec(),
    )];
    let sha = compute_bundle_sha256(&bundle);
    pool.upsert_profile(WafProfileConfig {
        id: WafProfileId::new("shared-pool"),
        tenant_id: None,
        content_sha256: sha,
        directives_bundle: bundle,
    })
    .await
    .unwrap();

    let sink = Arc::new(MemoryWafAuditSink::new(512));
    let conn = WafConnInfo {
        client_addr: "198.51.100.7:4444".parse().unwrap(),
        local_addr: "127.0.0.1:443".parse().unwrap(),
    };
    let pid = Some(WafProfileId::new("shared-pool"));

    let mut tasks = Vec::new();
    for worker in 0..8usize {
        let pool = Arc::clone(&pool);
        let sink = Arc::clone(&sink);
        let pid = pid.clone();
        tasks.push(tokio::spawn(async move {
            for iter in 0..25usize {
                let uri: Uri = "/search?q=sqli&x=xss".parse().unwrap();
                let mut hdrs = HeaderMap::new();
                hdrs.insert("x-evil", http::HeaderValue::from_static("1"));

                match (worker + iter) % 5 {
                    0 => {
                        // Strict On -> blocks in phase 1 (7003)
                        let mut tx = pool
                            .begin_transaction(
                                &SiteId::new("site-strict"),
                                &SiteWafBinding {
                                    profile_id: pid.clone(),
                                    mode: WafMode::On,
                                    ..Default::default()
                                },
                                Arc::clone(&sink) as Arc<dyn WafAuditSink>,
                            )
                            .unwrap();
                        let intr =
                            tx.eval_phase1(conn, &uri, &Method::GET, Version::HTTP_11, &hdrs);
                        assert_eq!(intr.map(|i| i.rule_id), Some(7003));
                        tx.finish_logging();
                    }
                    1 => {
                        // Exempt tag `hdr` & id `7001`, still blocks `7002` in phase 2
                        let mut tx = pool
                            .begin_transaction(
                                &SiteId::new("site-exempt-partial"),
                                &SiteWafBinding {
                                    profile_id: pid.clone(),
                                    mode: WafMode::On,
                                    disabled_rule_ids: vec![7001],
                                    disabled_rule_ranges: Vec::new(),
                                    disabled_tags: vec!["hdr".to_owned()],
                                },
                                Arc::clone(&sink) as Arc<dyn WafAuditSink>,
                            )
                            .unwrap();
                        assert!(
                            tx.eval_phase1(conn, &uri, &Method::GET, Version::HTTP_11, &hdrs)
                                .is_none()
                        );
                        let intr = tx.process_request_body().unwrap();
                        assert_eq!(intr.map(|i| i.rule_id), Some(7002));
                        tx.finish_logging();
                    }
                    2 => {
                        // Exempt range 7001..=7003 -> completely passes
                        let mut tx = pool
                            .begin_transaction(
                                &SiteId::new("site-exempt-all"),
                                &SiteWafBinding {
                                    profile_id: pid.clone(),
                                    mode: WafMode::On,
                                    disabled_rule_ids: Vec::new(),
                                    disabled_rule_ranges: vec![(7001, 7003)],
                                    disabled_tags: Vec::new(),
                                },
                                Arc::clone(&sink) as Arc<dyn WafAuditSink>,
                            )
                            .unwrap();
                        assert!(
                            tx.eval_phase1(conn, &uri, &Method::GET, Version::HTTP_11, &hdrs)
                                .is_none()
                        );
                        assert!(tx.process_request_body().unwrap().is_none());
                        assert!(!tx.is_interrupted());
                        tx.finish_logging();
                    }
                    3 => {
                        // DetectionOnly -> detects without interrupting
                        let mut tx = pool
                            .begin_transaction(
                                &SiteId::new("site-detect"),
                                &SiteWafBinding {
                                    profile_id: pid.clone(),
                                    mode: WafMode::DetectionOnly,
                                    ..Default::default()
                                },
                                Arc::clone(&sink) as Arc<dyn WafAuditSink>,
                            )
                            .unwrap();
                        assert!(
                            tx.eval_phase1(conn, &uri, &Method::GET, Version::HTTP_11, &hdrs)
                                .is_none()
                        );
                        assert!(tx.process_request_body().unwrap().is_none());
                        assert!(!tx.is_interrupted());
                        assert!(tx.has_detection_match());
                        tx.finish_logging();
                    }
                    _ => {
                        // Off -> returns None
                        assert!(
                            pool.begin_transaction(
                                &SiteId::new("site-off"),
                                &SiteWafBinding {
                                    profile_id: pid.clone(),
                                    mode: WafMode::Off,
                                    ..Default::default()
                                },
                                Arc::clone(&sink) as Arc<dyn WafAuditSink>,
                            )
                            .is_none()
                        );
                    }
                }
            }
        }));
    }

    for t in tasks {
        t.await.unwrap();
    }
}

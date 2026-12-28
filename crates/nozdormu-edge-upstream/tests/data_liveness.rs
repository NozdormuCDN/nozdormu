//! Unit tests verifying `DataLiveness` false-failover suppression in `UpstreamPool`.

#![allow(clippy::expect_used)]

use std::time::Duration;

use nozdormu_edge_upstream::UpstreamPool;
use nozdormu_proto::{
    EdgeUpstreamPoolConfig, HealthCheckConfig, LbPolicy, UpstreamEndpoint, UpstreamPoolId,
};

#[test]
fn data_liveness_suppresses_probe_timeout_while_bytes_flow() {
    let addr = "127.0.0.1:19999";
    let cfg = EdgeUpstreamPoolConfig {
        id: UpstreamPoolId::new("pool-liveness"),
        endpoints: vec![UpstreamEndpoint {
            addr: addr.to_owned(),
            weight: 1,
            tls: false,
        }],
        lb_policy: LbPolicy::P2cEwma,
        health_check: HealthCheckConfig {
            enabled: true,
            path: "/healthz".to_owned(),
            interval_secs: 1,
            timeout_secs: 1,
            unhealthy_threshold: 2,
            healthy_threshold: 1,
            expected_statuses: vec![200],
        },
        origin_sni: None,
        origin_mtls: None,
        pqc_strict: false,
    };
    let pool = UpstreamPool::from_config(&cfg).expect("build upstream pool");
    assert_eq!(pool.endpoint_status(addr), Some((true, false)));

    // Simulate active payload RX (>= 512 B within 250 ms).
    pool.record_endpoint_rx_bytes(addr, 4096);
    pool.record_endpoint_probe_for_test(addr, false);
    pool.record_endpoint_probe_for_test(addr, false);
    pool.record_endpoint_probe_for_test(addr, false);
    assert_eq!(
        pool.endpoint_status(addr),
        Some((true, false)),
        "DataLiveness must suppress probe-timeout failover while payload bytes arrive"
    );

    // Wait past the 250 ms RX window without further payload traffic -> real failure trips health.
    std::thread::sleep(Duration::from_millis(280));
    pool.record_endpoint_probe_for_test(addr, false);
    pool.record_endpoint_probe_for_test(addr, false);
    assert_eq!(
        pool.endpoint_status(addr),
        Some((false, true)),
        "stale RX window must allow health probe failures to mark endpoint unhealthy"
    );
}

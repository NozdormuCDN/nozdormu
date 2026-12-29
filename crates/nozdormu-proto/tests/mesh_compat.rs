#![allow(clippy::unwrap_used, clippy::expect_used)]
//! Backward-compatibility tests ensuring additive mesh frames preserve existing `postcard` discriminants.

use nozdormu_proto::{
    CtrlToDnsFrame, CtrlToEdgeFrame, EdgeToCtrlFrame, MeshEdgeEgressSummaryDto, MeshExecutionMode,
    MeshGslbHealthSnapshotV1, MeshGslbNodeHealthDto, MeshNodeTelemetryDto, MeshPeerEndpointDto,
    MeshRosterPayloadV1, NodeId, Revision, SecretBytes, UpstreamPoolId, decode_frame, encode_frame,
};

#[test]
fn existing_frame_discriminants_remain_stable() {
    let ping_e2c = encode_frame(&EdgeToCtrlFrame::Ping(42)).unwrap();
    // 4-byte length prefix + discriminant byte (0=Hello, 1=ChallengeAck, 2=Heartbeat, 3=MetricsAggregate, 4=WafAuditBatch, 5=Ping).
    assert_eq!(ping_e2c[4], 5, "EdgeToCtrlFrame::Ping discriminant shifted");

    let edge_pong = encode_frame(&CtrlToEdgeFrame::Pong(42)).unwrap();
    assert_eq!(
        edge_pong[4], 4,
        "CtrlToEdgeFrame::Pong discriminant shifted"
    );

    let dns_pong = encode_frame(&CtrlToDnsFrame::Pong(42)).unwrap();
    assert_eq!(dns_pong[4], 5, "CtrlToDnsFrame::Pong discriminant shifted");

    let ack_e2c = encode_frame(&EdgeToCtrlFrame::CacheEpochAck {
        node_id: NodeId::new("edge-1"),
        cache_epoch: 3,
        applied_rev: Revision::new(9),
    })
    .unwrap();
    assert_eq!(
        ack_e2c[4], 6,
        "EdgeToCtrlFrame::CacheEpochAck discriminant shifted"
    );

    let upd_c2d = encode_frame(&CtrlToDnsFrame::CacheEpochUpdate {
        cache_epoch: 3,
        migration_committed: true,
    })
    .unwrap();
    assert_eq!(
        upd_c2d[4], 8,
        "CtrlToDnsFrame::CacheEpochUpdate discriminant shifted"
    );
}

#[test]
fn mesh_frames_round_trip_via_postcard() {
    let roster = CtrlToEdgeFrame::MeshRosterV1(MeshRosterPayloadV1 {
        generation: 7,
        cluster_secret: SecretBytes::new(vec![0x5a; 32]),
        peers: vec![MeshPeerEndpointDto {
            node_id: NodeId::new("pop-sjc"),
            probe_addr: "198.51.100.2:9450".to_owned(),
            relay_addr: "198.51.100.2:9445".to_owned(),
            region: Some("us-west".to_owned()),
            relay_fingerprint: Some("2c".repeat(32)),
            can_relay: true,
        }],
        mode: MeshExecutionMode::Enforce,
        max_relay_hops: 2,
    });
    let bytes = encode_frame(&roster).unwrap();
    assert_eq!(bytes[4], 10);
    let decoded: CtrlToEdgeFrame = decode_frame(&bytes).unwrap();
    assert_eq!(decoded, roster);

    let telemetry = EdgeToCtrlFrame::MeshTelemetryReportV1(MeshNodeTelemetryDto {
        node_id: NodeId::new("pop-tyo"),
        timestamp_ms: 1_700_000_000_000,
        probe_addr: Some("198.51.100.1:9450".to_owned()),
        relay_addr: Some("198.51.100.1:9445".to_owned()),
        region: Some("ap-northeast".to_owned()),
        relay_fingerprint: Some("0d".repeat(32)),
        active_peer_links: 2,
        max_egress_cong_q16: 12_345,
        min_bottleneck_bw_kbps: 500_000,
        all_egress_isolated: false,
        pools: vec![MeshEdgeEgressSummaryDto {
            pool_id: UpstreamPoolId::new("origin-eu"),
            direct_healthy: false,
            relay_rescued: true,
            effective_cost_ms: 140,
            bottleneck_bw_kbps: 500_000,
            egress_cong_q16: 12_345,
            active_relay_path: vec![NodeId::new("pop-sjc")],
        }],
    });
    let bytes = encode_frame(&telemetry).unwrap();
    assert_eq!(bytes[4], 7);
    let decoded: EdgeToCtrlFrame = decode_frame(&bytes).unwrap();
    assert_eq!(decoded, telemetry);

    let gslb = CtrlToDnsFrame::MeshGslbHealthV1(MeshGslbHealthSnapshotV1 {
        timestamp_ms: 1_700_000_000_123,
        nodes: vec![MeshGslbNodeHealthDto {
            node_id: NodeId::new("pop-tyo"),
            relay_rescued: true,
            all_egress_isolated: false,
            effective_origin_cost_ms: 140,
            bottleneck_bw_kbps: 500_000,
            egress_cong_q16: 12_345,
        }],
    });
    let bytes = encode_frame(&gslb).unwrap();
    assert_eq!(bytes[4], 9);
    let decoded: CtrlToDnsFrame = decode_frame(&bytes).unwrap();
    assert_eq!(decoded, gslb);
}

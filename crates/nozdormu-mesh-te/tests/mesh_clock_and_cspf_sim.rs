#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation
)]
//! Deterministic Stage M1 verification suite covering all 10 clock, `DataLiveness`, `Fast-Attack`,
//! anti-herding CSPF, mode-gating, and HMAC/replay scenarios.

use std::collections::HashMap;

use nozdormu_mesh_te::{
    BaselineWindow, ClusterGaugeSolver, CspfSolver, DataLivenessTracker, DecodedMeshFrame,
    DirectedGaugeObservation, DirectedPeerEdge, LivenessVerdict, MeshEngineState,
    MeshTopologySnapshot, OriginLegEdge, OriginLegEdgeV1, ProbeFrameV1, ReplayWindow,
    confirm_jitter_bit, decode_and_verify_frame, derive_pair_probe_key, encode_signed_probe,
    probe_lsa::{FAST_ATTACK_STEP_US, FastAttackDetector},
    spawn_mesh_probe_runtime,
};
use nozdormu_proto::{
    MeshExecutionMode, MeshPeerEndpointDto, MeshRouteColor, NodeId, UpstreamPoolId,
};
use windlord::prob::core::Q_HIGH_U16;

fn nid(s: &str) -> NodeId {
    NodeId::new(s)
}

fn pid(s: &str) -> UpstreamPoolId {
    UpstreamPoolId::new(s)
}

fn bidir_edge(
    a: &str,
    b: &str,
    ab_owd_us: u32,
    ba_owd_us: u32,
    ab_q: u16,
    ba_q: u16,
) -> [DirectedPeerEdge; 2] {
    [
        DirectedPeerEdge {
            src: nid(a),
            dst: nid(b),
            effective_owd_us: ab_owd_us,
            jitter_us: 1_000,
            loss_q16: 0,
            windlord_q_ema_u16: ab_q,
            est_bw_kbps: 500_000,
            healthy: true,
        },
        DirectedPeerEdge {
            src: nid(b),
            dst: nid(a),
            effective_owd_us: ba_owd_us,
            jitter_us: 1_000,
            loss_q16: 0,
            windlord_q_ema_u16: ba_q,
            est_bw_kbps: 500_000,
            healthy: true,
        },
    ]
}

#[test]
fn sim_01_crystal_skew_500ppm_produces_zero_false_owd_drift() {
    let mut win = BaselineWindow::new();
    let base_offset_ns: i64 = 123_456_789_000;
    let true_ppm = 480.0f64;
    // Feed 30 one-minute buckets with +480 ppm linear crystal drift and small positive jitter.
    for m in 0..30u64 {
        let t_ns = m * 60_000_000_000;
        let drift_ns = ((t_ns as f64) * true_ppm * 1e-6) as i64;
        let jitter_ns = (m % 3).cast_signed() * 200_000;
        win.observe(base_offset_ns + drift_ns + jitter_ns, t_ns);
    }
    assert!(
        (win.drift_ppm() - true_ppm).abs() < 15.0,
        "estimated drift {} ppm far from {true_ppm}",
        win.drift_ppm()
    );
    // Inject a 60 ms upward path shift at minute 31: must stay excluded from baseline fit.
    let t31 = 31 * 60_000_000_000;
    let expected_b31 = base_offset_ns + ((t31 as f64) * true_ppm * 1e-6) as i64;
    win.observe(expected_b31 + 60_000_000, t31);
    let pred = win.baseline_at(t31).unwrap();
    assert!(
        (pred - expected_b31).abs() < 2_000_000,
        "baseline corrupted by excursion: pred={pred}, expected={expected_b31}"
    );
}

#[test]
fn sim_02_one_way_reverse_detour_reroutes_download_only() {
    let mut topo = MeshTopologySnapshot::default();
    // Direct a<->b: a->b stays 20 ms, b->a jumps to 100 ms.
    topo.peer_edges
        .extend(bidir_edge("a", "b", 20_000, 100_000, 0, 0));
    // Relay via c: a<->c = 18 ms each way, c<->b = 18 ms each way (total 36 ms each way).
    // Download: direct = 0.85*100 + 0.15*20 = 88 ms vs relay = 36+1 ms -> detour via c!
    // Upload:   direct = 0.85*20 + 0.15*100 = 32 ms vs relay = 36+1 ms -> stay direct!
    topo.peer_edges
        .extend(bidir_edge("a", "c", 18_000, 18_000, 0, 0));
    topo.peer_edges
        .extend(bidir_edge("c", "b", 18_000, 18_000, 0, 0));
    topo.origin_legs.push(OriginLegEdge {
        pop: nid("b"),
        pool_id: pid("origin-eu"),
        healthy: true,
        ttfb_ewma_us: 10_000,
        rev_goodput_kbps: 500_000,
        error_rate_bps: 0,
        windlord_q_ema_u16: 0,
    });

    let mut solver = CspfSolver::new(nid("a"), 2);
    let tbl = solver.recompute(&topo, MeshExecutionMode::Enforce, 1_000);
    let dl = tbl
        .lookup_enforced(&pid("origin-eu"), MeshRouteColor::Download)
        .unwrap();
    let ul = tbl
        .lookup_enforced(&pid("origin-eu"), MeshRouteColor::Upload)
        .unwrap();
    assert_eq!(
        dl.hops,
        vec![nid("c"), nid("b")],
        "Download should detour via c"
    );
    assert_eq!(
        ul.hops,
        vec![nid("b")],
        "Upload should stay on fast direct a->b"
    );
}

#[test]
fn sim_03_identical_rtt_discriminates_forward_vs_reverse_congestion() {
    // Two relay candidates c1 and c2 BOTH have 220 ms total RTT:
    //   c1: 60 ms fwd / 160 ms rev (clean fwd, congested rev)
    //   c2: 130 ms fwd / 90 ms rev (congested fwd, clean rev)
    let mut topo = MeshTopologySnapshot::default();
    topo.peer_edges
        .extend(bidir_edge("edge", "c1", 60_000, 160_000, 0, 0));
    topo.peer_edges
        .extend(bidir_edge("edge", "c2", 130_000, 90_000, 0, 0));
    topo.origin_legs.push(OriginLegEdge {
        pop: nid("c1"),
        pool_id: pid("origin"),
        healthy: true,
        ttfb_ewma_us: 5_000,
        rev_goodput_kbps: 500_000,
        error_rate_bps: 0,
        windlord_q_ema_u16: 0,
    });
    topo.origin_legs.push(OriginLegEdge {
        pop: nid("c2"),
        pool_id: pid("origin"),
        healthy: true,
        ttfb_ewma_us: 5_000,
        rev_goodput_kbps: 500_000,
        error_rate_bps: 0,
        windlord_q_ema_u16: 0,
    });

    let mut solver = CspfSolver::new(nid("edge"), 2);
    let tbl = solver.recompute(&topo, MeshExecutionMode::Enforce, 1_000);
    let dl = tbl
        .lookup_enforced(&pid("origin"), MeshRouteColor::Download)
        .unwrap();
    let ul = tbl
        .lookup_enforced(&pid("origin"), MeshRouteColor::Upload)
        .unwrap();
    assert_eq!(
        dl.hops,
        vec![nid("c2")],
        "Download must choose clean reverse c2"
    );
    assert_eq!(
        ul.hops,
        vec![nid("c1")],
        "Upload must choose clean forward c1"
    );
}

#[test]
fn sim_04_windlord_q_ema_shifts_traffic_before_packet_loss() {
    let mut topo = MeshTopologySnapshot::default();
    // Both paths have 0% loss and identical OWD, but c1 reverse carries high windlord q_ema.
    topo.peer_edges.extend(bidir_edge(
        "edge",
        "c1",
        30_000,
        30_000,
        0,
        Q_HIGH_U16 + 10_000,
    ));
    topo.peer_edges
        .extend(bidir_edge("edge", "c2", 35_000, 35_000, 0, 1_000));
    topo.origin_legs.push(OriginLegEdge {
        pop: nid("c1"),
        pool_id: pid("origin"),
        healthy: true,
        ttfb_ewma_us: 5_000,
        rev_goodput_kbps: 500_000,
        error_rate_bps: 0,
        windlord_q_ema_u16: 0,
    });
    topo.origin_legs.push(OriginLegEdge {
        pop: nid("c2"),
        pool_id: pid("origin"),
        healthy: true,
        ttfb_ewma_us: 5_000,
        rev_goodput_kbps: 500_000,
        error_rate_bps: 0,
        windlord_q_ema_u16: 0,
    });

    let mut solver = CspfSolver::new(nid("edge"), 2);
    let tbl = solver.recompute(&topo, MeshExecutionMode::Enforce, 1_000);
    let dl = tbl
        .lookup_enforced(&pid("origin"), MeshRouteColor::Download)
        .unwrap();
    assert_eq!(
        dl.hops,
        vec![nid("c2")],
        "windlord q_ema must steer away from c1 before loss"
    );
}

#[test]
fn sim_05_data_liveness_prevents_saturation_false_failover_and_detects_real_cut() {
    let mut tracker = DataLivenessTracker::new();
    let peer = nid("pop-fra");
    let interval_ns = 50_000_000; // 50 ms fast probe
    let last_probe_ns = 0;

    // Simulate 100% probe loss for 300 ms while payload RX keeps growing.
    tracker.observe_rx_bytes(peer.clone(), 1_000, 0);
    tracker.observe_rx_bytes(peer.clone(), 4_000, 80_000_000);
    tracker.observe_rx_bytes(peer.clone(), 9_000, 160_000_000);
    tracker.observe_rx_bytes(peer.clone(), 16_000, 240_000_000);
    let verdict_saturated = tracker.evaluate(&peer, last_probe_ns, interval_ns, 300_000_000);
    assert_eq!(verdict_saturated, LivenessVerdict::SavedByData);
    assert_eq!(tracker.saves_total(), 1);

    // Now simulate a real link cut: both probes and RX freeze.
    let mut cut_tracker = DataLivenessTracker::new();
    cut_tracker.observe_rx_bytes(peer.clone(), 10_000, 0);
    cut_tracker.observe_rx_bytes(peer.clone(), 10_000, 100_000_000);
    cut_tracker.observe_rx_bytes(peer.clone(), 10_000, 200_000_000);
    let verdict_cut = cut_tracker.evaluate(&peer, 0, interval_ns, 270_000_000);
    assert_eq!(verdict_cut, LivenessVerdict::LinkDown);
}

#[test]
fn sim_06_fast_attack_detects_upward_step_under_250ms() {
    let mut det = FastAttackDetector::default();
    assert!(!det.observe(1_000, 1_000, 0));
    assert!(det.observe(
        FAST_ATTACK_STEP_US + 5_000,
        FAST_ATTACK_STEP_US + 5_000,
        50_000_000
    ));
    // Rate-limited within 250 ms window.
    assert!(!det.observe(
        FAST_ATTACK_STEP_US + 10_000,
        FAST_ATTACK_STEP_US + 10_000,
        100_000_000
    ));
    // Fires again after 250 ms elapsed.
    assert!(det.observe(
        FAST_ATTACK_STEP_US + 10_000,
        FAST_ATTACK_STEP_US + 10_000,
        310_000_000
    ));
}

#[test]
fn sim_07_twenty_headends_stagger_switches_without_herding() {
    let mut zero_count = 0usize;
    let mut one_count = 0usize;
    for i in 0..20u64 {
        let bit = confirm_jitter_bit(i + 1, 99, 10, true);
        if bit == 0 {
            zero_count += 1;
        } else {
            one_count += 1;
        }
        assert_eq!(confirm_jitter_bit(i + 1, 99, 10, false), 0);
    }
    assert!(
        zero_count > 4 && one_count > 4,
        "jitter distribution skewed: {zero_count}/{one_count}"
    );

    // Verify hysteresis holds healthy route until confirm ticks + hold timer elapse.
    let mut topo = MeshTopologySnapshot::default();
    topo.origin_legs.push(OriginLegEdge {
        pop: nid("a"),
        pool_id: pid("origin"),
        healthy: true,
        ttfb_ewma_us: 60_000,
        rev_goodput_kbps: 500_000,
        error_rate_bps: 0,
        windlord_q_ema_u16: 0,
    });
    let mut solver = CspfSolver::new(nid("a"), 2);
    let t0 = solver.recompute(&topo, MeshExecutionMode::Enforce, 0);
    assert!(
        t0.lookup_enforced(&pid("origin"), MeshRouteColor::Download)
            .is_none()
    );

    // Introduce better relay b (saves > 12%), but within 20s hold-down it must stay direct.
    topo.peer_edges
        .extend(bidir_edge("a", "b", 10_000, 10_000, 0, 0));
    topo.origin_legs.push(OriginLegEdge {
        pop: nid("b"),
        pool_id: pid("origin"),
        healthy: true,
        ttfb_ewma_us: 5_000,
        rev_goodput_kbps: 500_000,
        error_rate_bps: 0,
        windlord_q_ema_u16: 0,
    });
    let t1 = solver.recompute(&topo, MeshExecutionMode::Enforce, 5_000);
    assert!(
        t1.lookup_enforced(&pid("origin"), MeshRouteColor::Download)
            .is_none()
    );

    // After hold-down (25s), switch occurs only after confirm ticks.
    for tick in 0..2 {
        let t = solver.recompute(&topo, MeshExecutionMode::Enforce, 25_000 + tick * 100);
        assert!(
            t.lookup_enforced(&pid("origin"), MeshRouteColor::Download)
                .is_none()
        );
    }
    let switched = solver.recompute(&topo, MeshExecutionMode::Enforce, 26_000);
    assert_eq!(
        switched
            .lookup_enforced(&pid("origin"), MeshRouteColor::Download)
            .map(|r| r.hops.clone()),
        Some(vec![nid("b")])
    );
}

#[test]
fn sim_08_two_node_gauge_solver_falls_back_cleanly_when_stale() {
    let mut solver = ClusterGaugeSolver::new();
    // Phase 1: quiet period establishes clock potentials for both a and b.
    let quiet = vec![
        DirectedGaugeObservation {
            src: nid("a"),
            dst: nid("b"),
            raw_offset_ns: 0,
            baseline_offset_ns: 0,
            rtt_4ts_us: 50_000,
            rtt_floor_us: 50_000,
            jitter_us: 500,
            loss_q16: 0,
        },
        DirectedGaugeObservation {
            src: nid("b"),
            dst: nid("a"),
            raw_offset_ns: 0,
            baseline_offset_ns: 0,
            rtt_4ts_us: 50_000,
            rtt_floor_us: 50_000,
            jitter_us: 500,
            loss_q16: 0,
        },
    ];
    let _ = solver.solve(&nid("a"), &quiet, 1_000_000_000);

    // Phase 2: +50 ms one-way shift on a->b must be attributed solely to a->b.
    let shifted = vec![
        DirectedGaugeObservation {
            src: nid("a"),
            dst: nid("b"),
            raw_offset_ns: 50_000_000,
            baseline_offset_ns: 0,
            rtt_4ts_us: 100_000,
            rtt_floor_us: 50_000,
            jitter_us: 500,
            loss_q16: 0,
        },
        DirectedGaugeObservation {
            src: nid("b"),
            dst: nid("a"),
            raw_offset_ns: 0,
            baseline_offset_ns: 0,
            rtt_4ts_us: 100_000,
            rtt_floor_us: 50_000,
            jitter_us: 500,
            loss_q16: 0,
        },
    ];
    let est = solver.solve(&nid("a"), &shifted, 2_000_000_000);
    let ab = est[&(nid("a"), nid("b"))];
    assert!(ab.attribution_valid);
    assert!(
        ab.owd_shift_us >= 45_000,
        "expected ~50ms shift on a->b, got {}",
        ab.owd_shift_us
    );
    let ba = est[&(nid("b"), nid("a"))];
    assert!(
        ba.owd_shift_us < 5_000,
        "expected ~0ms shift on b->a, got {}",
        ba.owd_shift_us
    );

    // Phase 3: after > 3600s without quiet anchor recalibration, fall back cleanly to rtt/2.
    let stale = solver.solve(&nid("a"), &shifted, 4_000_000_000_000);
    assert!(!stale[&(nid("a"), nid("b"))].attribution_valid);
    assert_eq!(stale[&(nid("a"), nid("b"))].effective_owd_us, 50_000);
}

#[test]
fn sim_09_observe_simulate_enforce_mode_gating() {
    let mut topo = MeshTopologySnapshot::default();
    topo.peer_edges
        .extend(bidir_edge("a", "b", 10_000, 10_000, 0, 0));
    topo.origin_legs.push(OriginLegEdge {
        pop: nid("a"),
        pool_id: pid("origin"),
        healthy: false,
        ttfb_ewma_us: 100_000,
        rev_goodput_kbps: 0,
        error_rate_bps: 5_000,
        windlord_q_ema_u16: 0,
    });
    topo.origin_legs.push(OriginLegEdge {
        pop: nid("b"),
        pool_id: pid("origin"),
        healthy: true,
        ttfb_ewma_us: 10_000,
        rev_goodput_kbps: 500_000,
        error_rate_bps: 0,
        windlord_q_ema_u16: 0,
    });

    let mut obs_solver = CspfSolver::new(nid("a"), 2);
    let obs = obs_solver.recompute(&topo, MeshExecutionMode::Observe, 0);
    assert!(
        obs.lookup_enforced(&pid("origin"), MeshRouteColor::Download)
            .is_none()
    );

    let mut sim_solver = CspfSolver::new(nid("a"), 2);
    let sim = sim_solver.recompute(&topo, MeshExecutionMode::Simulate, 0);
    assert!(
        sim.lookup_enforced(&pid("origin"), MeshRouteColor::Download)
            .is_none()
    );
    assert!(sim.simulated_saved_us > 0);
    assert_eq!(
        sim.lookup_simulated(&pid("origin"), MeshRouteColor::Download)
            .map(|r| r.hops.clone()),
        Some(vec![nid("b")])
    );

    let mut enf_solver = CspfSolver::new(nid("a"), 2);
    let enf = enf_solver.recompute(&topo, MeshExecutionMode::Enforce, 0);
    assert_eq!(
        enf.lookup_enforced(&pid("origin"), MeshRouteColor::Download)
            .map(|r| r.hops.clone()),
        Some(vec![nid("b")])
    );
}

#[test]
fn sim_10_hmac_forgery_and_replay_window_rejection() {
    let secret = [0x42u8; 32];
    let k_ab = derive_pair_probe_key(&secret, "pop-a", "pop-b").unwrap();
    let k_ba = derive_pair_probe_key(&secret, "pop-b", "pop-a").unwrap();
    assert_eq!(k_ab, k_ba, "pair key derivation must be symmetric");

    let probe = ProbeFrameV1 {
        sender: nid("pop-a"),
        boot_epoch: 7,
        seq: 100,
        tx_mono_ns: 123_456,
        echo_seq: 99,
        echo_peer_tx_ns: 120_000,
        echo_dwell_ns: 1_000,
        windlord_q_ema_u16: 512,
        est_bw_kbps: 250_000,
    };
    let mut pkt = encode_signed_probe(&k_ab, &probe).unwrap();
    let keys = HashMap::from([(nid("pop-a"), k_ab)]);
    let ok = decode_and_verify_frame(&pkt, |_, id| keys.get(id).copied()).unwrap();
    assert_eq!(ok, DecodedMeshFrame::Probe(probe));

    // Flip 1 bit in body -> HMAC must fail.
    pkt[10] ^= 0x01;
    assert!(decode_and_verify_frame(&pkt, |_, id| keys.get(id).copied()).is_err());

    let mut win = ReplayWindow::default();
    assert!(win.accept(1, 10));
    assert!(!win.accept(1, 10), "duplicate seq rejected");
    assert!(win.accept(1, 9), "recent out-of-order seq accepted");
    assert!(!win.accept(1, 9));
    assert!(win.accept(1, 100));
    assert!(!win.accept(1, 10), "seq outside 64-slot window rejected");
    assert!(!win.accept(0, 999), "stale boot_epoch rejected");
    assert!(win.accept(2, 1), "new boot_epoch resets window");
}

#[tokio::test]
async fn sim_11_three_pop_live_probing_zero_phantom_loss_and_quiet_downshift() {
    use std::sync::Arc;
    use std::time::Duration;

    let secret = [0x5Au8; 32];
    let names = ["pop-tyo", "pop-sjc", "pop-fra"];
    let mut engines = Vec::new();
    let mut handles = Vec::new();
    let mut roster = Vec::new();

    for name in names {
        let engine = Arc::new(MeshEngineState::new(
            nid(name),
            1,
            secret,
            MeshExecutionMode::Observe,
            2,
        ));
        let handle = spawn_mesh_probe_runtime(Arc::clone(&engine), "127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let addr = handle.local_addr().to_string();
        roster.push(MeshPeerEndpointDto {
            node_id: nid(name),
            probe_addr: addr.clone(),
            relay_addr: addr,
            region: None,
            relay_fingerprint: None,
            can_relay: true,
        });
        engines.push(engine);
        handles.push(handle);
    }

    let origin_specs = [(30_000u32, 1_000u32), (90_000, 50_000), (30_000, 100_000)];
    for (engine, (ttfb_ewma_us, rev_goodput_kbps)) in engines.iter().zip(origin_specs) {
        engine.update_local_origins(vec![OriginLegEdgeV1 {
            pool_id: pid("pool-http"),
            healthy: true,
            ttfb_ewma_us,
            rev_goodput_kbps,
            error_rate_bps: 0,
            windlord_q_ema_u16: 0,
        }]);
        engine
            .apply_roster(Some(secret), &roster, MeshExecutionMode::Observe, 2)
            .unwrap();
    }

    // Cross the 1.0 s (quiet_divider == 20) fast-to-quiet probe downshift.
    tokio::time::sleep(Duration::from_millis(1_600)).await;
    engines[0].set_mode(MeshExecutionMode::Enforce);
    let rt = engines[0].route_table();
    let lsa = engines[0].build_local_lsa();
    assert_eq!(lsa.peers.len(), 2, "expected 2 peers on pop-tyo");
    for p in &lsa.peers {
        assert!(
            p.healthy && p.loss_q16 == 0,
            "unexpected unhealthy or phantom loss on {}: healthy={} loss={}",
            p.peer.as_str(),
            p.healthy,
            p.loss_q16
        );
    }
    assert!(
        rt.lookup_enforced(&pid("pool-http"), MeshRouteColor::Download)
            .is_some(),
        "expected Download to enforce a relay path: {}",
        engines[0].debug_state_summary()
    );
    assert!(
        rt.lookup_enforced(&pid("pool-http"), MeshRouteColor::Upload)
            .is_none(),
        "expected Upload to stay direct: {}",
        engines[0].debug_state_summary()
    );

    for handle in handles {
        handle.shutdown().await;
    }
}

#[test]
fn roster_replacement_validates_all_peers_before_switching_authorization() {
    let engine = MeshEngineState::new(nid("a"), 1, [5; 32], MeshExecutionMode::Enforce, 2);
    let peer = MeshPeerEndpointDto {
        node_id: nid("b"),
        probe_addr: "127.0.0.1:9011".into(),
        relay_addr: "127.0.0.1:9012".into(),
        region: None,
        relay_fingerprint: Some("ab".repeat(32)),
        can_relay: true,
    };
    let apply = |members: &[MeshPeerEndpointDto], mode| engine.apply_roster(None, members, mode, 2);
    apply(std::slice::from_ref(&peer), MeshExecutionMode::Enforce).unwrap();
    let addr = peer.relay_addr.parse().unwrap();
    let mut changed = peer.clone();
    changed.relay_addr = "127.0.0.1:9090".into();
    let mut wrong = peer.clone();
    wrong.node_id = nid("c");
    wrong.relay_fingerprint = Some("invalid".into());
    assert!(apply(&[changed.clone(), wrong], MeshExecutionMode::Off).is_err());
    assert!(apply(&[changed.clone(), peer.clone()], MeshExecutionMode::Off).is_err());
    assert_eq!(engine.mode(), MeshExecutionMode::Enforce);
    assert_eq!(engine.peer_relay_addr(&peer.node_id), Some(addr));
    changed.can_relay = false;
    apply(&[changed], MeshExecutionMode::Enforce).unwrap();
    assert_eq!(engine.peer_relay_addr(&peer.node_id), None);
}

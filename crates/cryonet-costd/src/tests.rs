use super::*;
use cryonet_uapi::{ConnState, MtuState};

fn peer() -> PeerInfo {
    PeerInfo {
        peer_id_hex: "0000000000000007".into(),
        peer_name: "relay".into(),
        cert_capabilities: 1,
        local_path_gen: 1,
        remote_path_gen: 1,
        key_epoch: 2,
        roamed_count: 0,
        sample_seq: 1,
        baseline_ready: true,
        spoofed_packets_dropped: 0,
        last_sample_age_ms: 10,
        rtt_ms: Some(35.0),
        rtt_var_ms: Some(0.0),
        tx_loss_ppm: Some(0),
        rx_loss_ppm: Some(0),
        cert_not_after_unix_secs: Some(2_000_000_000),
        interface: Some("cn-relay".into()),
        state: ConnState::Connected,
        initiator: true,
        peer_session: Some(1),
        conn_gen: Some(1),
        once_connected: true,
        selected_candidate: None,
        pmtu: Some(1443),
        pmtu_verified: true,
        mtu_state: MtuState::Confirmed,
        sent: 0,
        received: 0,
        last_recv_ms: Some(0),
        last_rekey_ms: Some(0),
    }
}

fn snapshot() -> FullMeshStatus {
    FullMeshStatus {
        session: 1,
        echo_interval_ms: 400,
        large_probe_interval_ms: 1000,
        slow_window_len: 32,
        peers: vec![peer()],
        pending: vec![],
    }
}

fn cost(controller: &mut CostController, status: &FullMeshStatus, now: Instant) -> u32 {
    controller.observe(status, &CostConfig::default(), now);
    controller.costs().unwrap()["cn-relay"]
}

#[test]
fn warmup_escapes_blackholes_and_resets_on_path_change() {
    let now = Instant::now();
    let mut controller = CostController::default();
    let mut status = snapshot();
    status.peers[0].baseline_ready = false;
    assert_eq!(cost(&mut controller, &status, now), 500);
    status.peers[0].rx_loss_ppm = Some(468_750);
    status.peers[0].sample_seq += 1;
    assert_eq!(cost(&mut controller, &status, now), 940);
    status.peers[0].rx_loss_ppm = Some(0);
    status.peers[0].baseline_ready = true;
    assert_eq!(cost(&mut controller, &status, now), 60);
    status.peers[0].remote_path_gen += 1;
    status.peers[0].baseline_ready = false;
    status.peers[0].rtt_ms = None;
    assert_eq!(cost(&mut controller, &status, now), 500);
}

#[test]
fn stale_recovery_bypasses_slow_decrease_and_sequence_gate() {
    let now = Instant::now();
    let mut controller = CostController::default();
    let mut status = snapshot();
    assert_eq!(cost(&mut controller, &status, now), 60);
    status.peers[0].last_sample_age_ms = 1201;
    assert_eq!(cost(&mut controller, &status, now), 5000);
    status.peers[0].last_sample_age_ms = 1200;
    assert_eq!(cost(&mut controller, &status, now), 60);
    status.peers[0].tx_loss_ppm = None;
    assert_eq!(cost(&mut controller, &status, now), 5000);
    status.peers[0].tx_loss_ppm = Some(0);
    assert_eq!(cost(&mut controller, &status, now), 60);
    controller.unavailable();
    assert_eq!(controller.costs().unwrap()["cn-relay"], 5000);
    assert_eq!(cost(&mut controller, &status, now), 60);
}

#[test]
fn raw_deadband_and_slow_recovery_track_settled_samples() {
    let start = Instant::now();
    let mut controller = CostController::default();
    let mut status = snapshot();
    status.peers[0].rtt_ms = Some(39.0);
    assert_eq!(cost(&mut controller, &status, start), 60);
    // The raw increase is only 48, even though the rounded costs differ by 50.
    status.peers[0].rtt_ms = Some(87.0);
    status.peers[0].sample_seq += 1;
    assert_eq!(cost(&mut controller, &status, start), 60);
    status.peers[0].rtt_ms = Some(39.0);
    for (loss, expected) in [
        (31_250, 60),
        (62_500, 130),
        (1_000_000, 19_060),
        (0, 19_060),
    ] {
        status.peers[0].sample_seq += 1;
        status.peers[0].tx_loss_ppm = Some(loss);
        assert_eq!(cost(&mut controller, &status, start), expected);
    }
    let end = start + Duration::from_secs(9);
    assert_eq!(cost(&mut controller, &status, end), 19_060);
    status.peers[0].sample_seq += 1;
    assert_eq!(cost(&mut controller, &status, end), 60);
}

#[test]
fn saturated_cost_uses_the_cap_for_recovery_and_survives_stale_telemetry() {
    let start = Instant::now();
    let mut controller = CostController::default();
    let mut status = snapshot();
    status.peers[0].rtt_ms = Some(30_000.0);
    assert_eq!(cost(&mut controller, &status, start), 20_000);
    // A drop to 16,000 falls short of 25% of the capped cost.
    status.peers[0].rtt_ms = Some(15_975.0);
    for elapsed in [0, 9] {
        status.peers[0].sample_seq += 1;
        assert_eq!(
            cost(
                &mut controller,
                &status,
                start + Duration::from_secs(elapsed)
            ),
            20_000
        );
    }
    controller.unavailable();
    assert_eq!(controller.costs().unwrap()["cn-relay"], 20_000);
}

#[test]
fn unavailable_at_startup_differs_from_an_empty_peer_list() {
    let mut controller = CostController::default();
    controller.unavailable();
    assert_eq!(controller.costs(), None);

    let mut status = snapshot();
    status.peers.clear();
    controller.observe(&status, &CostConfig::default(), Instant::now());
    assert_eq!(controller.costs(), Some(BTreeMap::new()));
}

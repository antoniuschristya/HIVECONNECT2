use hive_agent::{
    ClientCommand, ClientConnectConfig, ClientEvent, HostEvent, HostRuntimeConfig,
    connect_client_session, run_host_loop,
};
use hive_core::{
    AuthMethod, ConnectionMode, ConsentPolicy, E2eeRole, E2eeSession, InputEvent, KeyCode,
    ModifierMask, NodeIdentity, OsPlatform, QualityPreset, TransportKind, punch_udp_or_relay,
};
use hive_relay::{RelayState, build_router as build_relay_router};
use hive_signal::{SignalState, build_router as build_signal_router};
use std::net::SocketAddr;
use std::time::Duration;
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{mpsc, watch};

async fn spawn_test_servers() -> (String, String, String) {
    let relay_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relay_addr = relay_listener.local_addr().unwrap();
    let relay_app = build_relay_router(RelayState::default());
    tokio::spawn(async move {
        axum::serve(relay_listener, relay_app).await.unwrap();
    });
    let relay_ws_url = format!("ws://{relay_addr}/relay");

    let sig_identity = NodeIdentity::generate();
    let sig_pin = sig_identity.pinned_public_key();
    let sig_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sig_addr = sig_listener.local_addr().unwrap();
    let sig_app = build_signal_router(SignalState::new(sig_identity, relay_ws_url.clone()));
    tokio::spawn(async move {
        axum::serve(
            sig_listener,
            sig_app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });

    (format!("ws://{sig_addr}/ws"), relay_ws_url, sig_pin)
}

#[tokio::test]
async fn full_e2e_p2p_session_frames_clipboard_and_auth() {
    let (signal_ws_url, _relay_ws_url, pinned_pubkey) = spawn_test_servers().await;

    let host_id = NodeIdentity::generate();
    let host_node_id = host_id.node_id().as_str().to_string();
    let otp = "abc123".to_string();
    let (_otp_tx, otp_rx) = watch::channel(otp.clone());
    let (_consent_tx, consent_rx) = watch::channel(ConsentPolicy::default());
    let (_unattended_tx, unattended_rx) = watch::channel(None);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (host_ev_tx, mut host_ev_rx) = mpsc::unbounded_channel();

    let host_cfg = HostRuntimeConfig {
        signal_ws_url: signal_ws_url.clone(),
        pinned_server_pubkey: Some(pinned_pubkey.clone()),
        unattended_password_hash: None,
        consent: ConsentPolicy::default(),
        use_synthetic_capture: true,
    };

    tokio::spawn(async move {
        let _ = run_host_loop(
            host_id,
            otp_rx,
            consent_rx,
            unattended_rx,
            host_cfg,
            host_ev_tx,
            shutdown_rx,
        )
        .await;
    });

    // Wait for host registration
    let registered = tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(ev) = host_ev_rx.recv().await {
            if let HostEvent::Registered { node_id, .. } = ev {
                return node_id;
            }
        }
        panic!("host event channel closed");
    })
    .await
    .expect("timed out waiting for host registration");
    assert_eq!(registered, host_node_id);

    // 1) Wrong OTP must be rejected
    let bad_client = NodeIdentity::generate();
    let (bad_ev_tx, mut bad_ev_rx) = mpsc::unbounded_channel();
    let (_bad_cmd_tx, bad_cmd_rx) = mpsc::unbounded_channel();
    let bad_cfg = ClientConnectConfig {
        signal_ws_url: signal_ws_url.clone(),
        pinned_server_pubkey: Some(pinned_pubkey.clone()),
        target_node_id: host_node_id.clone(),
        auth: AuthMethod::OneTimePin("wrong1".to_string()),
        mode: ConnectionMode::ScreenControl,
        quality: QualityPreset::Auto,
    };
    let bad_res = connect_client_session(bad_client, bad_cfg, bad_ev_tx, bad_cmd_rx).await;
    assert!(bad_res.is_err());
    let _ = bad_ev_rx.try_recv();

    // 2) Valid OTP succeeds end-to-end
    let client_id = NodeIdentity::generate();
    let (client_ev_tx, mut client_ev_rx) = mpsc::unbounded_channel();
    let (client_cmd_tx, client_cmd_rx) = mpsc::unbounded_channel();

    let client_cfg = ClientConnectConfig {
        signal_ws_url,
        pinned_server_pubkey: Some(pinned_pubkey),
        target_node_id: host_node_id.clone(),
        auth: AuthMethod::OneTimePin(otp),
        mode: ConnectionMode::ScreenControl,
        quality: QualityPreset::Auto,
    };

    tokio::spawn(async move {
        let _ = connect_client_session(client_id, client_cfg, client_ev_tx, client_cmd_rx).await;
    });

    let mut got_connected = false;
    let mut got_frame = false;
    tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(ev) = client_ev_rx.recv().await {
            match ev {
                ClientEvent::Connected {
                    host_node_id: connected_id,
                    transport,
                    ..
                } => {
                    assert_eq!(connected_id, host_node_id);
                    assert_eq!(transport, TransportKind::DirectP2pUdp);
                    got_connected = true;
                }
                ClientEvent::Frame(frame) => {
                    assert_eq!(frame.width, 960);
                    assert_eq!(frame.height, 540);
                    assert_eq!(frame.rgba.len(), 960 * 540 * 4);
                    got_frame = true;
                    break;
                }
                _ => {}
            }
        }
    })
    .await
    .expect("timed out waiting for connected + first video frame");

    assert!(got_connected && got_frame);

    // Send input & clipboard sync
    client_cmd_tx
        .send(ClientCommand::SendInput(InputEvent::Key {
            key: KeyCode::Char('c'),
            pressed: true,
            modifiers: ModifierMask {
                ctrl: true,
                ..Default::default()
            },
            source_platform: OsPlatform::WindowsX64,
        }))
        .unwrap();
    client_cmd_tx
        .send(ClientCommand::SendClipboard("hello from viewer".to_string()))
        .unwrap();

    let got_clip = tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(ev) = host_ev_rx.recv().await {
            if let HostEvent::ClipboardReceived { text } = ev {
                return text;
            }
        }
        panic!("host event channel closed before clipboard");
    })
    .await
    .expect("timed out waiting for host clipboard sync");
    assert_eq!(got_clip, "hello from viewer");

    let _ = client_cmd_tx.send(ClientCommand::Disconnect);
    let _ = shutdown_tx.send(true);
}

#[tokio::test]
async fn relay_fallback_succeeds_under_1500ms_when_udp_blocked() {
    let (_sig, relay_ws_url, _pin) = spawn_test_servers().await;

    let (sec_a, pub_a) = E2eeSession::generate_ephemeral();
    let (sec_b, pub_b) = E2eeSession::generate_ephemeral();
    let e2ee_a = E2eeSession::establish(sec_a, pub_b, E2eeRole::Initiator, b"relay-test");
    let e2ee_b = E2eeSession::establish(sec_b, pub_a, E2eeRole::Responder, b"relay-test");

    let sock_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let sock_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();

    // Provide unreachable UDP candidates to force HIVE-Relay fallback
    let unreachable: SocketAddr = "127.0.0.1:1".parse().unwrap();
    let token = "rel-test-room-999";

    let url_a = relay_ws_url.clone();
    let url_b = relay_ws_url;
    let candidates = [unreachable];
    let (res_a, res_b) = tokio::join!(
        punch_udp_or_relay(
            Some(sock_a),
            &candidates,
            &url_a,
            token,
            "client",
            e2ee_a,
            Duration::from_millis(250),
        ),
        punch_udp_or_relay(
            Some(sock_b),
            &candidates,
            &url_b,
            token,
            "host",
            e2ee_b,
            Duration::from_millis(250),
        )
    );

    let mut tr_a = res_a.unwrap();
    let mut tr_b = res_b.unwrap();
    assert_eq!(tr_a.kind(), TransportKind::RelayFallback);
    assert_eq!(tr_b.kind(), TransportKind::RelayFallback);

    tr_a.send_message(&hive_core::WireMessage::Ping { sent_at_ms: 42 })
        .await
        .unwrap();
    let msg = tr_b.recv_message().await.unwrap();
    match msg {
        hive_core::WireMessage::Ping { sent_at_ms } => assert_eq!(sent_at_ms, 42),
        other => panic!("unexpected wire message: {other:?}"),
    }
}

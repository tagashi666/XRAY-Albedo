use super::test_server::{echo_peer, recv_echo, FakeTurn, ServerAuth};
use super::*;

#[tokio::test]
async fn authentication_shared_allocation_and_channel_bind_work() {
    let server = FakeTurn::start(ServerAuth::Good).await;
    let (peer, _echo) = echo_peer().await;
    let config = server.config("user", "pass", 60, 1, false);
    let first = connect(&config, peer, None)
        .await
        .expect("first allocation");
    let second = connect(&config, peer, None)
        .await
        .expect("second connection");
    assert!(Arc::ptr_eq(&first.allocation, &second.allocation));
    assert_eq!(first.allocation.refs.load(Ordering::SeqCst), 2);
    assert_eq!(server.counts().await.authenticated_allocates, 1);

    for i in 0..8u8 {
        let payload = vec![i; 20 + usize::from(i)];
        first.send(&payload).await.unwrap();
        recv_echo(&first, &payload).await;
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    let counts = server.counts().await;
    assert_eq!(counts.permissions, 1);
    assert_eq!(counts.channel_binds, 1);
    assert!(counts.send_indications >= 4, "{counts:?}");
    assert!(counts.channel_data >= 1, "{counts:?}");

    // The other connection sees data delivered to the same peer; its queue
    // still holds the echoes from the first connection's sends.
    first.send(b"shared").await.unwrap();
    let mut buf = vec![0u8; 32];
    let mut saw_shared = false;
    for _ in 0..16 {
        let n = tokio::time::timeout(Duration::from_millis(500), second.recv(&mut buf))
            .await
            .expect("second recv timeout")
            .expect("second recv");
        if &buf[..n] == b"shared" {
            saw_shared = true;
            break;
        }
    }
    assert!(saw_shared);
    drop(first);
    drop(second);
}

#[tokio::test]
async fn bad_password_and_dead_server_fail_over_or_timeout() {
    let bad = FakeTurn::start(ServerAuth::BadPassword).await;
    let (peer, _echo) = echo_peer().await;
    let config = bad.config("user", "pass", 60, 10, false);
    let error = connect(&config, peer, None).await.unwrap_err();
    assert!(
        error.to_string().contains("rejected") || error.to_string().contains("authentication"),
        "{error}"
    );

    let good = FakeTurn::start(ServerAuth::Good).await;
    let dead = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let dead_addr = dead.local_addr().unwrap();
    drop(dead);
    let failover = Arc::new(TurnConfig {
        servers: vec![
            TurnServer {
                server: dead_addr.to_string(),
                username: "user".to_owned(),
                password: Zeroizing::new("pass".to_owned()),
            },
            TurnServer {
                server: good.addr.to_string(),
                username: "user".to_owned(),
                password: Zeroizing::new("pass".to_owned()),
            },
        ],
        timeout_ms: 500,
        lifetime_secs: 60,
        idle_secs: 10,
        no_channel_bind: true,
        socket_options: None,
        network_changes: None,
    });
    let conn = connect(&failover, peer, None).await.expect("failover");
    conn.send(b"failover").await.unwrap();
    recv_echo(&conn, b"failover").await;

    let only_dead = Arc::new(TurnConfig {
        servers: vec![TurnServer {
            server: dead_addr.to_string(),
            username: "user".to_owned(),
            password: Zeroizing::new("pass".to_owned()),
        }],
        timeout_ms: 500,
        lifetime_secs: 60,
        idle_secs: 10,
        no_channel_bind: false,
        socket_options: None,
        network_changes: None,
    });
    let start = Instant::now();
    assert!(connect(&only_dead, peer, None).await.is_err());
    assert!(start.elapsed() < Duration::from_secs(3));
}

#[tokio::test]
async fn stale_nonce_is_retried_and_no_channel_bind_keeps_indications() {
    let server = FakeTurn::start(ServerAuth::StaleOnce).await;
    let (peer, _echo) = echo_peer().await;
    let config = server.config("user", "pass", 60, 10, true);
    let conn = connect(&config, peer, None)
        .await
        .expect("stale nonce retry");
    for i in 0..6u8 {
        let payload = vec![i; 16];
        conn.send(&payload).await.unwrap();
        recv_echo(&conn, &payload).await;
    }
    let counts = server.counts().await;
    assert_eq!(counts.authenticated_allocates, 1, "{counts:?}");
    assert_eq!(counts.channel_binds, 0, "{counts:?}");
    assert!(counts.send_indications >= 6, "{counts:?}");
}

#[tokio::test]
async fn idle_release_deallocates_and_a_new_connection_allocates_again() {
    let server = FakeTurn::start(ServerAuth::Good).await;
    let (peer, _echo) = echo_peer().await;
    let config = server.config("user", "pass", 60, 1, true);
    let conn = connect(&config, peer, None).await.expect("allocate");
    let allocation = conn.allocation.clone();
    conn.send(b"idle").await.unwrap();
    recv_echo(&conn, b"idle").await;
    drop(conn);
    for _ in 0..50 {
        if allocation.closed.load(Ordering::Acquire) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        allocation.closed.load(Ordering::Acquire),
        "idle allocation did not stop"
    );
    let counts = server.counts().await;
    assert_eq!(counts.deallocates, 1, "{counts:?}");
    let again = connect(&config, peer, None).await.expect("reallocate");
    assert_eq!(server.counts().await.authenticated_allocates, 2);
    drop(again);
}

#[tokio::test]
async fn three_failed_refreshes_stop_the_allocation() {
    let server = FakeTurn::start(ServerAuth::FailRefresh).await;
    let (peer, _echo) = echo_peer().await;
    let config = server.config("user", "pass", 60, 10, true);
    let conn = connect(&config, peer, None).await.expect("allocate");
    let allocation = conn.allocation.clone();
    // Force the first refresh on the next 2-second tick instead of waiting
    // 40 seconds for 2/3 of the lifetime.
    *allocation
        .next_refresh
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = Instant::now();
    for _ in 0..150 {
        if allocation.closed.load(Ordering::Acquire) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let counts = server.counts().await;
    assert!(
        allocation.closed.load(Ordering::Acquire),
        "refresh failures did not stop it: {counts:?}"
    );
    assert!(counts.refreshes >= 3, "{counts:?}");
    let mut buf = [0u8; 8];
    assert!(conn.recv(&mut buf).await.is_err());
}

#[tokio::test]
async fn a_short_receive_buffer_reports_the_turn_error() {
    let server = FakeTurn::start(ServerAuth::Good).await;
    let (peer, _echo) = echo_peer().await;
    let config = server.config("user", "pass", 60, 10, true);
    let conn = connect(&config, peer, None).await.expect("allocate");
    conn.send(&[7u8; 100]).await.unwrap();
    let mut small = [0u8; 10];
    let error = tokio::time::timeout(Duration::from_secs(4), conn.recv(&mut small))
        .await
        .expect("timeout")
        .unwrap_err();
    assert!(error.to_string().contains("short buffer"), "{error}");
}

#[tokio::test]
async fn masked_udp_socket_carries_freedom_style_flows_over_turn() {
    let server = FakeTurn::start(ServerAuth::Good).await;
    let (peer, _echo) = echo_peer().await;
    let masks = Arc::new(crate::hysteria::HysteriaCarrierConfig {
        turn: Some(server.config("user", "pass", 60, 10, true)),
        ..Default::default()
    });
    let socket = StdUdpSocket::bind("127.0.0.1:0").unwrap();
    let masked = crate::MaskedUdpSocket::connect(socket, peer, &masks, None)
        .await
        .expect("masked turn socket");
    for i in 0..3u8 {
        let payload = [i; 17];
        masked.send(&payload).await.unwrap();
        let mut buf = [0u8; 64];
        let (n, from) = tokio::time::timeout(Duration::from_secs(4), masked.recv(&mut buf))
            .await
            .expect("timeout")
            .expect("recv");
        assert_eq!(&buf[..n], &payload);
        assert_eq!(from, peer);
    }
}

/// The normalized wire exchange of the fixed trace sequence against a
/// recording Pion TURN server, compared with pinned Xray-core's own client by
/// `scripts/check-turn-interop.sh`.
#[tokio::test]
#[ignore = "requires XRAY_TURN_TRACE_PROXY and XRAY_TURN_TRACE_ECHO from tools/turn-trace"]
async fn wire_trace_matches_the_xray_go_oracle() {
    let proxy: SocketAddr = std::env::var("XRAY_TURN_TRACE_PROXY")
        .expect("XRAY_TURN_TRACE_PROXY")
        .parse()
        .unwrap();
    let peer: SocketAddr = std::env::var("XRAY_TURN_TRACE_ECHO")
        .expect("XRAY_TURN_TRACE_ECHO")
        .parse()
        .unwrap();
    let config = Arc::new(TurnConfig {
        servers: vec![TurnServer {
            server: proxy.to_string(),
            username: "user".to_owned(),
            password: Zeroizing::new("pass".to_owned()),
        }],
        timeout_ms: 3000,
        lifetime_secs: 60,
        idle_secs: 60,
        no_channel_bind: true,
        socket_options: None,
        network_changes: None,
    });
    let conn = connect(&config, peer, None).await.expect("allocate");
    for i in 0..3u8 {
        let payload = format!("turn-trace-{i}").into_bytes();
        conn.send(&payload).await.unwrap();
        let mut buf = [0u8; 64];
        let n = tokio::time::timeout(Duration::from_secs(5), conn.recv(&mut buf))
            .await
            .expect("echo timeout")
            .expect("echo recv");
        assert_eq!(&buf[..n], &payload[..]);
    }
}

/// Sends through a Pion TURN server to a local UDP echo peer and back.
#[tokio::test]
#[ignore = "requires XRAY_TURN_SERVER pointing at tools/turn-server"]
async fn live_turn_echo_uses_indications_and_channel_data() {
    let server = std::env::var("XRAY_TURN_SERVER").expect("XRAY_TURN_SERVER");
    let user = std::env::var("XRAY_TURN_USER").unwrap_or_else(|_| "user".to_owned());
    let pass = std::env::var("XRAY_TURN_PASS").unwrap_or_else(|_| "pass".to_owned());
    let (peer, _echo) = echo_peer().await;
    let config = Arc::new(TurnConfig {
        servers: vec![TurnServer {
            server,
            username: user,
            password: Zeroizing::new(pass),
        }],
        timeout_ms: 3000,
        lifetime_secs: 60,
        idle_secs: 1,
        no_channel_bind: false,
        socket_options: None,
        network_changes: None,
    });
    let conn = connect(&config, peer, None).await.expect("allocate");
    for i in 0..8u8 {
        let payload = vec![i; 32 + usize::from(i)];
        conn.send(&payload).await.unwrap();
        recv_echo(&conn, &payload).await;
        if i == 0 {
            assert_ne!(conn.local_addr(), peer);
        }
    }
    drop(conn);
    tokio::time::sleep(Duration::from_millis(2500)).await;
}

/// A bad password is refused during allocation.
#[tokio::test]
#[ignore = "requires XRAY_TURN_SERVER pointing at tools/turn-server"]
async fn live_turn_refuses_bad_password() {
    let server = std::env::var("XRAY_TURN_SERVER").expect("XRAY_TURN_SERVER");
    let (peer, _echo) = echo_peer().await;
    let config = Arc::new(TurnConfig {
        servers: vec![TurnServer {
            server,
            username: std::env::var("XRAY_TURN_USER").unwrap_or_else(|_| "user".to_owned()),
            password: Zeroizing::new("wrong".to_owned()),
        }],
        timeout_ms: 800,
        lifetime_secs: 60,
        idle_secs: 1,
        no_channel_bind: false,
        socket_options: None,
        network_changes: None,
    });
    assert!(connect(&config, peer, None).await.is_err());
}

/// A freedom-style masked socket through the live Pion TURN server.
#[tokio::test]
#[ignore = "requires XRAY_TURN_SERVER pointing at tools/turn-server"]
async fn live_masked_udp_socket_carries_over_turn() {
    let server = std::env::var("XRAY_TURN_SERVER").expect("XRAY_TURN_SERVER");
    let user = std::env::var("XRAY_TURN_USER").unwrap_or_else(|_| "user".to_owned());
    let pass = std::env::var("XRAY_TURN_PASS").unwrap_or_else(|_| "pass".to_owned());
    let (peer, _echo) = echo_peer().await;
    let masks = Arc::new(crate::hysteria::HysteriaCarrierConfig {
        turn: Some(Arc::new(TurnConfig {
            servers: vec![TurnServer {
                server,
                username: user,
                password: Zeroizing::new(pass),
            }],
            timeout_ms: 3000,
            lifetime_secs: 60,
            idle_secs: 1,
            no_channel_bind: false,
            socket_options: None,
            network_changes: None,
        })),
        ..Default::default()
    });
    let socket = StdUdpSocket::bind("127.0.0.1:0").unwrap();
    let masked = crate::MaskedUdpSocket::connect(socket, peer, &masks, None)
        .await
        .expect("masked turn socket");
    masked.send(b"live-masked").await.unwrap();
    let mut buf = [0u8; 64];
    let (n, from) = tokio::time::timeout(Duration::from_secs(5), masked.recv(&mut buf))
        .await
        .expect("timeout")
        .expect("recv");
    assert_eq!(&buf[..n], b"live-masked");
    assert_eq!(from, peer);
}

#[tokio::test]
async fn network_change_rebinds_socket_allocation_permissions_and_channel() {
    let server = FakeTurn::start(ServerAuth::Good).await;
    let (peer, _echo) = echo_peer().await;
    let changes = crate::NetworkChanges::default();
    let base = server.config("user", "pass", 60, 1, false);
    let config = Arc::new(TurnConfig {
        servers: base.servers.clone(),
        timeout_ms: base.timeout_ms,
        lifetime_secs: base.lifetime_secs,
        idle_secs: base.idle_secs,
        no_channel_bind: base.no_channel_bind,
        socket_options: None,
        network_changes: Some(changes.clone()),
    });
    let conn = connect(&config, peer, None)
        .await
        .expect("initial allocation");
    for i in 0..5u8 {
        let payload = vec![i; 24];
        conn.send(&payload).await.unwrap();
        recv_echo(&conn, &payload).await;
    }
    let before = server.counts().await;
    assert_eq!(before.authenticated_allocates, 1);
    assert_eq!(before.permissions, 1);
    assert_eq!(before.channel_binds, 1);

    changes.notify();
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let counts = server.counts().await;
        if counts.authenticated_allocates >= 2
            && counts.permissions >= 2
            && counts.channel_binds >= 2
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "rebind did not complete: {counts:?}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    for i in 0..5u8 {
        let payload = vec![100 + i; 28];
        conn.send(&payload).await.unwrap();
        recv_echo(&conn, &payload).await;
    }
    let after = server.counts().await;
    assert!(
        after.send_indications + after.channel_data
            >= before.send_indications + before.channel_data + 5
    );
}

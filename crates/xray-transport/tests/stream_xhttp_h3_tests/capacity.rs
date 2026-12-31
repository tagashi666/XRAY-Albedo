//! Exercise capacity notifications without timing the local TLS handshake.
use super::*;
use tokio::sync::Notify;
use xray_transport::{mobile_budget::Budget, BoxedTransportStream};

fn packet_transport(budget: &Budget) -> XhttpTransport {
    budget.sync_scope(|| xhttp_h3_transport(XhttpModeSelection::PacketUp, unlimited_xmux(), 4))
}

// The global admission permits belong to pool members. Give independent
// background pools clones of one test QUIC connection so saturating the
// admission limit does not require hundreds of sockets or handshakes.
// The pool being exercised always uses its own real network dials.
async fn occupy(
    budget: &Budget,
    count: usize,
    posts: bool,
) -> (TestServer, Vec<BoxedTransportStream>, Vec<ServerStream>) {
    let (tls, addr, server) = server_with_transport_options(None, Some(256), None).await;
    let dials = Arc::new(AtomicUsize::new(0));
    let connect = h3_network_dial(tls, addr, dials.clone());
    let client = budget.scope(connect()).await.unwrap();
    let dial = h3_dial(client, Arc::new(AtomicUsize::new(0)));
    let mut flows = Vec::new();
    let mut held = Vec::new();
    for _ in 0..count {
        let mut flow = packet_transport(budget)
            .open_stream_with_h3_dial(dial.clone())
            .await
            .unwrap();
        let (get, mut download) = server.accept().await;
        assert_eq!(get.method(), Method::GET);
        assert!(drain_request(&mut download).await.unwrap().is_empty());
        held.push(download);
        if posts {
            flow.write_all(b"held").await.unwrap();
            let (post, mut upload) = server.accept().await;
            assert_eq!(post.method(), Method::POST);
            assert_eq!(drain_request(&mut upload).await.unwrap(), b"held");
            held.push(upload);
        }
        flows.push(flow);
    }
    assert_eq!(dials.load(Ordering::Acquire), 1);
    (server, flows, held)
}

#[tokio::test]
async fn waiting_get_can_share_the_last_dial_as_soon_as_its_first_get_opens() {
    let budget = Budget::low_memory();
    let _occupied = occupy(&budget, 127, false).await;
    let (tls, addr, server) = server_with_transport_options(None, Some(8), None).await;
    let dials = Arc::new(AtomicUsize::new(0));
    let dial = h3_network_dial(tls, addr, dials.clone());
    let pool = packet_transport(&budget);
    let started = Arc::new(Notify::new());
    let resume = Arc::new(Notify::new());
    let delayed: XhttpH3Dial = {
        let started = started.clone();
        let resume = resume.clone();
        let dial = dial.clone();
        Arc::new(move || {
            started.notify_one();
            let resume = resume.clone();
            let connection = dial();
            Box::pin(async move {
                resume.notified().await;
                connection.await
            })
        })
    };

    // The first task has the last of 128 download permits but no pool
    // member exists yet. Poll the second to its admission wait before
    // letting the first start its real QUIC handshake.
    let first = pool.open_stream_with_h3_dial(delayed);
    tokio::pin!(first);
    timeout(DEADLINE, async {
        tokio::select! {
            _ = &mut first => panic!("the paused dial finished"),
            () = started.notified() => {}
        }
    })
    .await
    .expect("first GET did not reach the dial");
    let second = pool.open_stream_with_h3_dial(dial);
    tokio::pin!(second);
    assert!(timeout(Duration::from_millis(30), &mut second)
        .await
        .is_err());
    resume.notify_one();
    let _first = timeout(DEADLINE, first).await.unwrap().unwrap();
    let (get, _still_active) = server.accept().await;
    assert_eq!(get.method(), Method::GET);

    // Keep the first response pending. Neither GET release nor an idle
    // connection can rescue a waiter which missed the opening event.
    let mut reader = timeout(DEADLINE, second)
        .await
        .expect("newly usable GET slot did not wake its waiter")
        .unwrap();
    let (get, mut reply) = server.accept().await;
    assert_eq!(get.method(), Method::GET);
    assert!(drain_request(&mut reply).await.unwrap().is_empty());
    reply.send_response(response(StatusCode::OK)).await.unwrap();
    reply
        .send_data(Bytes::from_static(b"second"))
        .await
        .unwrap();
    reply.finish().await.unwrap();
    let mut received = Vec::new();
    timeout(DEADLINE, reader.read_to_end(&mut received))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(received, b"second");
    assert_eq!(dials.load(Ordering::Acquire), 1);
}

#[tokio::test]
async fn waiting_post_retries_a_freed_stream_on_a_still_busy_upload_connection() {
    // Exercise both the local cap and an exhausted peer MAX_STREAMS.
    for peer_limit in [8, 2] {
        timeout(Duration::from_secs(8), busy_upload(peer_limit))
            .await
            .expect("POST stalled behind a busy sibling");
    }
}

async fn busy_upload(peer_limit: u32) {
    let budget = Budget::low_memory();
    let _occupied = occupy(&budget, 31, true).await;
    let (tls, addr, server) = server_with_transport_options(None, Some(peer_limit), None).await;
    let dials = Arc::new(AtomicUsize::new(0));
    let dial = h3_network_dial(tls, addr, dials.clone());
    let pool = packet_transport(&budget);
    let mut flows = Vec::new();
    let mut gets = Vec::new();
    for _ in 0..3 {
        flows.push(pool.open_stream_with_h3_dial(dial.clone()).await.unwrap());
        let (get, download) = server.accept().await;
        assert_eq!(get.method(), Method::GET);
        gets.push(download);
    }
    let mut replies = Vec::new();
    for (flow, payload) in flows.iter_mut().zip([b"post", b"busy"]) {
        flow.write_all(payload).await.unwrap();
        let (post, mut upload) = server.accept().await;
        assert_eq!(post.method(), Method::POST);
        assert_eq!(
            drain_request(&mut upload).await.unwrap(),
            payload.as_slice()
        );
        replies.push(upload);
    }
    assert_eq!(dials.load(Ordering::Acquire), 4);
    // Filling the four-byte pipe twice proves the worker has detached
    // the first body. All 32 upload permits and both local slots are busy.
    timeout(DEADLINE, flows[2].write_all(b"nextlast"))
        .await
        .unwrap()
        .unwrap();
    assert!(timeout(Duration::from_millis(30), server.accept())
        .await
        .is_err());

    // Complete just one response. The other POST keeps the sole upload
    // connection busy, so waiting for a fully idle member would deadlock.
    let mut first = replies.remove(0);
    first.send_response(response(StatusCode::OK)).await.unwrap();
    first.finish().await.unwrap();
    for expected in [b"next", b"last"] {
        let (post, mut reply) = server.accept().await;
        assert_eq!(post.method(), Method::POST);
        assert_eq!(
            drain_request(&mut reply).await.unwrap(),
            expected.as_slice()
        );
        reply.send_response(response(StatusCode::OK)).await.unwrap();
        reply.finish().await.unwrap();
    }
    assert_eq!(dials.load(Ordering::Acquire), 4);
    drop((replies, gets, flows));
}

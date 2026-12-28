use super::*;
use crate::xdns::{message, XdnsDomain, XdnsResolver};
use bytes::Bytes;
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, UdpSocket},
    time::timeout,
};

const WAIT: Duration = Duration::from_secs(5);

#[test]
fn kcp_fragment_id_wrap_waits_for_the_oldest_incomplete_packet_to_expire() {
    let mut window = FragmentWindow::default();
    let start = Instant::now();
    assert!(window.admit(start));
    for _ in 1..256 {
        assert!(window.admit(start + Duration::from_secs(1)));
    }
    assert!(!window.admit(start + Duration::from_millis(4999)));
    assert!(window.admit(start + Duration::from_secs(5)));
    assert!(!window.admit(start + Duration::from_secs(5)));
    assert!(window.admit(start + Duration::from_secs(6)));
}

fn domain(len_limit: i32) -> XdnsDomain {
    XdnsDomain {
        name: "t.example.com".into(),
        len_limit,
        label_limit: 63,
        types: vec![],
        edns0: 1232,
        alphabet: String::new(),
    }
}

fn config(resolvers: Vec<XdnsResolver>, len_limit: i32) -> XdnsConfig {
    XdnsConfig {
        domains: vec![domain(len_limit)],
        resolvers,
        extra_poll: 0,
    }
}

#[tokio::test]
async fn failed_xdns_connect_releases_earlier_udp_reader() {
    struct Protector;
    impl crate::SocketProtector for Protector {
        fn protect(&self, _: crate::SocketHandle) -> io::Result<()> {
            Ok(())
        }
    }

    let protector = Arc::new(Protector);
    let held_by_resolver = Arc::downgrade(&protector);
    let settings = config(
        vec![
            XdnsResolver::Udp(vec!["127.0.0.1:53".parse().unwrap()]),
            XdnsResolver::Udp(vec![]),
        ],
        255,
    );
    let error = XdnsClient::connect(&settings, Some(protector))
        .await
        .unwrap_err();
    assert!(matches!(error, XdnsError::Resolver(_)));
    // The failed constructor has returned; an idle reader must also release
    // its socket and protector without waiting for a network packet.
    timeout(WAIT, async {
        while held_by_resolver.upgrade().is_some() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the UDP reader stopped");
}

/// The bytes a query's name carries.
fn carried(query: &[u8], len_limit: i32) -> (Vec<u8>, u16, Option<u16>) {
    let (name, qtype, edns0) = message::question(query).unwrap();
    let domain = Domain::new("t.example.com", len_limit, 63, &[qtype], 0, "").unwrap();
    (domain.decode(&name), qtype, edns0)
}

async fn next_query(socket: &UdpSocket) -> (Vec<u8>, SocketAddr) {
    let mut buf = vec![0u8; 512];
    let (length, from) = timeout(WAIT, socket.recv_from(&mut buf))
        .await
        .expect("a query")
        .unwrap();
    buf.truncate(length);
    (buf, from)
}

#[tokio::test]
async fn a_packet_rides_in_one_query_under_the_client_id() {
    let resolver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let client = XdnsClient::connect(
        &config(
            vec![XdnsResolver::Udp(vec![resolver.local_addr().unwrap()])],
            255,
        ),
        None,
    )
    .await
    .unwrap();
    client.send(b"hello").unwrap();
    let (query, _) = next_query(&resolver).await;
    let (data, qtype, edns0) = carried(&query, 255);
    // No types configured asks for TXT; the domain's size goes out in OPT.
    assert_eq!(qtype, 16);
    assert_eq!(edns0, Some(1232));
    let mut id = client.shared.client_id;
    id[0] |= type_bits(16);
    assert_eq!(data[..8], id);
    assert_eq!(data[8], 3);
    assert_eq!(&data[12..], b"hello");

    assert!(client.send(&[]).is_err());
    assert!(client.send(&[0; 4097]).is_err());
}

#[tokio::test]
async fn a_large_packet_goes_out_in_fragments() {
    let resolver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let client = XdnsClient::connect(
        &config(
            vec![XdnsResolver::Udp(vec![resolver.local_addr().unwrap()])],
            80,
        ),
        None,
    )
    .await
    .unwrap();
    let capacity = Domain::new("t.example.com", 80, 63, &[16], 0, "")
        .unwrap()
        .capacity();
    let packet: Vec<u8> = (0..300).map(|i| i as u8).collect();
    client.send(&packet).unwrap();
    let count = packet.len().div_ceil(capacity - 15);
    let mut joined = Vec::new();
    let mut random = None;
    for index in 0..count {
        let (query, _) = next_query(&resolver).await;
        let (data, ..) = carried(&query, 80);
        assert_eq!(data[8], 0xC3);
        // The padding is drawn once for all of a packet's fragments.
        assert_eq!(*random.get_or_insert(data[9..12].to_vec()), data[9..12]);
        assert_eq!(data[12], 1, "the first fragment id");
        assert_eq!(usize::from(data[13]), index);
        assert_eq!(usize::from(data[14]), count);
        joined.extend_from_slice(&data[15..]);
    }
    assert_eq!(joined, packet);
}

#[tokio::test]
async fn answers_bring_packets_and_then_polls() {
    let resolver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = resolver.local_addr().unwrap();
    let client = XdnsClient::connect(&config(vec![XdnsResolver::Udp(vec![address])], 255), None)
        .await
        .unwrap();
    client.send(b"ping").unwrap();
    let (query, from) = next_query(&resolver).await;
    let answer = message::txt_answer(&query, &message::frame(&[b"pong", b"again"]));
    resolver.send_to(&answer, from).await.unwrap();
    for expected in [&b"pong"[..], b"again"] {
        let packet = timeout(WAIT, client.recv()).await.unwrap().unwrap();
        assert_eq!(packet.data, expected);
        assert_eq!(packet.from, address);
    }
    // An answer that carried packets starts the polls: eight bytes of
    // padding after the id.
    let (query, _) = next_query(&resolver).await;
    let (data, ..) = carried(&query, 255);
    assert_eq!((data.len(), data[8]), (17, 8));
}

/// An answer from an address that is not the resolver's is not read, though
/// it is well formed and names the tunnel's domain.
#[tokio::test]
async fn an_answer_from_another_address_is_dropped() {
    let resolver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let stranger = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = resolver.local_addr().unwrap();
    let client = XdnsClient::connect(&config(vec![XdnsResolver::Udp(vec![address])], 255), None)
        .await
        .unwrap();
    client.send(b"ping").unwrap();
    let (query, from) = next_query(&resolver).await;
    let forged = message::txt_answer(&query, &message::frame(&[b"forged"]));
    stranger.send_to(&forged, from).await.unwrap();
    let answer = message::txt_answer(&query, &message::frame(&[b"pong"]));
    resolver.send_to(&answer, from).await.unwrap();
    let packet = timeout(WAIT, client.recv()).await.unwrap().unwrap();
    assert_eq!(packet.data, b"pong");
}

#[tokio::test]
async fn queries_go_to_the_resolver_that_sent_fewer() {
    let first = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let second = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let client = XdnsClient::connect(
        &config(
            vec![
                XdnsResolver::Udp(vec![first.local_addr().unwrap()]),
                XdnsResolver::Udp(vec![second.local_addr().unwrap()]),
            ],
            255,
        ),
        None,
    )
    .await
    .unwrap();
    // Xray's balance: 0, 1, 1, 0, 0, 1.
    for i in 0..6u8 {
        client.send(&[i]).unwrap();
    }
    let mut order = Vec::new();
    for _ in 0..6 {
        tokio::select! {
            (query, _) = next_query(&first) => order.push((0, carried(&query, 255).0[12])),
            (query, _) = next_query(&second) => order.push((1, carried(&query, 255).0[12])),
        }
    }
    order.sort_by_key(|(_, packet)| *packet);
    let resolvers: Vec<u8> = order.iter().map(|(resolver, _)| *resolver).collect();
    assert_eq!(resolvers, [0, 1, 1, 0, 0, 1]);
}

#[tokio::test]
async fn tcp_frames_each_message_and_connects_again() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let client = XdnsClient::connect(&config(vec![XdnsResolver::Tcp(vec![address])], 255), None)
        .await
        .unwrap();
    for round in 0..2u8 {
        // The first query takes the connection opened with the client.
        client.send(&[round]).unwrap();
        let (mut connection, _) = timeout(WAIT, listener.accept()).await.unwrap().unwrap();
        let length = connection.read_u16().await.unwrap();
        let mut query = vec![0; usize::from(length)];
        connection.read_exact(&mut query).await.unwrap();
        assert_eq!(carried(&query, 255).0[12..], [round]);
        let answer = message::txt_answer(&query, &message::frame(&[&[round, round]]));
        connection.write_u16(answer.len() as u16).await.unwrap();
        connection.write_all(&answer).await.unwrap();
        let packet = timeout(WAIT, client.recv()).await.unwrap().unwrap();
        assert_eq!(packet.data, [round, round]);
        assert_eq!(packet.from, address);
        // The resolver hangs up; the next query connects again.
        drop(connection);
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[derive(Clone)]
struct TestTls {
    acceptor: tokio_rustls::TlsAcceptor,
    pin: [u8; 32],
}

fn doh_tls(alpn: &[&str]) -> TestTls {
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
    use sha2::{Digest, Sha256};
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let der = certified.cert.der().clone();
    let pin: [u8; 32] = Sha256::digest(&der).into();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        certified.signing_key.serialize_der(),
    ));
    let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
    let mut tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![der], key)
        .unwrap();
    tls.alpn_protocols = alpn.iter().map(|value| value.as_bytes().to_vec()).collect();
    TestTls {
        acceptor: tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(tls)),
        pin,
    }
}

fn doh_resolver(url: String, tls: &TestTls, alpn: &[&str]) -> XdnsResolver {
    XdnsResolver::Doh {
        url,
        worker: 1,
        tls: Some(crate::TlsClientConfig {
            server_name: "localhost".to_owned(),
            allow_insecure: false,
            pinned_peer_cert_sha256: vec![tls.pin],
            verify_peer_cert_by_name: Vec::new(),
            alpn: alpn.iter().map(|value| (*value).to_owned()).collect(),
            fingerprint: Some("unsafe".to_owned()),
        }),
        h3: None,
    }
}

async fn read_http_request(
    stream: &mut tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
) -> Option<(String, Vec<u8>)> {
    let mut data = Vec::new();
    let mut buf = [0u8; 4096];
    let head_end = loop {
        if let Some(end) = data.windows(4).position(|w| w == b"\r\n\r\n") {
            break end;
        }
        let n = stream.read(&mut buf).await.ok()?;
        if n == 0 {
            return None;
        }
        data.extend_from_slice(&buf[..n]);
    };
    let head = String::from_utf8_lossy(&data[..head_end]).into_owned();
    let length = head
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse::<usize>().ok())
                .flatten()
        })
        .unwrap_or(0);
    while data.len() < head_end + 4 + length {
        let n = stream.read(&mut buf).await.ok()?;
        if n == 0 {
            return None;
        }
        data.extend_from_slice(&buf[..n]);
    }
    Some((head, data[head_end + 4..head_end + 4 + length].to_vec()))
}

#[tokio::test]
async fn doh_over_http1_posts_dns_messages_and_returns_the_answer() {
    let tls = doh_tls(&["http/1.1"]);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let requests = std::sync::Arc::clone(&seen);
    let acceptor = tls.acceptor.clone();
    let server = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        let mut stream = acceptor.accept(socket).await.unwrap();
        while let Some((head, body)) = read_http_request(&mut stream).await {
            requests.lock().unwrap().push(head.clone());
            let answer = message::txt_answer(&body, &message::frame(&[b"pong"]));
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\n\r\n",
                answer.len()
            );
            if stream.write_all(response.as_bytes()).await.is_err()
                || stream.write_all(&answer).await.is_err()
            {
                break;
            }
        }
    });
    let url = format!("https://127.0.0.1:{}/dns-query", address.port());
    let config = config(vec![doh_resolver(url, &tls, &["h2", "http/1.1"])], 255);
    let client = XdnsClient::connect(&config, None).await.unwrap();
    client.send(b"ping").unwrap();
    let packet = timeout(WAIT, client.recv()).await.unwrap().unwrap();
    assert_eq!(packet.data, b"pong");
    assert_eq!(packet.from, address);
    let head = seen.lock().unwrap().first().cloned().unwrap();
    assert!(head.starts_with("POST /dns-query HTTP/1.1\r\n"), "{head}");
    assert!(head
        .to_ascii_lowercase()
        .contains("accept: application/dns-message"));
    assert!(head
        .to_ascii_lowercase()
        .contains("content-type: application/dns-message"));
    assert!(!head.to_ascii_lowercase().contains("user-agent:"), "{head}");
    server.abort();
}

#[tokio::test]
async fn doh_follows_go_http_client_redirects() {
    let tls = doh_tls(&["http/1.1"]);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let requests = std::sync::Arc::clone(&seen);
    let acceptor = tls.acceptor.clone();
    let server = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        let mut stream = acceptor.accept(socket).await.unwrap();
        let mut query = Vec::new();
        while let Some((head, body)) = read_http_request(&mut stream).await {
            requests.lock().unwrap().push(head.clone());
            if head.starts_with("POST /dns-query HTTP/1.1") {
                query = body;
                let redirect =
                    b"HTTP/1.1 302 Found\r\nLocation: /resolved\r\nContent-Length: 0\r\n\r\n";
                if stream.write_all(redirect).await.is_err() {
                    break;
                }
            } else if head.starts_with("GET /resolved HTTP/1.1") {
                let answer = message::txt_answer(&query, &message::frame(&[b"redirected"]));
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\n\r\n",
                    answer.len()
                );
                if stream.write_all(response.as_bytes()).await.is_err()
                    || stream.write_all(&answer).await.is_err()
                {
                    break;
                }
            } else {
                break;
            }
        }
    });
    let url = format!("https://127.0.0.1:{}/dns-query", address.port());
    let config = config(vec![doh_resolver(url, &tls, &["http/1.1"])], 255);
    let client = XdnsClient::connect(&config, None).await.unwrap();
    client.send(b"ping").unwrap();
    let packet = timeout(WAIT, client.recv()).await.unwrap().unwrap();
    assert_eq!(packet.data, b"redirected");
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 2, "{seen:?}");
    assert!(seen[0].starts_with("POST /dns-query HTTP/1.1\r\n"));
    assert!(seen[1].starts_with("GET /resolved HTTP/1.1\r\n"));
    assert!(
        !seen[1].to_ascii_lowercase().contains("content-type:"),
        "Go drops body headers when 302 changes the method: {}",
        seen[1]
    );
    server.abort();
}

#[tokio::test]
async fn doh_over_http2_posts_dns_messages_and_returns_the_answer() {
    let tls = doh_tls(&["h2"]);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let acceptor = tls.acceptor.clone();
    let server = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        let stream = acceptor.accept(socket).await.unwrap();
        let mut connection = h2::server::handshake(stream).await.unwrap();
        while let Some(Ok((request, mut respond))) = connection.accept().await {
            assert_eq!(request.method(), http::Method::POST);
            assert_eq!(request.uri().path(), "/dns-query");
            let mut body = request.into_body();
            let mut query = Vec::new();
            while let Some(chunk) = body.data().await {
                let chunk = chunk.unwrap();
                let _ = body.flow_control().release_capacity(chunk.len());
                query.extend_from_slice(&chunk);
            }
            let answer = message::txt_answer(&query, &message::frame(&[b"pong"]));
            let response = http::Response::builder()
                .status(200)
                .header("content-type", "application/dns-message")
                .header("content-length", answer.len())
                .body(())
                .unwrap();
            let mut send = respond.send_response(response, false).unwrap();
            let _ = send.send_data(Bytes::from(answer), true);
        }
    });
    let url = format!("https://127.0.0.1:{}/dns-query", address.port());
    let config = config(vec![doh_resolver(url, &tls, &["h2", "http/1.1"])], 255);
    let client = XdnsClient::connect(&config, None).await.unwrap();
    client.send(b"ping").unwrap();
    let packet = timeout(WAIT, client.recv()).await.unwrap().unwrap();
    assert_eq!(packet.data, b"pong");
    server.abort();
}

#[tokio::test]
async fn doh_honours_429_retry_after_before_sending_another_query() {
    let tls = doh_tls(&["http/1.1"]);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let requests = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let count = std::sync::Arc::clone(&requests);
    let acceptor = tls.acceptor.clone();
    let (responded, first_reply) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let mut responded = Some(responded);
        let (socket, _) = listener.accept().await.unwrap();
        let mut stream = acceptor.accept(socket).await.unwrap();
        while let Some((_head, body)) = read_http_request(&mut stream).await {
            let n = count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if n == 0 {
                let response = b"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 1\r\nContent-Length: 0\r\n\r\n";
                stream.write_all(response).await.unwrap();
                stream.flush().await.unwrap();
                responded.take().unwrap().send(()).unwrap();
            } else {
                let answer = message::txt_answer(&body, &message::frame(&[b"after"]));
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
                    answer.len()
                );
                if stream.write_all(response.as_bytes()).await.is_err()
                    || stream.write_all(&answer).await.is_err()
                {
                    break;
                }
            }
        }
    });
    let url = format!("https://127.0.0.1:{}/dns-query", address.port());
    let config = config(vec![doh_resolver(url, &tls, &["h2", "http/1.1"])], 255);
    let client = XdnsClient::connect(&config, None).await.unwrap();
    client.send(b"first").unwrap();
    // A server-side flush can precede the client processing the response
    // by an arbitrary interval. Anchor this check to the actual cooldown,
    // using the same clock as the resolver instead of a fixed sleep.
    timeout(WAIT, first_reply).await.unwrap().unwrap();
    let resolver = &client.shared.resolvers[0];
    let deadline = timeout(WAIT, async {
        loop {
            if let Some(at) = resolver.retry_after_deadline() {
                break at;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("client never applied Retry-After");
    let remaining = deadline
        .duration_since(std::time::SystemTime::now())
        .unwrap();
    assert!(remaining <= Duration::from_secs(1));
    client.send(b"second").unwrap();
    tokio::time::sleep(remaining / 2).await;
    assert_eq!(requests.load(std::sync::atomic::Ordering::SeqCst), 1);
    timeout(WAIT, async {
        while let Ok(remaining) = deadline.duration_since(std::time::SystemTime::now()) {
            tokio::time::sleep(remaining).await;
        }
    })
    .await
    .expect("cooldown did not expire");
    assert_eq!(requests.load(std::sync::atomic::Ordering::SeqCst), 1);
    client.send(b"third").unwrap();
    let packet = timeout(WAIT, client.recv()).await.unwrap().unwrap();
    assert_eq!(packet.data, b"after");
    assert_eq!(requests.load(std::sync::atomic::Ordering::SeqCst), 2);
    server.abort();
}

#[tokio::test]
async fn doh_rejects_invalid_worker_and_missing_tls_like_xray() {
    let tls = doh_tls(&["h2"]);
    let base = |worker, tls_setting| XdnsResolver::Doh {
        url: "https://127.0.0.1:1/dns-query".to_owned(),
        worker,
        tls: tls_setting,
        h3: None,
    };
    let tls_ok = match doh_resolver("https://127.0.0.1:1/dns-query".into(), &tls, &["h2"]) {
        XdnsResolver::Doh { tls, .. } => tls,
        _ => unreachable!(),
    };
    for resolver in [
        base(0, tls_ok.clone()),
        base(-1, tls_ok.clone()),
        base(1, None),
    ] {
        let error = XdnsClient::connect(&config(vec![resolver], 255), None)
            .await
            .unwrap_err();
        assert!(matches!(error, XdnsError::Resolver(_)), "{error}");
    }
}

#[tokio::test]
async fn named_udp_resolver_is_resolved_through_the_supplied_env() {
    use async_trait::async_trait;
    struct Fixed(std::net::SocketAddr);
    #[async_trait]
    impl crate::DnsResolver for Fixed {
        async fn resolve(
            &self,
            _domain: &str,
            _port: u16,
        ) -> Result<std::net::SocketAddr, crate::TransportError> {
            Ok(self.0)
        }
    }
    let resolver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = resolver.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (query, from) = next_query(&resolver).await;
        let answer = message::txt_answer(&query, &message::frame(&[b"named"]));
        resolver.send_to(&answer, from).await.unwrap();
    });
    let env = crate::realm::RealmEnv {
        resolver: Arc::new(Fixed(address)),
        tls: crate::TlsConnector::system().unwrap(),
        protector: None,
    };
    let settings = config(
        vec![XdnsResolver::NamedUdp {
            host: "resolver.test".into(),
            port: address.port().to_string(),
        }],
        255,
    );
    let client = XdnsClient::connect_with_env(&settings, Some(&env), None)
        .await
        .unwrap();
    client.send(b"ping").unwrap();
    let packet = timeout(WAIT, client.recv()).await.unwrap().unwrap();
    assert_eq!(packet.data, b"named");
    assert_eq!(packet.from, address);
    server.await.unwrap();
}

#[tokio::test]
async fn doh_over_http3_posts_dns_messages_and_returns_the_answer() {
    use bytes::Buf;
    use sha2::Digest;
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let der = certified.cert.der().clone();
    let pin: [u8; 32] = sha2::Sha256::digest(&der).into();
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(
        certified.signing_key.serialize_der(),
    ));
    let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
    let mut tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![der], key)
        .unwrap();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap();
    let endpoint = quinn::Endpoint::server(
        quinn::ServerConfig::with_crypto(std::sync::Arc::new(crypto)),
        "127.0.0.1:0".parse().unwrap(),
    )
    .unwrap();
    let address = endpoint.local_addr().unwrap();
    let server = tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            let Ok(connection) = incoming.await else {
                continue;
            };
            tokio::spawn(async move {
                let Ok(mut h3) = h3::server::builder()
                    .build::<_, Bytes>(h3_quinn::Connection::new(connection))
                    .await
                else {
                    return;
                };
                while let Ok(Some(resolver)) = h3.accept().await {
                    let Ok((request, mut stream)) = resolver.resolve_request().await else {
                        return;
                    };
                    assert_eq!(request.method(), http::Method::POST);
                    let mut query = Vec::new();
                    while let Ok(Some(mut chunk)) = stream.recv_data().await {
                        query.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
                    }
                    let answer = message::txt_answer(&query, &message::frame(&[b"pong"]));
                    let response = http::Response::builder()
                        .status(200)
                        .header("content-type", "application/dns-message")
                        .header("content-length", answer.len())
                        .body(())
                        .unwrap();
                    if stream.send_response(response).await.is_err() {
                        return;
                    }
                    let _ = stream.send_data(Bytes::from(answer)).await;
                    let _ = stream.finish().await;
                }
            });
        }
    });
    let url = format!("https://127.0.0.1:{}/dns-query", address.port());
    let resolver = XdnsResolver::Doh {
        url,
        worker: 1,
        tls: Some(crate::TlsClientConfig {
            server_name: "localhost".to_owned(),
            allow_insecure: false,
            pinned_peer_cert_sha256: vec![pin],
            verify_peer_cert_by_name: Vec::new(),
            alpn: vec!["h3".to_owned()],
            fingerprint: None,
        }),
        h3: Some(Box::new(crate::stream::H3QuicConfig {
            chrome_parrot: true,
            ..Default::default()
        })),
    };
    let config = config(vec![resolver], 255);
    let client = timeout(WAIT, XdnsClient::connect(&config, None))
        .await
        .expect("DoH H3 client connects")
        .unwrap();
    client.send(b"ping").unwrap();
    let packet = timeout(WAIT, client.recv()).await.unwrap().unwrap();
    assert_eq!(packet.data, b"pong");
    assert_eq!(packet.from, address);
    server.abort();
}

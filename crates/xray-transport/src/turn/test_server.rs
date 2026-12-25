//! A scripted TURN server and UDP echo peer for unit and live tests.
use super::*;

#[derive(Clone, Default, Debug)]
pub(crate) struct Counts {
    pub(crate) allocate_requests: usize,
    pub(crate) authenticated_allocates: usize,
    pub(crate) refreshes: usize,
    pub(crate) deallocates: usize,
    pub(crate) permissions: usize,
    pub(crate) channel_binds: usize,
    pub(crate) send_indications: usize,
    pub(crate) channel_data: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ServerAuth {
    Good,
    BadPassword,
    StaleOnce,
    FailRefresh,
}

struct FakeAlloc {
    relay: Arc<UdpSocket>,
    permissions: std::collections::HashSet<SocketAddr>,
    channels: std::collections::HashMap<u16, SocketAddr>,
    peer_channels: std::collections::HashMap<SocketAddr, u16>,
    task: tokio::task::JoinHandle<()>,
}

struct FakeState {
    nonce: String,
    allocations: HashMap<SocketAddr, FakeAlloc>,
    counts: Counts,
    auth: ServerAuth,
    stale_sent: bool,
    fail_refresh: bool,
    user: String,
    password: String,
    realm: String,
    lifetime: u32,
}

#[derive(Clone)]
pub(crate) struct FakeTurn {
    pub(crate) addr: SocketAddr,
    state: Arc<tokio::sync::Mutex<FakeState>>,
}

fn attr_error(code: u16) -> (u16, Vec<u8>) {
    let class = (code / 100) as u8;
    let number = (code % 100) as u8;
    (0x0009, vec![0, 0, class, number])
}

fn error_attrs(code: u16, realm: &str, nonce: &str) -> Vec<(u16, Vec<u8>)> {
    vec![
        attr_error(code),
        (ATTR_NONCE, nonce.as_bytes().to_vec()),
        (ATTR_REALM, realm.as_bytes().to_vec()),
    ]
}

fn parse_attr(raw: &[u8], kind: u16) -> Option<(usize, Vec<u8>)> {
    if raw.len() < HEADER_LEN {
        return None;
    }
    let end = HEADER_LEN + u16::from_be_bytes([raw[2], raw[3]]) as usize;
    if raw.len() < end {
        return None;
    }
    let mut offset = HEADER_LEN;
    while offset + 4 <= end {
        let attr_type = u16::from_be_bytes([raw[offset], raw[offset + 1]]);
        let len = u16::from_be_bytes([raw[offset + 2], raw[offset + 3]]) as usize;
        let start = offset + 4;
        if start + len > end {
            return None;
        }
        if attr_type == kind {
            return Some((offset, raw[start..start + len].to_vec()));
        }
        offset = start + ((len + 3) & !3);
    }
    None
}

/// Independently checks the client's long-term MESSAGE-INTEGRITY and
/// FINGERPRINT against the server's credentials.
fn verify_message(
    raw: &[u8],
    realm_expected: &str,
    user_expected: &str,
    password: &str,
) -> Option<(String, String, String)> {
    let username = String::from_utf8(parse_attr(raw, 0x0006)?.1).ok()?;
    let realm = String::from_utf8(parse_attr(raw, ATTR_REALM)?.1).ok()?;
    let nonce = String::from_utf8(parse_attr(raw, ATTR_NONCE)?.1).ok()?;
    if realm != realm_expected || username != user_expected {
        return None;
    }
    let (mi_offset, mi_value) = parse_attr(raw, 0x0008)?;
    if mi_value.len() != 20 {
        return None;
    }
    let mut prefix = raw[..mi_offset].to_vec();
    let adjusted = (mi_offset - HEADER_LEN + 24) as u16;
    prefix[2..4].copy_from_slice(&adjusted.to_be_bytes());
    let mut key_input = md5::Md5::new();
    use md5::Digest as _;
    key_input.update(format!("{username}:{realm}:{password}").as_bytes());
    let key: [u8; 16] = key_input.finalize().into();
    let mut mac = <hmac::Hmac<sha1::Sha1> as hmac::KeyInit>::new_from_slice(&key).ok()?;
    hmac::Mac::update(&mut mac, &prefix);
    let digest = hmac::Mac::finalize(mac).into_bytes();
    if digest.as_slice() != mi_value {
        return None;
    }
    let (fp_offset, fp_value) = parse_attr(raw, 0x8028)?;
    if fp_value.len() != 4 {
        return None;
    }
    let fp = u32::from_be_bytes(fp_value.try_into().ok()?);
    if (crc32fast::hash(&raw[..fp_offset]) ^ 0x5354_554e) != fp {
        return None;
    }
    Some((username, realm, nonce))
}

impl FakeTurn {
    pub(crate) async fn start(auth: ServerAuth) -> Self {
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr = socket.local_addr().unwrap();
        let user = "user".to_owned();
        let password = if auth == ServerAuth::BadPassword {
            "other".to_owned()
        } else {
            "pass".to_owned()
        };
        let realm = "xray.test".to_owned();
        let nonce = "nonce-1".to_owned();
        let state: Arc<tokio::sync::Mutex<FakeState>> =
            Arc::new(tokio::sync::Mutex::new(FakeState {
                nonce,
                allocations: HashMap::new(),
                counts: Counts::default(),
                auth,
                stale_sent: false,
                fail_refresh: auth == ServerAuth::FailRefresh,
                user,
                password,
                realm,
                lifetime: 600,
            }));
        let server = Self {
            addr,
            state: state.clone(),
        };
        let socket_loop = socket.clone();
        let state_loop = state.clone();
        let server_addr = addr;
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65536];
            loop {
                let Ok((n, from)) = socket_loop.recv_from(&mut buf).await else {
                    break;
                };
                let packet = &buf[..n];
                if stun::is_channel_data(packet) {
                    if let Some((channel, payload)) = stun::parse_channel(packet) {
                        let mut state = state_loop.lock().await;
                        state.counts.channel_data += 1;
                        let target = state
                            .allocations
                            .get(&from)
                            .and_then(|alloc| alloc.channels.get(&channel).copied());
                        let relay = state
                            .allocations
                            .get(&from)
                            .map(|alloc| alloc.relay.clone());
                        drop(state);
                        if let (Some(peer), Some(relay)) = (target, relay) {
                            let _ = relay.send_to(payload, peer).await;
                        }
                    }
                    continue;
                }
                if packet.len() < HEADER_LEN
                    || u32::from_be_bytes([packet[4], packet[5], packet[6], packet[7]])
                        != stun::MAGIC_COOKIE
                {
                    continue;
                }
                let Some(message) = Message::parse(packet) else {
                    continue;
                };
                let txid = message.txid;
                let mut state = state_loop.lock().await;
                match (message.class, message.method) {
                    (CLASS_REQUEST, METHOD_ALLOCATE) => {
                        state.counts.allocate_requests += 1;
                        if message.get(0x0008).is_none() {
                            let attrs = error_attrs(401, &state.realm, &state.nonce);
                            let raw = stun::build(METHOD_ALLOCATE, CLASS_ERROR, txid, &attrs, None);
                            let _ = socket_loop.send_to(&raw, from).await;
                            continue;
                        }
                        let verified =
                            verify_message(packet, &state.realm, &state.user, &state.password);
                        if verified.is_none() || state.auth == ServerAuth::BadPassword {
                            let attrs = error_attrs(400, &state.realm, &state.nonce);
                            let raw = stun::build(METHOD_ALLOCATE, CLASS_ERROR, txid, &attrs, None);
                            let _ = socket_loop.send_to(&raw, from).await;
                            continue;
                        }
                        if state.auth == ServerAuth::StaleOnce && !state.stale_sent {
                            state.stale_sent = true;
                            state.nonce = "nonce-2".to_owned();
                            let attrs = error_attrs(438, &state.realm, &state.nonce);
                            let raw = stun::build(METHOD_ALLOCATE, CLASS_ERROR, txid, &attrs, None);
                            let _ = socket_loop.send_to(&raw, from).await;
                            continue;
                        }
                        state.counts.authenticated_allocates += 1;
                        let relay = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
                        let relay_addr = relay.local_addr().unwrap();
                        let relay_loop = relay.clone();
                        let socket_relay = socket_loop.clone();
                        let state_relay = state_loop.clone();
                        let task = tokio::spawn(async move {
                            let mut rbuf = vec![0u8; 65536];
                            let mut counter: u64 = 0;
                            loop {
                                let Ok((n, peer)) = relay_loop.recv_from(&mut rbuf).await else {
                                    break;
                                };
                                let peer = canonical(peer);
                                counter += 1;
                                let locked = state_relay.lock().await;
                                let (channel, out) = {
                                    let Some(alloc) = locked.allocations.get(&from) else {
                                        break;
                                    };
                                    let channel = alloc.peer_channels.get(&peer).copied();
                                    let out = if let Some(channel) = channel {
                                        stun::encode_channel(channel, &rbuf[..n])
                                    } else {
                                        if !alloc.permissions.contains(&peer) {
                                            continue;
                                        }
                                        let data_txid = {
                                            let mut id = [0u8; 12];
                                            id[..8].copy_from_slice(&counter.to_be_bytes());
                                            id
                                        };
                                        let attrs = [
                                            (
                                                ATTR_XOR_PEER_ADDRESS,
                                                stun::xor_address_value(peer, &data_txid),
                                            ),
                                            (ATTR_DATA, rbuf[..n].to_vec()),
                                        ];
                                        stun::build(
                                            METHOD_DATA,
                                            CLASS_INDICATION,
                                            data_txid,
                                            &attrs,
                                            None,
                                        )
                                    };
                                    (channel, out)
                                };
                                drop(locked);
                                let _ = channel;
                                let _ = socket_relay.send_to(&out, from).await;
                            }
                        });
                        let attrs = [
                            (
                                ATTR_XOR_RELAYED_ADDRESS,
                                stun::xor_address_value(relay_addr, &txid),
                            ),
                            (ATTR_LIFETIME, state.lifetime.to_be_bytes().to_vec()),
                        ];
                        let raw = stun::build(METHOD_ALLOCATE, CLASS_SUCCESS, txid, &attrs, None);
                        state.allocations.insert(
                            from,
                            FakeAlloc {
                                relay,
                                permissions: Default::default(),
                                channels: Default::default(),
                                peer_channels: Default::default(),
                                task,
                            },
                        );
                        drop(state);
                        let _ = socket_loop.send_to(&raw, from).await;
                    }
                    (CLASS_REQUEST, METHOD_REFRESH) => {
                        state.counts.refreshes += 1;
                        if verify_message(packet, &state.realm, &state.user, &state.password)
                            .is_none()
                        {
                            let attrs = error_attrs(400, &state.realm, &state.nonce);
                            let raw = stun::build(METHOD_REFRESH, CLASS_ERROR, txid, &attrs, None);
                            let _ = socket_loop.send_to(&raw, from).await;
                            continue;
                        }
                        if state.fail_refresh {
                            let attrs = error_attrs(500, &state.realm, &state.nonce);
                            let raw = stun::build(METHOD_REFRESH, CLASS_ERROR, txid, &attrs, None);
                            let _ = socket_loop.send_to(&raw, from).await;
                            continue;
                        }
                        let lifetime = parse_attr(packet, ATTR_LIFETIME)
                            .and_then(|(_, value)| value.try_into().ok().map(u32::from_be_bytes))
                            .unwrap_or(0);
                        if lifetime == 0 {
                            state.counts.deallocates += 1;
                            if let Some(alloc) = state.allocations.remove(&from) {
                                alloc.task.abort();
                            }
                        }
                        let attrs = [(ATTR_LIFETIME, lifetime.to_be_bytes().to_vec())];
                        let raw = stun::build(METHOD_REFRESH, CLASS_SUCCESS, txid, &attrs, None);
                        let _ = socket_loop.send_to(&raw, from).await;
                    }
                    (CLASS_REQUEST, METHOD_CREATE_PERMISSION) => {
                        if verify_message(packet, &state.realm, &state.user, &state.password)
                            .is_none()
                        {
                            let attrs = error_attrs(400, &state.realm, &state.nonce);
                            let raw = stun::build(
                                METHOD_CREATE_PERMISSION,
                                CLASS_ERROR,
                                txid,
                                &attrs,
                                None,
                            );
                            let _ = socket_loop.send_to(&raw, from).await;
                            continue;
                        }
                        state.counts.permissions += 1;
                        let mut peers = Vec::new();
                        for (kind, value) in &message.attrs {
                            if *kind == ATTR_XOR_PEER_ADDRESS {
                                if let Some(addr) = stun::decode_xor_address(value, &txid) {
                                    peers.push(canonical(addr));
                                }
                            }
                        }
                        if let Some(alloc) = state.allocations.get_mut(&from) {
                            for peer in peers {
                                alloc.permissions.insert(peer);
                            }
                        }
                        let raw =
                            stun::build(METHOD_CREATE_PERMISSION, CLASS_SUCCESS, txid, &[], None);
                        let _ = socket_loop.send_to(&raw, from).await;
                    }
                    (CLASS_REQUEST, METHOD_CHANNEL_BIND) => {
                        if verify_message(packet, &state.realm, &state.user, &state.password)
                            .is_none()
                        {
                            let attrs = error_attrs(400, &state.realm, &state.nonce);
                            let raw =
                                stun::build(METHOD_CHANNEL_BIND, CLASS_ERROR, txid, &attrs, None);
                            let _ = socket_loop.send_to(&raw, from).await;
                            continue;
                        }
                        state.counts.channel_binds += 1;
                        let channel = parse_attr(packet, 0x000c).and_then(|(_, v)| {
                            (v.len() == 4).then_some(())?;
                            Some(u16::from_be_bytes([v[0], v[1]]))
                        });
                        let peer = parse_attr(packet, ATTR_XOR_PEER_ADDRESS)
                            .and_then(|(_, v)| stun::decode_xor_address(&v, &txid))
                            .map(canonical);
                        if let (Some(alloc), Some(channel), Some(peer)) =
                            (state.allocations.get_mut(&from), channel, peer)
                        {
                            alloc.channels.insert(channel, peer);
                            alloc.peer_channels.insert(peer, channel);
                            alloc.permissions.insert(peer);
                        }
                        let raw = stun::build(METHOD_CHANNEL_BIND, CLASS_SUCCESS, txid, &[], None);
                        let _ = socket_loop.send_to(&raw, from).await;
                    }
                    (CLASS_INDICATION, METHOD_SEND) => {
                        state.counts.send_indications += 1;
                        let peer = message.xor_address(ATTR_XOR_PEER_ADDRESS).map(canonical);
                        let data = message.get(ATTR_DATA).map(ToOwned::to_owned);
                        let allowed = state.allocations.get(&from).is_some_and(|alloc| {
                            peer.is_some_and(|peer| alloc.permissions.contains(&peer))
                        });
                        let relay = state
                            .allocations
                            .get(&from)
                            .map(|alloc| alloc.relay.clone());
                        drop(state);
                        if let (Some(peer), Some(data), Some(relay)) = (peer, data, relay) {
                            if allowed {
                                let _ = relay.send_to(&data, peer).await;
                            }
                        }
                    }
                    _ => {}
                }
            }
        });
        let _ = server_addr;
        server
    }

    pub(crate) fn config(
        &self,
        user: &str,
        password: &str,
        lifetime_secs: i64,
        idle_secs: i64,
        no_channel_bind: bool,
    ) -> Arc<TurnConfig> {
        Arc::new(TurnConfig {
            servers: vec![TurnServer {
                server: self.addr.to_string(),
                username: user.to_owned(),
                password: Zeroizing::new(password.to_owned()),
            }],
            timeout_ms: 1000,
            lifetime_secs,
            idle_secs,
            no_channel_bind,
            socket_options: None,
            network_changes: None,
        })
    }

    pub(crate) async fn counts(&self) -> Counts {
        self.state.lock().await.counts.clone()
    }
}

pub(crate) async fn echo_peer() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let mut buf = vec![0u8; 65536];
        while let Ok((n, from)) = socket.recv_from(&mut buf).await {
            let _ = socket.send_to(&buf[..n], from).await;
        }
    });
    (addr, task)
}

pub(crate) async fn recv_echo(conn: &Arc<TurnConn>, want: &[u8]) {
    let mut buf = vec![0u8; 65536];
    let n = tokio::time::timeout(Duration::from_secs(4), conn.recv(&mut buf))
        .await
        .expect("turn recv timeout")
        .expect("turn recv");
    assert_eq!(&buf[..n], want);
}

//! Minecraft protocol rows and the status probe that selects one.
//!
//! Every packet id XMC writes or matches is the registration order of the
//! packet in that release's protocol. The rows below cover 1.21.1 through
//! 26.3 (767..=777); 26.2 added the Login Finished session id and 26.3 inserted
//! a configuration packet, but none of the ids XMC uses moved.
use super::proto::{decode_body, decode_varint, frame, invalid, string, varint, Fields};
use crate::SocketProtector;
use serde_json::Value;
use std::{
    collections::HashMap,
    io,
    net::SocketAddr,
    sync::{Mutex, OnceLock},
    time::{Duration, Instant},
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const HANDSHAKE_SERVERBOUND_INTENTION: i32 = 0x00;
const STATUS_SERVERBOUND_REQUEST: i32 = 0x00;
const STATUS_CLIENTBOUND_RESPONSE: i32 = 0x00;
const PROTOCOL_PROBE_TIMEOUT: Duration = Duration::from_secs(5);
const PROTOCOL_PROBE_TTL: Duration = Duration::from_secs(10 * 60);
const MAX_PROTOCOL_PROBE_ENTRIES: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ProtocolVersion {
    pub(crate) number: i32,
    pub(crate) name: &'static str,
    /// 26.2 (776) and newer append the connection session id to Login
    /// Finished.
    pub(crate) login_finished_session_id: bool,
}

pub(crate) const PROTOCOL_VERSIONS: [ProtocolVersion; 11] = [
    ProtocolVersion {
        number: 767,
        name: "1.21.1",
        login_finished_session_id: false,
    },
    ProtocolVersion {
        number: 768,
        name: "1.21.3",
        login_finished_session_id: false,
    },
    ProtocolVersion {
        number: 769,
        name: "1.21.4",
        login_finished_session_id: false,
    },
    ProtocolVersion {
        number: 770,
        name: "1.21.5",
        login_finished_session_id: false,
    },
    ProtocolVersion {
        number: 771,
        name: "1.21.6",
        login_finished_session_id: false,
    },
    ProtocolVersion {
        number: 772,
        name: "1.21.8",
        login_finished_session_id: false,
    },
    ProtocolVersion {
        number: 773,
        name: "1.21.9",
        login_finished_session_id: false,
    },
    ProtocolVersion {
        number: 774,
        name: "1.21.11",
        login_finished_session_id: false,
    },
    ProtocolVersion {
        number: 775,
        name: "26.1",
        login_finished_session_id: false,
    },
    ProtocolVersion {
        number: 776,
        name: "26.2",
        login_finished_session_id: true,
    },
    ProtocolVersion {
        number: 777,
        name: "26.3",
        login_finished_session_id: true,
    },
];

pub(crate) fn latest() -> ProtocolVersion {
    *PROTOCOL_VERSIONS
        .last()
        .expect("the protocol table is not empty")
}

pub(crate) fn by_number(number: i32) -> Option<ProtocolVersion> {
    PROTOCOL_VERSIONS
        .iter()
        .copied()
        .find(|version| version.number == number)
}

fn range() -> String {
    let first = PROTOCOL_VERSIONS[0];
    let last = latest();
    format!(
        "{} ({}) to {} ({})",
        first.number, first.name, last.number, last.name
    )
}

pub(crate) fn validate(number: u32) -> io::Result<()> {
    if number == 0 || by_number(number as i32).is_some() {
        return Ok(());
    }
    Err(invalid(format!(
        "unsupported protocol version {number} (supported: {})",
        range()
    )))
}

pub(crate) fn resolve_configured(number: u32) -> io::Result<ProtocolVersion> {
    validate(number)?;
    if number == 0 {
        Ok(latest())
    } else {
        Ok(by_number(number as i32).expect("validated protocol version"))
    }
}

#[derive(Clone, Copy)]
struct ProbeEntry {
    number: i32,
    expires: Instant,
}

fn probe_cache() -> &'static Mutex<HashMap<(SocketAddr, String), ProbeEntry>> {
    static CACHE: OnceLock<Mutex<HashMap<(SocketAddr, String), ProbeEntry>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// The probe cache key: one virtual host on an address can report a different
/// protocol version from another, so the handshake hostname is part of it.
fn probe_cache_key(remote: SocketAddr, hostname: &str) -> (SocketAddr, String) {
    let host = if hostname.is_empty() {
        remote.ip().to_canonical().to_string()
    } else {
        hostname.to_owned()
    };
    (remote, host)
}

/// Drops the cache after a login rejected with a version mismatch.
pub(crate) fn forget_probed_versions() {
    probe_cache()
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .clear();
}

async fn read_varint_async<S: AsyncRead + Unpin>(stream: &mut S) -> io::Result<(i32, usize)> {
    let mut bytes = Vec::with_capacity(5);
    loop {
        let mut byte = [0u8; 1];
        stream.read_exact(&mut byte).await?;
        bytes.push(byte[0]);
        if let Some(value) = decode_varint(&bytes)? {
            return Ok(value);
        }
    }
}

async fn probe_status<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    hostname: &str,
    remote: SocketAddr,
) -> io::Result<(i32, String)> {
    let address = if hostname.is_empty() {
        remote.ip().to_canonical().to_string()
    } else {
        hostname.to_owned()
    };
    let mut handshake = Vec::new();
    varint(&mut handshake, latest().number);
    string(&mut handshake, &address);
    handshake.extend_from_slice(&remote.port().to_be_bytes());
    varint(&mut handshake, 1); // status
    let mut request = frame(HANDSHAKE_SERVERBOUND_INTENTION, &handshake)?;
    request.extend_from_slice(&frame(STATUS_SERVERBOUND_REQUEST, &[])?);
    stream.write_all(&request).await?;

    let (length, _) = read_varint_async(stream).await?;
    if length < 1 || length as usize > super::proto::MAX_BODY {
        return Err(invalid(format!(
            "status probe: bad status response length: {length}"
        )));
    }
    let mut body = vec![0u8; length as usize];
    stream.read_exact(&mut body).await?;
    let (id, data) = decode_body(&body)?;
    if id != STATUS_CLIENTBOUND_RESPONSE {
        return Err(invalid(format!(
            "status probe: unexpected status packet id: 0x{id:02x}"
        )));
    }
    let mut fields = Fields(data);
    let payload = fields.string()?;
    let status: Value = serde_json::from_slice(payload)
        .map_err(|error| invalid(format!("status probe: decode status response: {error}")))?;
    let protocol = status
        .get("version")
        .and_then(|version| version.get("protocol"))
        .and_then(Value::as_i64)
        .and_then(|value| i32::try_from(value).ok())
        .filter(|value| *value > 0)
        .ok_or_else(|| invalid("status probe: status response has no version"))?;
    let name = status
        .get("version")
        .and_then(|version| version.get("name"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    Ok((protocol, name))
}

async fn probe_tcp(
    remote: SocketAddr,
    hostname: &str,
    protector: Option<&dyn SocketProtector>,
) -> io::Result<(i32, String)> {
    let mut stream = crate::connect_tcp_stream(remote, protector)
        .await
        .map_err(|error| io::Error::other(format!("status probe: dial: {error}")))?;
    let result = tokio::time::timeout(
        PROTOCOL_PROBE_TIMEOUT,
        probe_status(&mut stream, hostname, remote),
    )
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "status probe: timed out"))?;
    result
}

/// Detects the peer's protocol with a status round trip, cached per
/// destination and handshake hostname. A peer that cannot answer status falls
/// back to the newest row; a successful status naming a version outside the
/// table is an error.
pub(crate) async fn detect_protocol(
    remote: SocketAddr,
    hostname: &str,
    protector: Option<&dyn SocketProtector>,
) -> io::Result<ProtocolVersion> {
    let now = Instant::now();
    let key = probe_cache_key(remote, hostname);
    {
        let cache = probe_cache()
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if let Some(entry) = cache.get(&key) {
            if entry.expires > now {
                return by_number(entry.number).ok_or_else(|| {
                    invalid(format!(
                        "the peer reports protocol {}, which is not in the supported table ({})",
                        entry.number,
                        range()
                    ))
                });
            }
        }
    }

    let (number, name) = match probe_tcp(remote, hostname, protector).await {
        Ok(result) => result,
        Err(_) => return Ok(latest()),
    };
    let Some(version) = by_number(number) else {
        return Err(invalid(format!(
            "the peer reports Minecraft \"{name}\" (protocol {number}), which is not in the supported table ({}); set protocolVersion to override the detection",
            range()
        )));
    };

    let mut cache = probe_cache()
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    if cache.len() >= MAX_PROTOCOL_PROBE_ENTRIES {
        cache.retain(|_, entry| entry.expires > now);
        if cache.len() >= MAX_PROTOCOL_PROBE_ENTRIES {
            cache.clear();
        }
    }
    cache.insert(
        key,
        ProbeEntry {
            number: version.number,
            expires: now + PROTOCOL_PROBE_TTL,
        },
    );
    Ok(version)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, SocketAddrV4};

    #[test]
    fn the_table_covers_1_21_1_through_26_3() {
        assert_eq!(PROTOCOL_VERSIONS[0].number, 767);
        assert_eq!(latest().number, 777);
        assert_eq!(latest().name, "26.3");
        for number in 767..=777 {
            let version = by_number(number).unwrap();
            assert_eq!(version.number, number);
            validate(number as u32).unwrap();
            assert_eq!(version.login_finished_session_id, number >= 776);
        }
        validate(0).unwrap();
        for bad in [1, 766, 778, u32::MAX] {
            assert!(validate(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn configured_zero_selects_the_newest_row() {
        assert_eq!(resolve_configured(0).unwrap(), latest());
        assert_eq!(resolve_configured(775).unwrap().name, "26.1");
    }

    #[tokio::test]
    async fn the_probe_reads_the_status_response() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let remote = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, addr.port()));
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let (length, _) = read_varint_async(&mut stream).await.unwrap();
            let mut handshake = vec![0u8; length as usize];
            stream.read_exact(&mut handshake).await.unwrap();
            let (id, data) = decode_body(&handshake).unwrap();
            assert_eq!(id, HANDSHAKE_SERVERBOUND_INTENTION);
            let mut fields = Fields(data);
            assert_eq!(fields.varint().unwrap(), 777);
            assert_eq!(fields.string().unwrap(), b"mc.example.com");
            assert_eq!(fields.ushort().unwrap(), addr.port());
            assert_eq!(fields.varint().unwrap(), 1);
            let (length, _) = read_varint_async(&mut stream).await.unwrap();
            assert_eq!(length, 1);
            let mut request = vec![0u8; 1];
            stream.read_exact(&mut request).await.unwrap();
            assert_eq!(request, [0]);
            let mut payload = Vec::new();
            string(
                &mut payload,
                r#"{"version":{"name":"26.1","protocol":775}}"#,
            );
            stream
                .write_all(&frame(STATUS_CLIENTBOUND_RESPONSE, &payload).unwrap())
                .await
                .unwrap();
        });
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (protocol, name) = probe_status(&mut stream, "mc.example.com", remote)
            .await
            .unwrap();
        server.await.unwrap();
        assert_eq!(protocol, 775);
        assert_eq!(name, "26.1");
    }

    async fn run_status_server(protocol: i32) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let (length, _) = read_varint_async(&mut stream).await.unwrap();
            let mut handshake = vec![0u8; length as usize];
            stream.read_exact(&mut handshake).await.unwrap();
            let (length, _) = read_varint_async(&mut stream).await.unwrap();
            let mut request = vec![0u8; length as usize];
            stream.read_exact(&mut request).await.unwrap();
            let mut payload = Vec::new();
            string(
                &mut payload,
                &format!(r#"{{"version":{{"name":"x","protocol":{protocol}}}}}"#),
            );
            stream
                .write_all(&frame(STATUS_CLIENTBOUND_RESPONSE, &payload).unwrap())
                .await
                .unwrap();
        });
        (addr, handle)
    }

    #[tokio::test]
    async fn detection_uses_the_reported_row_and_rejects_unknown_versions() {
        forget_probed_versions();
        let (addr, handle) = run_status_server(775).await;
        let version = detect_protocol(addr, "mc.example.com", None).await.unwrap();
        assert_eq!(version.number, 775);
        assert_eq!(version.name, "26.1");
        handle.await.unwrap();

        let (addr, handle) = run_status_server(999).await;
        let error = detect_protocol(addr, "mc.example.com", None)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("not in the supported table"));
        handle.await.unwrap();
    }

    #[tokio::test]
    async fn probes_on_one_address_are_cached_per_hostname() {
        forget_probed_versions();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().await.unwrap();
                let (length, _) = read_varint_async(&mut stream).await.unwrap();
                let mut handshake = vec![0u8; length as usize];
                stream.read_exact(&mut handshake).await.unwrap();
                let (id, data) = decode_body(&handshake).unwrap();
                assert_eq!(id, HANDSHAKE_SERVERBOUND_INTENTION);
                let mut fields = Fields(data);
                assert_eq!(fields.varint().unwrap(), latest().number);
                let hostname = fields.string().unwrap().to_vec();
                let protocol = match hostname.as_slice() {
                    b"alpha.example" => 767,
                    b"beta.example" => 777,
                    other => panic!("unexpected hostname {other:?}"),
                };
                let (length, _) = read_varint_async(&mut stream).await.unwrap();
                let mut request = vec![0u8; length as usize];
                stream.read_exact(&mut request).await.unwrap();
                let (id, _) = decode_body(&request).unwrap();
                assert_eq!(id, STATUS_SERVERBOUND_REQUEST);
                let mut payload = Vec::new();
                string(
                    &mut payload,
                    &format!(r#"{{"version":{{"name":"x","protocol":{protocol}}}}}"#),
                );
                stream
                    .write_all(&frame(STATUS_CLIENTBOUND_RESPONSE, &payload).unwrap())
                    .await
                    .unwrap();
            }
        });
        let alpha = detect_protocol(addr, "alpha.example", None).await.unwrap();
        assert_eq!(alpha.number, 767);
        let beta = detect_protocol(addr, "beta.example", None).await.unwrap();
        assert_eq!(beta.number, 777);
        // The same hostname is still served from the cache without a third
        // probe (the status server accepts exactly two connections).
        let alpha_again = detect_protocol(addr, "alpha.example", None).await.unwrap();
        assert_eq!(alpha_again.number, 767);
        server.await.unwrap();
        forget_probed_versions();
    }

    #[tokio::test]
    async fn a_failed_probe_falls_back_to_the_newest_row() {
        forget_probed_versions();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            drop(stream);
        });
        let version = detect_protocol(addr, "", None).await.unwrap();
        server.await.unwrap();
        assert_eq!(version, latest());
    }
}

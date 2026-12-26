//! Minimal STUN/TURN codec: packets, attributes, long-term credentials and
//! the FINGERPRINT extension, matching Pion's wire format.
use hmac::{Hmac, KeyInit, Mac};
use md5::{Digest, Md5};
use sha1::Sha1;
use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
};

pub(crate) const MAGIC_COOKIE: u32 = 0x2112_A442;
pub(crate) const HEADER_LEN: usize = 20;

pub(crate) const CLASS_REQUEST: u16 = 0;
pub(crate) const CLASS_INDICATION: u16 = 1;
pub(crate) const CLASS_SUCCESS: u16 = 2;
pub(crate) const CLASS_ERROR: u16 = 3;

pub(crate) const METHOD_ALLOCATE: u16 = 0x003;
pub(crate) const METHOD_REFRESH: u16 = 0x004;
pub(crate) const METHOD_SEND: u16 = 0x006;
pub(crate) const METHOD_DATA: u16 = 0x007;
pub(crate) const METHOD_CREATE_PERMISSION: u16 = 0x008;
pub(crate) const METHOD_CHANNEL_BIND: u16 = 0x009;

pub(crate) const ATTR_USERNAME: u16 = 0x0006;
pub(crate) const ATTR_MESSAGE_INTEGRITY: u16 = 0x0008;
pub(crate) const ATTR_ERROR_CODE: u16 = 0x0009;
pub(crate) const ATTR_CHANNEL_NUMBER: u16 = 0x000C;
pub(crate) const ATTR_LIFETIME: u16 = 0x000D;
pub(crate) const ATTR_XOR_PEER_ADDRESS: u16 = 0x0012;
pub(crate) const ATTR_DATA: u16 = 0x0013;
pub(crate) const ATTR_REALM: u16 = 0x0014;
pub(crate) const ATTR_NONCE: u16 = 0x0015;
pub(crate) const ATTR_XOR_RELAYED_ADDRESS: u16 = 0x0016;
pub(crate) const ATTR_REQUESTED_TRANSPORT: u16 = 0x0019;
pub(crate) const ATTR_FINGERPRINT: u16 = 0x8028;

const FINGERPRINT_XOR: u32 = 0x5354_554e;

fn encode_type(method: u16, class: u16) -> u16 {
    (method & 0x000f)
        | ((method & 0x0070) << 1)
        | ((method & 0x0f80) << 2)
        | ((class & 0x0001) << 4)
        | ((class & 0x0002) << 7)
}

fn decode_type(value: u16) -> (u16, u16) {
    let class = ((value >> 4) & 0x0001) | ((value >> 7) & 0x0002);
    let method = (value & 0x000f) | ((value >> 1) & 0x0070) | ((value >> 2) & 0x0f80);
    (method, class)
}

pub(crate) struct AuthAttrs<'a> {
    pub username: &'a str,
    pub realm: &'a str,
    pub nonce: &'a str,
    pub key: &'a [u8; 16],
}

pub(crate) fn long_term_key(username: &str, realm: &str, password: &str) -> [u8; 16] {
    let mut hash = Md5::new();
    hash.update(username.as_bytes());
    hash.update(b":");
    hash.update(realm.as_bytes());
    hash.update(b":");
    hash.update(password.as_bytes());
    hash.finalize().into()
}

pub(crate) fn push_attr(out: &mut Vec<u8>, kind: u16, value: &[u8]) {
    out.extend_from_slice(&kind.to_be_bytes());
    out.extend_from_slice(&(value.len() as u16).to_be_bytes());
    out.extend_from_slice(value);
    let padding = (4 - value.len() % 4) % 4;
    out.resize(out.len() + padding, 0);
}

pub(crate) fn string_attr(out: &mut Vec<u8>, kind: u16, value: &str) {
    push_attr(out, kind, value.as_bytes());
}

/// A STUN message with the attributes the TURN client cares about.
#[derive(Clone, Debug)]
pub(crate) struct Message {
    pub(crate) method: u16,
    pub(crate) class: u16,
    pub(crate) txid: [u8; 12],
    pub(crate) attrs: Vec<(u16, Vec<u8>)>,
}

impl Message {
    pub(crate) fn parse(raw: &[u8]) -> Option<Self> {
        if raw.len() < HEADER_LEN {
            return None;
        }
        let kind = u16::from_be_bytes([raw[0], raw[1]]);
        let length = u16::from_be_bytes([raw[2], raw[3]]) as usize;
        let cookie = u32::from_be_bytes([raw[4], raw[5], raw[6], raw[7]]);
        if cookie != MAGIC_COOKIE || raw.len() < HEADER_LEN + length {
            return None;
        }
        let (method, class) = decode_type(kind);
        let mut txid = [0u8; 12];
        txid.copy_from_slice(&raw[8..20]);
        let mut attrs = Vec::new();
        let body = &raw[HEADER_LEN..HEADER_LEN + length];
        let mut offset = 0usize;
        while offset < body.len() {
            if body.len() - offset < 4 {
                return None;
            }
            let attr_type = u16::from_be_bytes([body[offset], body[offset + 1]]);
            let attr_len = u16::from_be_bytes([body[offset + 2], body[offset + 3]]) as usize;
            let padded = (attr_len + 3) & !3;
            let value_start = offset + 4;
            if value_start + padded > body.len() {
                return None;
            }
            attrs.push((
                attr_type,
                body[value_start..value_start + attr_len].to_vec(),
            ));
            offset = value_start + padded;
        }
        Some(Self {
            method,
            class,
            txid,
            attrs,
        })
    }

    pub(crate) fn get(&self, kind: u16) -> Option<&[u8]> {
        self.attrs
            .iter()
            .find(|(attr, _)| *attr == kind)
            .map(|(_, value)| value.as_slice())
    }

    pub(crate) fn error_code(&self) -> Option<(u16, String)> {
        let value = self.get(ATTR_ERROR_CODE)?;
        if value.len() < 4 {
            return None;
        }
        let code = u16::from(value[2]) * 100 + u16::from(value[3]);
        let reason = String::from_utf8_lossy(&value[4..]).into_owned();
        Some((code, reason))
    }

    pub(crate) fn lifetime(&self) -> Option<u32> {
        let value = self.get(ATTR_LIFETIME)?;
        let bytes: [u8; 4] = value.try_into().ok()?;
        Some(u32::from_be_bytes(bytes))
    }

    pub(crate) fn xor_address(&self, kind: u16) -> Option<SocketAddr> {
        let value = self.get(kind)?;
        decode_xor_address(value, &self.txid)
    }
}

/// Builds one STUN message with the optional long-term credential attributes
/// and MESSAGE-INTEGRITY; every message ends with FINGERPRINT.
pub(crate) fn build(
    method: u16,
    class: u16,
    txid: [u8; 12],
    attrs: &[(u16, Vec<u8>)],
    auth: Option<&AuthAttrs<'_>>,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(128);
    out.extend_from_slice(&encode_type(method, class).to_be_bytes());
    out.extend_from_slice(&[0, 0]);
    out.extend_from_slice(&MAGIC_COOKIE.to_be_bytes());
    out.extend_from_slice(&txid);
    for (kind, value) in attrs {
        push_attr(&mut out, *kind, value);
    }
    if let Some(auth) = auth {
        string_attr(&mut out, ATTR_USERNAME, auth.username);
        string_attr(&mut out, ATTR_REALM, auth.realm);
        string_attr(&mut out, ATTR_NONCE, auth.nonce);
        let length_with_mi = out.len() - HEADER_LEN + 24;
        out[2..4].copy_from_slice(&(length_with_mi as u16).to_be_bytes());
        let mut mac = <Hmac<Sha1> as KeyInit>::new_from_slice(auth.key).expect("HMAC takes a key");
        mac.update(&out);
        let digest = mac.finalize().into_bytes();
        push_attr(&mut out, ATTR_MESSAGE_INTEGRITY, &digest);
    }
    let length_with_fingerprint = out.len() - HEADER_LEN + 8;
    out[2..4].copy_from_slice(&(length_with_fingerprint as u16).to_be_bytes());
    let fingerprint = crc32fast::hash(&out) ^ FINGERPRINT_XOR;
    push_attr(&mut out, ATTR_FINGERPRINT, &fingerprint.to_be_bytes());
    debug_assert_eq!(out.len() - HEADER_LEN, length_with_fingerprint);
    out
}

pub(crate) fn xor_address_value(addr: SocketAddr, txid: &[u8; 12]) -> Vec<u8> {
    let mut out = Vec::with_capacity(20);
    let mut mask = [0u8; 16];
    mask[..4].copy_from_slice(&MAGIC_COOKIE.to_be_bytes());
    mask[4..].copy_from_slice(txid);
    match addr {
        SocketAddr::V4(v4) => {
            out.extend_from_slice(&1u16.to_be_bytes());
            out.extend_from_slice(&(v4.port() ^ (MAGIC_COOKIE >> 16) as u16).to_be_bytes());
            for (byte, mask) in v4.ip().octets().iter().zip(&mask[..4]) {
                out.push(byte ^ mask);
            }
        }
        SocketAddr::V6(v6) => {
            out.extend_from_slice(&2u16.to_be_bytes());
            out.extend_from_slice(&(v6.port() ^ (MAGIC_COOKIE >> 16) as u16).to_be_bytes());
            for (byte, mask) in v6.ip().octets().iter().zip(mask) {
                out.push(byte ^ mask);
            }
        }
    }
    out
}

pub(crate) fn decode_xor_address(value: &[u8], txid: &[u8; 12]) -> Option<SocketAddr> {
    if value.len() < 8 {
        return None;
    }
    let family = u16::from_be_bytes([value[0], value[1]]);
    let port = u16::from_be_bytes([value[2], value[3]]) ^ (MAGIC_COOKIE >> 16) as u16;
    let mut mask = [0u8; 16];
    mask[..4].copy_from_slice(&MAGIC_COOKIE.to_be_bytes());
    mask[4..].copy_from_slice(txid);
    match family {
        1 => {
            if value.len() != 8 {
                return None;
            }
            let ip = Ipv4Addr::new(
                value[4] ^ mask[0],
                value[5] ^ mask[1],
                value[6] ^ mask[2],
                value[7] ^ mask[3],
            );
            Some(SocketAddr::new(IpAddr::V4(ip), port))
        }
        2 => {
            if value.len() != 20 {
                return None;
            }
            let mut octets = [0u8; 16];
            for i in 0..16 {
                octets[i] = value[4 + i] ^ mask[i];
            }
            Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octets)), port))
        }
        _ => None,
    }
}

pub(crate) fn is_channel_data(packet: &[u8]) -> bool {
    packet.len() >= 4 && packet[0] & 0xc0 == 0x40
}

pub(crate) fn parse_channel(packet: &[u8]) -> Option<(u16, &[u8])> {
    if packet.len() < 4 {
        return None;
    }
    let channel = u16::from_be_bytes([packet[0], packet[1]]);
    if !(0x4000..=0x7fff).contains(&channel) {
        return None;
    }
    let length = u16::from_be_bytes([packet[2], packet[3]]) as usize;
    if 4 + length > packet.len() {
        return None;
    }
    Some((channel, &packet[4..4 + length]))
}

pub(crate) fn encode_channel(channel: u16, payload: &[u8]) -> Vec<u8> {
    let length = 4 + payload.len();
    let padded = (length + 3) & !3;
    let mut out = vec![0u8; padded];
    out[0..2].copy_from_slice(&channel.to_be_bytes());
    out[2..4].copy_from_slice(&(payload.len() as u16).to_be_bytes());
    out[4..4 + payload.len()].copy_from_slice(payload);
    out
}

/// `turn.ParseServer`: parses the TURN server URI into Go's `host:port`.
pub fn parse_server(server: &str) -> Result<String, io::Error> {
    let mut value = server.trim();
    if value.is_empty() {
        return Err(invalid("empty server"));
    }
    let low = value.to_ascii_lowercase();
    if low.starts_with("turns:") {
        return Err(invalid("TURN over TLS is not supported"));
    }
    if low.starts_with("stun:") || low.starts_with("stuns:") {
        return Err(invalid("a STUN server cannot allocate a relay"));
    }
    if low.starts_with("turn://") {
        value = &value["turn://".len()..];
    } else if low.starts_with("turn:") {
        value = &value["turn:".len()..];
    } else if low.contains("://") {
        return Err(invalid("unsupported scheme"));
    }
    if let Some(query_start) = value.find('?') {
        for pair in value[query_start + 1..].split('&') {
            if let Some((key, val)) = pair.split_once('=') {
                if key == "transport" && !val.eq_ignore_ascii_case("udp") {
                    return Err(invalid("only \"transport=udp\" is supported"));
                }
            }
        }
        value = &value[..query_start];
    }
    if value.contains('/') || value.contains('@') {
        return Err(invalid("unexpected server address"));
    }
    let (host, port) = split_host_port(value).unwrap_or((value, "3478"));
    let host = host.strip_suffix(']').unwrap_or(host);
    let host = host.strip_prefix('[').unwrap_or(host);
    if host.is_empty() {
        return Err(invalid("empty server host"));
    }
    if host.parse::<IpAddr>().is_err() && host.contains(':') {
        return Err(invalid(format!("invalid server address: {host}")));
    }
    let port = parse_port(port)
        .filter(|port| (1..=65535).contains(port))
        .ok_or_else(|| invalid(format!("invalid server port: {port}")))?;
    Ok(if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    })
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message.into())
}

fn split_host_port(text: &str) -> Option<(&str, &str)> {
    if let Some(rest) = text.strip_prefix('[') {
        let end = rest.find(']')?;
        let host = &rest[..end];
        let port = rest[end + 1..].strip_prefix(':')?;
        if port.is_empty() || port.contains(':') {
            return None;
        }
        return Some((host, port));
    }
    let (host, port) = text.rsplit_once(':')?;
    if host.is_empty() || host.contains(':') || port.is_empty() {
        return None;
    }
    Some((host, port))
}

fn parse_port(text: &str) -> Option<i64> {
    if text.is_empty() {
        return None;
    }
    let (sign, digits) = match text.as_bytes()[0] {
        b'+' => (1i64, &text[1..]),
        b'-' => (-1i64, &text[1..]),
        _ => (1, text),
    };
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    digits.parse::<i64>().ok().map(|value| sign * value)
}

/// Resolves a normalized `host:port` TURN server.
pub(crate) async fn resolve_server(server: &str) -> io::Result<Vec<SocketAddr>> {
    let normalized = parse_server(server)?;
    let (host, port) = split_host_port(&normalized)
        .ok_or_else(|| invalid(format!("invalid TURN server address: {server}")))?;
    let port: u16 = parse_port(port)
        .and_then(|port| u16::try_from(port).ok())
        .filter(|port| *port != 0)
        .ok_or_else(|| invalid(format!("invalid TURN server port for {server}")))?;
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    let addresses: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
        .await
        .map_err(io::Error::other)?
        .collect();
    if addresses.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("no address for TURN server {server}"),
        ));
    }
    Ok(addresses)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn message_type_round_trips() {
        for (method, class, wire) in [
            (METHOD_ALLOCATE, CLASS_REQUEST, 0x0003u16),
            (METHOD_ALLOCATE, CLASS_SUCCESS, 0x0103),
            (METHOD_ALLOCATE, CLASS_ERROR, 0x0113),
            (METHOD_SEND, CLASS_INDICATION, 0x0016),
            (METHOD_DATA, CLASS_INDICATION, 0x0017),
            (METHOD_REFRESH, CLASS_REQUEST, 0x0004),
            (METHOD_CREATE_PERMISSION, CLASS_REQUEST, 0x0008),
            (METHOD_CHANNEL_BIND, CLASS_REQUEST, 0x0009),
        ] {
            assert_eq!(encode_type(method, class), wire);
            assert_eq!(decode_type(wire), (method, class));
        }
    }

    #[test]
    fn xor_addresses_round_trip() {
        let txid = [7u8; 12];
        for addr in [
            "127.0.0.1:3478".parse::<SocketAddr>().unwrap(),
            "[2001:db8::1]:25565".parse::<SocketAddr>().unwrap(),
        ] {
            let value = xor_address_value(addr, &txid);
            assert_eq!(decode_xor_address(&value, &txid), Some(addr));
        }
    }

    #[test]
    fn messages_build_and_parse_with_integrity_and_fingerprint() {
        let txid = [3u8; 12];
        let key = long_term_key("user", "realm", "pass");
        let auth = AuthAttrs {
            username: "user",
            realm: "realm",
            nonce: "nonce",
            key: &key,
        };
        let raw = build(
            METHOD_ALLOCATE,
            CLASS_REQUEST,
            txid,
            &[(ATTR_LIFETIME, 600u32.to_be_bytes().to_vec())],
            Some(&auth),
        );
        assert_eq!(u16::from_be_bytes([raw[0], raw[1]]), 0x0003);
        assert_eq!(
            u16::from_be_bytes([raw[2], raw[3]]) as usize,
            raw.len() - 20
        );
        assert_eq!(raw[24..28], 600u32.to_be_bytes());
        assert_eq!(
            crc32fast::hash(&raw[..raw.len() - 8]) ^ FINGERPRINT_XOR,
            u32::from_be_bytes(raw[raw.len() - 4..].try_into().unwrap())
        );
        let parsed = Message::parse(&raw).unwrap();
        assert_eq!(
            (parsed.method, parsed.class, parsed.txid),
            (METHOD_ALLOCATE, CLASS_REQUEST, txid)
        );
        assert_eq!(parsed.lifetime(), Some(600));
        assert_eq!(parsed.get(ATTR_USERNAME), Some(&b"user"[..]));
        assert_eq!(parsed.get(ATTR_NONCE), Some(&b"nonce"[..]));
        assert_eq!(
            parsed.get(ATTR_MESSAGE_INTEGRITY).map(|v| v.len()),
            Some(20)
        );
    }

    #[test]
    fn parse_server_matches_xray() {
        assert_eq!(
            parse_server("turn:turn.example.com").unwrap(),
            "turn.example.com:3478"
        );
        assert_eq!(parse_server("2001:db8::1").unwrap(), "[2001:db8::1]:3478");
        assert_eq!(
            parse_server("turn:192.0.2.1:3478?transport=udp").unwrap(),
            "192.0.2.1:3478"
        );
        for bad in [
            "",
            "turn:",
            "turns:example.com:5349",
            "stun:example.com:3478",
            "turn:example.com:3478?transport=tcp",
            "http://example.com:3478",
            "turn:user:pass@example.com:3478",
            "example.com:0",
            "example.com:70000",
        ] {
            assert!(parse_server(bad).is_err(), "{bad}");
        }
    }
}

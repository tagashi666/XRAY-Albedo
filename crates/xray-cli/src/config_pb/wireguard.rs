//! Xray `proxy/wireguard` configuration translation matching
//! `infra/conf/wireguard.go` for the client (`isClient`) form.
use super::{fail, msg, CliError, DynamicMessage, Json, Value};
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use serde_json::{json, Map};
use std::fmt::Write as _;

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(out, "{byte:02x}").unwrap();
    }
    out
}

fn parse_key(text: &str) -> Result<String, CliError> {
    if text.is_empty() {
        return Err(fail("key must not be empty"));
    }
    if text.len() == 64 && text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Ok(text.to_owned());
    }
    let trimmed = text.strip_suffix('=').unwrap_or(text);
    let engine = if trimmed.contains('+') || trimmed.contains('/') {
        &STANDARD_NO_PAD
    } else {
        &URL_SAFE_NO_PAD
    };
    let bytes = engine
        .decode(trimmed)
        .map_err(|_| fail("failed to deserialize key"))?;
    if bytes.len() != 32 {
        return Err(fail("failed to deserialize key"));
    }
    Ok(hex(&bytes))
}

fn string_field(object: &Map<String, Json>, key: &str) -> Result<String, CliError> {
    match object.get(key) {
        None | Some(Json::Null) => Ok(String::new()),
        Some(Json::String(value)) => Ok(value.clone()),
        Some(_) => Err(fail("WireGuard string field has a non-string value")),
    }
}

fn strings_field(object: &Map<String, Json>, key: &str) -> Result<Option<Vec<String>>, CliError> {
    match object.get(key) {
        None | Some(Json::Null) => Ok(None),
        Some(Json::Array(items)) => items
            .iter()
            .map(|item| match item {
                Json::String(text) => Ok(text.clone()),
                Json::Null => Ok(String::new()),
                _ => Err(fail("WireGuard string list contains a non-string")),
            })
            .collect::<Result<Vec<_>, _>>()
            .map(Some),
        Some(_) => Err(fail("WireGuard string list must be an array")),
    }
}

fn optional_i32(value: Option<&Json>, field: &str) -> Result<i32, CliError> {
    match value {
        None | Some(Json::Null) => Ok(0),
        Some(raw) => {
            let n = raw
                .as_i64()
                .ok_or_else(|| fail("WireGuard integer field is invalid"))?;
            i32::try_from(n).map_err(|_| fail(field))
        }
    }
}

fn optional_u16(value: Option<&Json>) -> Result<u16, CliError> {
    match value {
        None | Some(Json::Null) => Ok(0),
        Some(raw) => {
            let n = raw
                .as_u64()
                .and_then(|v| u16::try_from(v).ok())
                .ok_or_else(|| fail("invalid WireGuard keepAlive"))?;
            Ok(n)
        }
    }
}

fn reserved_bytes(value: Option<&Json>) -> Result<Option<Vec<u8>>, CliError> {
    let value = match value {
        None | Some(Json::Null) => return Ok(None),
        Some(value) => value,
    };
    let bytes = match value {
        Json::String(text) => {
            let cleaned: String = text.chars().filter(|c| !matches!(c, '\r' | '\n')).collect();
            STANDARD
                .decode(cleaned)
                .map_err(|_| fail("reserved is not valid base64"))?
        }
        Json::Array(items) => items
            .iter()
            .map(|item| match item {
                Json::Null => Ok(0u8),
                _ => item
                    .as_u64()
                    .and_then(|n| u8::try_from(n).ok())
                    .ok_or_else(|| fail("reserved must contain bytes")),
            })
            .collect::<Result<Vec<_>, _>>()?,
        _ => return Err(fail("invalid reserved value")),
    };
    match bytes.len() {
        0 => Ok(None),
        3 => Ok(Some(bytes)),
        _ => Err(fail("\"reserved\" should be empty or 3 bytes")),
    }
}

pub(super) fn build(settings: &Json) -> Result<DynamicMessage, CliError> {
    let empty = Map::new();
    let object = match settings {
        Json::Null => &empty,
        Json::Object(object) => object,
        _ => return Err(fail("WireGuard settings must be an object")),
    };
    let secret = string_field(object, "secretKey")?;
    let secret = parse_key(&secret).map_err(|_| fail("invalid WireGuard secret key"))?;

    let addresses = match strings_field(object, "address")? {
        Some(values) => values,
        None => vec![
            "10.0.0.1".into(),
            "fd59:7153:2388:b5fd:0000:0000:0000:0001".into(),
        ],
    };

    let mut config = msg("xray.proxy.wireguard.DeviceConfig", [])?;
    config.set_field_by_name("secret_key", Value::String(secret));
    if !addresses.is_empty() {
        config.set_field_by_name(
            "endpoint",
            Value::List(addresses.into_iter().map(Value::String).collect()),
        );
    }

    let peers = match object.get("peers") {
        None | Some(Json::Null) => &[][..],
        Some(Json::Array(items)) => items.as_slice(),
        Some(_) => return Err(fail("WireGuard peers must be an array")),
    };
    let mut built_peers = Vec::with_capacity(peers.len());
    for peer in peers {
        let peer = peer
            .as_object()
            .ok_or_else(|| fail("WireGuard peer must be an object"))?;
        let public = string_field(peer, "publicKey")?;
        let public = if public.is_empty() {
            String::new()
        } else {
            parse_key(&public)?
        };
        let shared = string_field(peer, "preSharedKey")?;
        let shared = if shared.is_empty() {
            String::new()
        } else {
            parse_key(&shared)?
        };
        let mut message = msg("xray.proxy.wireguard.PeerConfig", [])?;
        if !public.is_empty() {
            message.set_field_by_name("public_key", Value::String(public));
        }
        if !shared.is_empty() {
            message.set_field_by_name("pre_shared_key", Value::String(shared));
        }
        let endpoint = string_field(peer, "endpoint")?;
        if !endpoint.is_empty() {
            message.set_field_by_name("endpoint", Value::String(endpoint));
        }
        let keepalive = optional_u16(peer.get("keepAlive"))?;
        if keepalive != 0 {
            message.set_field_by_name("keep_alive", Value::String(keepalive.to_string()));
        }
        let allowed = match strings_field(peer, "allowedIPs")? {
            Some(values) => values,
            None => vec!["0.0.0.0/0".into(), "::0/0".into()],
        };
        if !allowed.is_empty() {
            message.set_field_by_name(
                "allowed_ips",
                Value::List(allowed.into_iter().map(Value::String).collect()),
            );
        }
        built_peers.push(Value::Message(message));
    }
    if !built_peers.is_empty() {
        config.set_field_by_name("peers", Value::List(built_peers));
    }

    let mtu = optional_i32(object.get("mtu"), "mtu")?;
    let mtu = if mtu == 0 { 1420 } else { mtu };
    config.set_field_by_name("mtu", Value::I32(mtu));
    if let Some(reserved) = reserved_bytes(object.get("reserved"))? {
        config.set_field_by_name("reserved", Value::Bytes(reserved.into()));
    }
    config.set_field_by_name("is_client", Value::Bool(true));
    let no_kernel_tun = match object.get("noKernelTun") {
        None | Some(Json::Null) => false,
        Some(Json::Bool(value)) => *value,
        Some(_) => return Err(fail("noKernelTun must be a boolean")),
    };
    if no_kernel_tun {
        config.set_field_by_name("no_kernel_tun", Value::Bool(true));
    }
    if let Some(dns) = strings_field(object, "remoteDNS")? {
        if !dns.is_empty() {
            config.set_field_by_name(
                "DNS",
                Value::List(dns.into_iter().map(Value::String).collect()),
            );
        }
    }
    Ok(config)
}

pub(super) fn restore(proxy: &Json) -> Result<Json, CliError> {
    let object = proxy
        .as_object()
        .ok_or_else(|| fail("invalid WireGuard protobuf message"))?;
    if object.get("isClient").and_then(Json::as_bool) != Some(true) {
        return Err(fail("unsupported WireGuard server configuration"));
    }
    if object
        .get("users")
        .and_then(Json::as_array)
        .is_some_and(|users| !users.is_empty())
    {
        return Err(fail("unsupported WireGuard server configuration"));
    }
    let mut settings = Map::new();
    if let Some(secret) = object.get("secretKey").and_then(Json::as_str) {
        settings.insert("secretKey".into(), json!(secret));
    }
    if let Some(endpoints) = object.get("endpoint").and_then(Json::as_array) {
        if !endpoints.is_empty() {
            settings.insert("address".into(), Json::Array(endpoints.clone()));
        }
    }
    if let Some(mtu) = object.get("mtu").and_then(Json::as_i64) {
        settings.insert("mtu".into(), json!(mtu));
    }
    if let Some(reserved) = object.get("reserved").and_then(Json::as_array) {
        settings.insert("reserved".into(), Json::Array(reserved.clone()));
    }
    if object.get("noKernelTun").and_then(Json::as_bool) == Some(true) {
        settings.insert("noKernelTun".into(), json!(true));
    }
    if let Some(dns) = object.get("DNS").and_then(Json::as_array) {
        if !dns.is_empty() {
            settings.insert("remoteDNS".into(), Json::Array(dns.clone()));
        }
    }
    if let Some(peers) = object.get("peers").and_then(Json::as_array) {
        let mut restored = Vec::with_capacity(peers.len());
        for peer in peers {
            let peer = peer
                .as_object()
                .ok_or_else(|| fail("invalid WireGuard peer message"))?;
            let mut out = Map::new();
            for (src, dst) in [
                ("publicKey", "publicKey"),
                ("preSharedKey", "preSharedKey"),
                ("endpoint", "endpoint"),
            ] {
                if let Some(value) = peer.get(src).and_then(Json::as_str) {
                    out.insert(dst.into(), json!(value));
                }
            }
            if let Some(keepalive) = peer.get("keepAlive").and_then(Json::as_str) {
                let keepalive = keepalive
                    .parse::<u16>()
                    .map_err(|_| fail("invalid WireGuard keepAlive"))?;
                out.insert("keepAlive".into(), json!(keepalive));
            }
            if let Some(allowed) = peer.get("allowedIps").and_then(Json::as_array) {
                if !allowed.is_empty() {
                    out.insert("allowedIPs".into(), Json::Array(allowed.clone()));
                }
            }
            restored.push(Json::Object(out));
        }
        if !restored.is_empty() {
            settings.insert("peers".into(), json!(restored));
        }
    }
    let mut out = json!({"protocol": "wireguard"});
    out["settings"] = Json::Object(settings);
    Ok(out)
}

use super::{address, fail, msg, pack, CliError, DynamicMessage, Json, Value};
use serde::Deserialize;
use serde_json::json;

#[derive(Deserialize)]
struct Endpoint {
    address: String,
    port: u16,
    #[serde(default)]
    level: u32,
    #[serde(default)]
    email: String,
    #[serde(flatten)]
    options: serde_json::Map<String, Json>,
}

fn string(options: &mut serde_json::Map<String, Json>, key: &str) -> Result<String, CliError> {
    match options.remove(key) {
        None | Some(Json::Null) => Ok(String::new()),
        Some(Json::String(s)) => Ok(s),
        _ => Err(fail("expected string in outbound settings")),
    }
}

fn user_account(protocol: &str, server: &mut Endpoint) -> Result<Option<DynamicMessage>, CliError> {
    let opts = &mut server.options;
    let account = match protocol {
        "http" | "socks" => {
            let user = string(opts, "user")?;
            let pass = string(opts, "pass")?;
            if user.is_empty() {
                if !pass.is_empty() || !server.email.is_empty() || server.level != 0 {
                    return Err(fail("username required for outbound credentials"));
                }
                return Ok(None);
            }
            msg(
                &format!("xray.proxy.{protocol}.Account"),
                [
                    ("username", Value::String(user)),
                    ("password", Value::String(pass)),
                ],
            )?
        }
        "shadowsocks" => {
            let method = string(opts, "method")?.to_ascii_lowercase();
            let cipher = match method.as_str() {
                "aes-128-gcm" | "aead_aes_128_gcm" => "AES_128_GCM",
                "aes-256-gcm" | "aead_aes_256_gcm" => "AES_256_GCM",
                "chacha20-poly1305" | "chacha20-ietf-poly1305" | "aead_chacha20_poly1305" => {
                    "CHACHA20_POLY1305"
                }
                "xchacha20-poly1305" | "xchacha20-ietf-poly1305" | "aead_xchacha20_poly1305" => {
                    "XCHACHA20_POLY1305"
                }
                _ => return Err(fail("unsupported Shadowsocks method")),
            };
            super::stream::from_json(
                "xray.proxy.shadowsocks.Account",
                json!({"cipherType":cipher,"password":string(opts,"password")?}),
            )?
        }
        "trojan" => msg(
            "xray.proxy.trojan.Account",
            [("password", Value::String(string(opts, "password")?))],
        )?,
        "vmess" | "vless" => {
            let id = string(opts, "id")?;
            let id = if !id.is_empty() && id.len() <= 30 {
                crate::tools::uuid_v5(&id)
            } else {
                uuid::Uuid::parse_str(&id)
                    .map_err(|_| fail("invalid UUID"))?
                    .to_string()
            };
            if protocol == "vless" {
                let encryption = string(opts, "encryption")?;
                let (keys, mode, seconds, padding) = encryption_fields(&encryption)?;
                msg(
                    "xray.proxy.vless.Account",
                    [
                        ("id", Value::String(id)),
                        ("encryption", Value::String(keys)),
                        ("xorMode", Value::U32(mode)),
                        ("seconds", Value::U32(seconds)),
                        ("padding", Value::String(padding)),
                        ("flow", Value::String(string(opts, "flow")?)),
                    ],
                )?
            } else {
                let kind = match string(opts, "security")?.to_ascii_lowercase().as_str() {
                    "" | "auto" => 2,
                    "aes-128-gcm" => 3,
                    "chacha20-poly1305" => 4,
                    _ => return Err(fail("unsupported VMess security for protobuf conversion")),
                };
                let settings = msg(
                    "xray.common.protocol.SecurityConfig",
                    [("type", Value::EnumNumber(kind))],
                )?;
                msg(
                    "xray.proxy.vmess.Account",
                    [
                        ("id", Value::String(id)),
                        ("security_settings", Value::Message(settings)),
                        ("tests_enabled", Value::String(string(opts, "experiments")?)),
                    ],
                )?
            }
        }
        _ => return Err(fail("unsupported outbound for protobuf conversion")),
    };
    Ok(Some(account))
}

pub(super) fn build(protocol: &str, settings: Json) -> Result<DynamicMessage, CliError> {
    match protocol {
        "blackhole" | "block" => return blackhole(settings),
        "dns" => return super::dns_out::build(settings),
        "shadowsocks"
            if settings["method"]
                .as_str()
                .is_some_and(|s| s.starts_with("2022-")) =>
        {
            let mut server: Endpoint = serde_json::from_value(settings)
                .map_err(|_| fail("invalid Shadowsocks 2022 endpoint"))?;
            let method = string(&mut server.options, "method")?;
            let key = string(&mut server.options, "password")?;
            if !server.options.is_empty() {
                return Err(fail("unsupported Shadowsocks 2022 settings"));
            }
            return msg(
                "xray.proxy.shadowsocks_2022.ClientConfig",
                [
                    ("address", address(&server.address)?),
                    ("port", Value::U32(server.port.into())),
                    ("method", Value::String(method)),
                    ("key", Value::String(key)),
                ],
            );
        }
        _ => {}
    }
    if matches!(protocol, "freedom" | "direct") {
        return super::freedom::build(&settings);
    }
    if protocol == "wireguard" {
        return super::wireguard::build(&settings);
    }
    if protocol == "loopback" {
        return loopback(settings);
    }
    if protocol == "hysteria" {
        return hysteria(settings);
    }
    if protocol == "masque" {
        return masque(settings);
    }
    let mut server: Endpoint =
        serde_json::from_value(settings).map_err(|_| fail("invalid protobuf outbound settings"))?;
    if server.address.is_empty() || server.port == 0 {
        return Err(fail("invalid server address or port"));
    }
    let mut endpoint = msg(
        "xray.common.protocol.ServerEndpoint",
        [
            ("address", address(&server.address)?),
            ("port", Value::U32(server.port.into())),
        ],
    )?;
    if let Some(account) = user_account(protocol, &mut server)? {
        let user = msg(
            "xray.common.protocol.User",
            [
                ("account", pack(account)?),
                ("email", Value::String(server.email)),
                ("level", Value::U32(server.level)),
            ],
        )?;
        endpoint.set_field_by_name("user", Value::Message(user));
    }
    let mux = if matches!(protocol, "vless" | "vmess") {
        server.options.remove("multiplex")
    } else {
        None
    };
    let headers = if protocol == "http" {
        server.options.remove("headers")
    } else {
        None
    };
    if !server.options.is_empty() {
        return Err(fail("unsupported outbound options for protobuf conversion"));
    }
    let (name, field) = match protocol {
        "vless" => ("xray.proxy.vless.outbound.Config", "vnext"),
        "vmess" => ("xray.proxy.vmess.outbound.Config", "Receiver"),
        "shadowsocks" => ("xray.proxy.shadowsocks.ClientConfig", "server"),
        "trojan" => ("xray.proxy.trojan.ClientConfig", "server"),
        "http" => ("xray.proxy.http.ClientConfig", "server"),
        "socks" => ("xray.proxy.socks.ClientConfig", "server"),
        _ => return Err(fail("unsupported outbound protocol")),
    };
    let mut config = msg(name, [(field, Value::Message(endpoint))])?;
    if let Some(raw) = headers.filter(|v| !v.is_null()) {
        let map = raw
            .as_object()
            .ok_or_else(|| fail("HTTP headers must be an object"))?;
        let mut list = Vec::with_capacity(map.len());
        for (key, value) in map {
            let value = match value {
                Json::Null => "",
                Json::String(text) => text.as_str(),
                _ => return Err(fail("HTTP header value must be a string")),
            };
            list.push(Value::Message(msg(
                "xray.proxy.http.Header",
                [
                    ("key", Value::String(key.clone())),
                    ("value", Value::String(value.to_owned())),
                ],
            )?));
        }
        if !list.is_empty() {
            config.set_field_by_name("header", Value::List(list));
        }
    }
    if let Some(mut mux) = mux.filter(|v| !v.is_null()) {
        if !mux.is_object() {
            return Err(fail("invalid multiplex settings"));
        }
        for key in ["maxReuseTimes", "xudpMaxReuseTimes"] {
            if mux[key].is_null() || mux[key] == 0 {
                mux[key] = json!(1024);
            }
        }
        if mux["xudpProxyUDP443"].is_null() || mux["xudpProxyUDP443"] == "" {
            mux["xudpProxyUDP443"] = json!("reject");
        }
        let enabled = ["maxInnerConns", "xudpMaxInnerConns"]
            .iter()
            .any(|k| mux[*k].as_i64().unwrap_or_default() > 0);
        let m = super::stream::from_json("xray.proxy.vless.Multiplex", mux)?;
        if enabled {
            config.set_field_by_name("multiplex", Value::Message(m));
        }
    }
    Ok(config)
}

fn loopback(settings: Json) -> Result<DynamicMessage, CliError> {
    let empty = serde_json::Map::new();
    let object = match &settings {
        Json::Null => &empty,
        Json::Object(object) => object,
        _ => return Err(fail("loopback settings must be an object or null")),
    };
    let mut config = msg("xray.proxy.loopback.Config", [])?;
    if let Some(tag) = object.get("inboundTag").filter(|v| !v.is_null()) {
        let tag = tag
            .as_str()
            .ok_or_else(|| fail("loopback inboundTag must be a string"))?;
        if !tag.is_empty() {
            config.set_field_by_name("inbound_tag", Value::String(tag.to_owned()));
        }
    }
    if let Some(sniffing) = object.get("sniffing").filter(|v| !v.is_null()) {
        config.set_field_by_name(
            "sniffing",
            Value::Message(super::sniffing::build(sniffing)?),
        );
    }
    Ok(config)
}

fn masque(settings: Json) -> Result<DynamicMessage, CliError> {
    let object = settings
        .as_object()
        .ok_or_else(|| fail("MASQUE settings must be an object"))?;
    let host = object
        .get("address")
        .and_then(Json::as_str)
        .unwrap_or("0.0.0.0");
    let port = object
        .get("port")
        .and_then(Json::as_u64)
        .and_then(|n| u16::try_from(n).ok())
        .ok_or_else(|| fail("invalid MASQUE port"))?;
    if port == 0 {
        return Err(fail("MASQUE port is not set"));
    }
    let server = msg(
        "xray.common.protocol.ServerEndpoint",
        [
            (
                "address",
                address(if host.is_empty() { "0.0.0.0" } else { host })?,
            ),
            ("port", Value::U32(port.into())),
        ],
    )?;
    let mut config = msg(
        "xray.proxy.masque.ClientConfig",
        [("server", Value::Message(server))],
    )?;
    if let Some(dns) = object.get("remoteDNS").filter(|v| !v.is_null()) {
        let list = dns
            .as_array()
            .ok_or_else(|| fail("MASQUE remoteDNS must be an array"))?;
        let mut values = Vec::with_capacity(list.len());
        for item in list {
            values.push(Value::String(
                item.as_str()
                    .ok_or_else(|| fail("MASQUE remoteDNS entries must be strings"))?
                    .to_owned(),
            ));
        }
        if !values.is_empty() {
            config.set_field_by_name("remote_dns", Value::List(values));
        }
    }
    Ok(config)
}

fn restore_masque(proxy: &Json) -> Result<Json, CliError> {
    let server = proxy
        .get("server")
        .and_then(Json::as_object)
        .ok_or_else(|| fail("missing MASQUE server"))?;
    let host = server
        .get("address")
        .and_then(Json::as_str)
        .ok_or_else(|| fail("missing MASQUE address"))?;
    let port = server
        .get("port")
        .and_then(Json::as_u64)
        .ok_or_else(|| fail("missing MASQUE port"))?;
    let mut settings = serde_json::Map::new();
    settings.insert("address".into(), json!(host.trim_matches(['[', ']'])));
    settings.insert("port".into(), json!(port));
    if let Some(dns) = proxy.get("remoteDns").and_then(Json::as_array) {
        if !dns.is_empty() {
            settings.insert("remoteDNS".into(), Json::Array(dns.clone()));
        }
    }
    Ok(json!({"protocol":"masque","settings":Json::Object(settings)}))
}

fn hysteria(settings: Json) -> Result<DynamicMessage, CliError> {
    let object = settings
        .as_object()
        .ok_or_else(|| fail("Hysteria settings must be an object"))?;
    if object.get("version").and_then(Json::as_i64) != Some(2) {
        return Err(fail("version != 2"));
    }
    let host = object
        .get("address")
        .and_then(Json::as_str)
        .ok_or_else(|| fail("Hysteria requires a server address"))?;
    let port = object
        .get("port")
        .and_then(Json::as_u64)
        .and_then(|n| u16::try_from(n).ok())
        .ok_or_else(|| fail("invalid Hysteria port"))?;
    if port == 0 {
        return Err(fail("Hysteria port must be nonzero"));
    }
    let server = msg(
        "xray.common.protocol.ServerEndpoint",
        [
            ("address", address(host)?),
            ("port", Value::U32(port.into())),
        ],
    )?;
    msg(
        "xray.proxy.hysteria.ClientConfig",
        [("server", Value::Message(server))],
    )
}

fn restore_loopback(proxy: &Json) -> Result<Json, CliError> {
    let mut settings = serde_json::Map::new();
    if let Some(tag) = proxy.get("inboundTag").and_then(Json::as_str) {
        if !tag.is_empty() {
            settings.insert("inboundTag".into(), json!(tag));
        }
    }
    if let Some(sniffing) = proxy.get("sniffing") {
        settings.insert("sniffing".into(), super::sniffing::restore(sniffing)?);
    }
    if settings.is_empty() {
        Ok(json!({"protocol": "loopback"}))
    } else {
        Ok(json!({"protocol": "loopback", "settings": Json::Object(settings)}))
    }
}

fn restore_hysteria(proxy: &Json) -> Result<Json, CliError> {
    let server = proxy
        .get("server")
        .and_then(Json::as_object)
        .ok_or_else(|| fail("missing Hysteria server"))?;
    let host = server
        .get("address")
        .and_then(Json::as_str)
        .ok_or_else(|| fail("missing Hysteria address"))?;
    let port = server
        .get("port")
        .and_then(Json::as_u64)
        .ok_or_else(|| fail("missing Hysteria port"))?;
    Ok(json!({
        "protocol": "hysteria",
        "settings": {
            "version": 2,
            "address": host.trim_matches(['[', ']']),
            "port": port,
        }
    }))
}

pub(super) fn restore(proxy: &Json) -> Result<Json, CliError> {
    let (protocol, field) = match proxy["_TypedMessage_"].as_str() {
        Some("xray.proxy.freedom.Config") => return super::freedom::restore(proxy),
        Some("xray.proxy.wireguard.DeviceConfig") => return super::wireguard::restore(proxy),
        Some("xray.proxy.loopback.Config") => return restore_loopback(proxy),
        Some("xray.proxy.hysteria.ClientConfig") => return restore_hysteria(proxy),
        Some("xray.proxy.masque.ClientConfig") => return restore_masque(proxy),
        Some("xray.proxy.dns.Config") => return super::dns_out::restore(proxy),
        Some("xray.proxy.shadowsocks.ClientConfig") => ("shadowsocks", "server"),
        Some("xray.proxy.shadowsocks_2022.ClientConfig") => {
            let host = proxy["address"]
                .as_str()
                .ok_or_else(|| fail("missing Shadowsocks address"))?;
            return Ok(
                json!({"protocol":"shadowsocks","settings":{"address":host.trim_matches(['[',']']),"port":proxy["port"],"method":proxy["method"],"password":proxy["key"]}}),
            );
        }
        Some("xray.proxy.http.ClientConfig") => ("http", "server"),
        Some("xray.proxy.socks.ClientConfig") => ("socks", "server"),
        Some("xray.proxy.trojan.ClientConfig") => ("trojan", "server"),
        Some("xray.proxy.vless.outbound.Config") => ("vless", "vnext"),
        Some("xray.proxy.vmess.outbound.Config") => ("vmess", "Receiver"),
        _ => return Err(fail("unsupported protobuf outbound")),
    };
    let endpoint = &proxy[field];
    let host = endpoint["address"]
        .as_str()
        .ok_or_else(|| fail("missing server address"))?;
    let mut settings = json!({"address":host.trim_matches(['[',']']),"port":endpoint["port"]});
    if let Some(user) = endpoint.get("user") {
        for key in ["level", "email"] {
            if let Some(v) = user.get(key) {
                settings[key] = v.clone();
            }
        }
        let account = &user["account"];
        match protocol {
            "http" | "socks" => {
                settings["user"] = account["username"].clone();
                settings["pass"] = json!(account["password"].as_str().unwrap_or_default());
            }
            "shadowsocks" => {
                let cipher = account["cipherType"]
                    .as_str()
                    .ok_or_else(|| fail("missing Shadowsocks cipher"))?;
                settings["method"] = json!(cipher.to_ascii_lowercase().replace('_', "-"));
                settings["password"] = account["password"].clone();
            }
            "trojan" => settings["password"] = account["password"].clone(),
            "vless" => {
                settings["id"] = account["id"].clone();
                settings["encryption"] = json!(restore_encryption(account)?);
                if let Some(flow) = account.get("flow") {
                    settings["flow"] = flow.clone();
                }
            }
            "vmess" => {
                settings["id"] = account["id"].clone();
                settings["security"] = json!(match account["securitySettings"]["type"].as_str() {
                    Some("AUTO") => "auto",
                    Some("AES128_GCM") => "aes-128-gcm",
                    Some("CHACHA20_POLY1305") => "chacha20-poly1305",
                    _ => return Err(fail("invalid VMess security")),
                });
                if let Some(tests) = account.get("testsEnabled") {
                    settings["experiments"] = tests.clone();
                }
            }
            _ => unreachable!(),
        }
    }
    if let Some(mux) = proxy.get("multiplex") {
        settings["multiplex"] = mux.clone();
    }
    if protocol == "http" {
        if let Some(items) = proxy.get("header").and_then(Json::as_array) {
            let mut headers = serde_json::Map::new();
            for item in items {
                let key = item["key"]
                    .as_str()
                    .ok_or_else(|| fail("invalid HTTP header key"))?;
                let value = item["value"].as_str().unwrap_or_default();
                headers.insert(key.to_owned(), json!(value));
            }
            if !headers.is_empty() {
                settings["headers"] = Json::Object(headers);
            }
        }
    }
    Ok(json!({"protocol":protocol,"settings":settings}))
}

// The core parser already validated the scheme, keys and padding. Xray
// stores the mode, RTT and optional padding separately from the key list.
fn encryption_fields(input: &str) -> Result<(String, u32, u32, String), CliError> {
    if input == "none" {
        return Ok((input.into(), 0, 0, String::new()));
    }
    let mut fields = input.split('.');
    if fields.next() != Some("mlkem768x25519plus") {
        return Err(fail("invalid VLESS encryption scheme"));
    }
    let mode = match fields.next() {
        Some("native") => 0,
        Some("xorpub") => 1,
        Some("random") => 2,
        _ => return Err(fail("invalid VLESS encryption mode")),
    };
    let seconds = match fields.next() {
        Some("1rtt") => 0,
        Some("0rtt") => 1,
        _ => return Err(fail("invalid VLESS RTT")),
    };
    let rest = fields.collect::<Vec<_>>();
    let i = rest
        .iter()
        .position(|v| v.len() >= 20)
        .ok_or_else(|| fail("missing VLESS key"))?;
    Ok((rest[i..].join("."), mode, seconds, rest[..i].join(".")))
}

fn restore_encryption(account: &Json) -> Result<String, CliError> {
    let keys = account["encryption"]
        .as_str()
        .ok_or_else(|| fail("missing VLESS encryption"))?;
    if keys == "none" {
        return Ok(keys.into());
    }
    let mode = match account["xorMode"].as_u64().unwrap_or_default() {
        0 => "native",
        1 => "xorpub",
        2 => "random",
        _ => return Err(fail("unknown VLESS encryption mode")),
    };
    let rtt = match account["seconds"].as_u64().unwrap_or_default() {
        0 => "1rtt",
        1 => "0rtt",
        _ => return Err(fail("unknown VLESS RTT")),
    };
    let mut parts = vec!["mlkem768x25519plus", mode, rtt];
    if let Some(padding) = account["padding"].as_str() {
        parts.push(padding);
    }
    parts.push(keys);
    Ok(parts.join("."))
}

// The pinned Xray version represents blackhole as one unconditional block.
fn blackhole(settings: Json) -> Result<DynamicMessage, CliError> {
    let mut rule = json!({"action":"Block","delay":{},"logLevel":"Unknown"});
    if let Some(response) = settings.get("response").filter(|r| !r.is_null()) {
        let kind = response["type"]
            .as_str()
            .ok_or_else(|| fail("invalid blackhole reply"))?
            .to_ascii_lowercase();
        rule["reply"] = json!({"type":kind});
        if kind == "custom" {
            rule["reply"]["customResponseData"] = response["customResponseData"].clone()
        }
    }
    super::stream::from_json("xray.proxy.freedom.Config", json!({"firewall":[rule]}))
}

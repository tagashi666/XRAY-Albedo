//! Translate client stream settings to the pinned transport descriptors.
use super::{address, fail, msg, pack, CliError, DynamicMessage, Json, Value};
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine as _,
};
use prost_reflect::{MapKey, ReflectMessage};
use serde::Deserialize;
use serde_json::json;

const TLS: &str = "xray.transport.internet.tls.Config";
const REALITY: &str = "xray.transport.internet.reality.Config";

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub(super) struct Stream {
    address: Option<String>,
    port: u16,
    network: String,
    sockopt: Option<Json>,
    method: Option<String>,
    security: String,
    tls_settings: Option<Json>,
    reality_settings: Option<Json>,
    #[serde(alias = "tcpSettings")]
    raw_settings: Option<Json>,
    ws_settings: Option<Json>,
    httpupgrade_settings: Option<Json>,
    grpc_settings: Option<Json>,
    #[serde(alias = "splithttpSettings")]
    xhttp_settings: Option<Json>,
    hysteria_settings: Option<Json>,
    masque_settings: Option<Json>,
    kcp_settings: Option<Json>,
    xdrive_settings: Option<Json>,
    finalmask: Option<Json>,
    #[serde(skip)]
    pub(super) freedom_proxy_protocol: Option<u32>,
}

impl Stream {
    pub(super) fn force_socket_domain(&mut self, name: &str) -> Result<(), CliError> {
        match self.sockopt.take() {
            None | Some(Json::Null) => {
                self.sockopt = Some(json!({"domainStrategy": name}));
            }
            Some(Json::Object(mut object)) => {
                object.insert("domainStrategy".into(), json!(name));
                self.sockopt = Some(Json::Object(object));
            }
            Some(_) => return Err(fail("sockopt must be an object")),
        }
        Ok(())
    }

    pub(super) fn set_freedom_proxy_protocol(&mut self, version: Option<u32>) {
        self.freedom_proxy_protocol = version;
    }
}

pub(super) fn from_json(name: &str, value: Json) -> Result<DynamicMessage, CliError> {
    let descriptor = msg(name, [])?.descriptor();
    DynamicMessage::deserialize(descriptor, value)
        .map_err(|_| CliError::Tool(format!("invalid or unsupported fields in {name}")))
}

fn take(v: &mut Json, k: &str) -> Option<Json> {
    v.as_object_mut()?.remove(k)
}
fn rename(v: &mut Json, from: &str, to: &str) {
    if let Some(value) = take(v, from) {
        v[to] = value;
    }
}
fn text(v: &mut Json, k: &str) -> Result<String, CliError> {
    match take(v, k) {
        None | Some(Json::Null) => Ok(String::new()),
        Some(Json::String(s)) => Ok(s),
        _ => Err(fail("expected string in stream settings")),
    }
}
fn hex_bytes(s: &str) -> Result<Vec<u8>, CliError> {
    if !s.is_ascii() || !s.len().is_multiple_of(2) {
        return Err(fail("invalid hexadecimal stream setting"));
    }
    (0..s.len())
        .step_by(2)
        .map(|i| {
            u8::from_str_radix(&s[i..i + 2], 16)
                .map_err(|_| fail("invalid hexadecimal stream setting"))
        })
        .collect()
}
fn bytes(v: &Json) -> Result<Vec<u8>, CliError> {
    serde_json::from_value(v.clone()).map_err(|_| fail("invalid protobuf bytes"))
}
pub(super) fn hex(v: &Json) -> Result<String, CliError> {
    use std::fmt::Write as _;
    let mut result = String::new();
    for b in bytes(v)? {
        write!(result, "{b:02x}").unwrap();
    }
    Ok(result)
}
pub(super) fn tls(mut v: Json) -> Result<DynamicMessage, CliError> {
    if !v.is_object() {
        return Err(fail("stream settings must be an object"));
    }
    if take(&mut v, "allowInsecure").is_some_and(|x| x != false) {
        return Err(fail("allowInsecure is unsupported"));
    }
    v["fingerprint"] = json!(text(&mut v, "fingerprint")?.to_ascii_lowercase());
    rename(&mut v, "alpn", "nextProtocol");
    rename(&mut v, "useSystemCA", "useSystemCa");
    for key in ["nextProtocol", "curvePreferences", "verifyPeerCertByName"] {
        if let Some(s) = v[key].as_str() {
            v[key] = json!(s
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>());
        }
    }
    let pins = text(&mut v, "pinnedPeerCertSha256")?;
    let mut encoded = Vec::new();
    for pin in pins.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let b = hex_bytes(&pin.replace(':', ""))?;
        if b.len() != 32 {
            return Err(fail("expected 32-byte certificate pin"));
        }
        encoded.push(STANDARD.encode(b));
    }
    v["pinnedPeerCertSha256"] = json!(encoded);
    from_json(TLS, v)
}

fn reality(mut v: Json) -> Result<DynamicMessage, CliError> {
    if !v.is_object() {
        return Err(fail("stream settings must be an object"));
    }
    let password = text(&mut v, "password")?;
    if !password.is_empty() {
        v["publicKey"] = json!(password);
    }
    for (key, n) in [("publicKey", 32), ("mldsa65Verify", 1952)] {
        let raw = text(&mut v, key)?;
        if key == "mldsa65Verify" && raw.is_empty() {
            continue;
        }
        let data = URL_SAFE_NO_PAD
            .decode(raw)
            .map_err(|_| fail("invalid REALITY key encoding"))?;
        if data.len() != n {
            return Err(fail("invalid REALITY key length"));
        }
        v[key] = json!(STANDARD.encode(data));
    }
    v["Fingerprint"] = json!(text(&mut v, "fingerprint")?.to_ascii_lowercase());
    let mut id = hex_bytes(&text(&mut v, "shortId")?)?;
    if id.len() > 8 {
        return Err(fail("invalid shortId length"));
    }
    id.resize(8, 0);
    v["shortId"] = json!(STANDARD.encode(id));
    let path = text(&mut v, "spiderX")?;
    let (path, query) = path.split_once('?').unwrap_or((&path, ""));
    let mut ranges = [0i64; 10];
    let mut rest = Vec::new();
    for param in query.split('&').filter(|s| !s.is_empty()) {
        let (key, value) = param.split_once('=').unwrap_or((param, ""));
        if let Some(i) = ["p", "c", "t", "i", "r"].iter().position(|k| *k == key) {
            let (a, b) = value.split_once('-').unwrap_or((value, value));
            ranges[2 * i] = a.parse().map_err(|_| fail("invalid spiderX range"))?;
            ranges[2 * i + 1] = b.parse().map_err(|_| fail("invalid spiderX range"))?;
        } else {
            rest.push(param);
        }
    }
    let mut path = if path.is_empty() {
        "/".to_owned()
    } else {
        path.to_owned()
    };
    if !rest.is_empty() {
        rest.sort();
        path.push('?');
        path.push_str(&rest.join("&"));
    }
    v["spiderX"] = json!(path);
    v["spiderY"] = json!(ranges);
    from_json(REALITY, v)
}

pub(super) fn restore_security(name: &str, mut v: Json) -> Result<Json, CliError> {
    if v["_TypedMessage_"] != name {
        return Err(fail("mismatched security settings"));
    }
    take(&mut v, "_TypedMessage_");
    match name {
        TLS => {
            rename(&mut v, "nextProtocol", "alpn");
            rename(&mut v, "useSystemCa", "useSystemCA");
            if let Some(pins) = v["pinnedPeerCertSha256"].as_array() {
                v["pinnedPeerCertSha256"] = json!(pins
                    .iter()
                    .map(hex)
                    .collect::<Result<Vec<_>, _>>()?
                    .join(","));
            }
            if let Some(names) = v["verifyPeerCertByName"].as_array() {
                v["verifyPeerCertByName"] = json!(names
                    .iter()
                    .filter_map(Json::as_str)
                    .collect::<Vec<_>>()
                    .join(","));
            }
        }
        REALITY => {
            rename(&mut v, "Fingerprint", "fingerprint");
            for k in ["publicKey", "mldsa65Verify"] {
                if let Some(raw) = v.get(k) {
                    v[k] = json!(URL_SAFE_NO_PAD.encode(bytes(raw)?));
                }
            }
            rename(&mut v, "publicKey", "password");
            v["shortId"] = json!(hex(&v["shortId"])?);
            let ranges = take(&mut v, "spiderY").unwrap_or(Json::Null);
            let mut path = text(&mut v, "spiderX")?;
            for (i, key) in ["p", "c", "t", "i", "r"].iter().enumerate() {
                let a = ranges[2 * i].as_i64().unwrap_or_default();
                let b = ranges[2 * i + 1].as_i64().unwrap_or_default();
                if (a, b) != (0, 0) {
                    path.push(if path.contains('?') { '&' } else { '?' });
                    path.push_str(&format!("{key}={a}-{b}"));
                }
            }
            v["spiderX"] = json!(path);
        }
        _ => return Err(fail("unsupported stream security")),
    }
    Ok(v)
}

fn hysteria(v: &Json) -> Result<DynamicMessage, CliError> {
    let object = v
        .as_object()
        .ok_or_else(|| fail("hysteriaSettings must be an object"))?;
    for key in object.keys() {
        if !matches!(key.as_str(), "version" | "auth") {
            return Err(fail("unsupported Hysteria protobuf settings"));
        }
    }
    if object.get("version").and_then(Json::as_i64) != Some(2) {
        return Err(fail("version != 2"));
    }
    let auth = object
        .get("auth")
        .and_then(Json::as_str)
        .ok_or_else(|| fail("Hysteria requires authentication"))?;
    if auth.is_empty() {
        return Err(fail("Hysteria requires authentication"));
    }
    msg(
        "xray.transport.internet.hysteria.Config",
        [
            ("auth", Value::String(auth.to_owned())),
            ("udp_idle_timeout", Value::I64(60)),
        ],
    )
}

fn transport(
    network: &str,
    mut v: Json,
    download: bool,
    model: Option<&xray_config::StreamSettings>,
) -> Result<Value, CliError> {
    if !v.is_object() {
        return Err(fail("stream settings must be an object"));
    }
    let mut down = None;
    let mut raw_header = None;
    if network == "hysteria" {
        let config = hysteria(&v)?;
        return Ok(Value::Message(msg(
            "xray.transport.internet.TransportConfig",
            [
                ("protocol_name", Value::String("hysteria".into())),
                ("settings", pack(config)?),
            ],
        )?));
    }
    let package = match network {
        "mkcp" => {
            take(&mut v, "header");
            take(&mut v, "seed");
            for (key, default) in [
                ("mtu", 1350),
                ("tti", 50),
                ("uplinkCapacity", 5),
                ("downlinkCapacity", 20),
                ("cwndMultiplier", 1),
                ("maxSendingWindow", 2097152),
            ] {
                if v[key].is_null() {
                    v[key] = json!(default);
                }
            }
            "kcp"
        }
        "grpc" => "grpc.encoding",
        "raw" => {
            raw_header = take(&mut v, "header").map(build_header).transpose()?;
            "raw"
        }
        "websocket" | "httpupgrade" => {
            let mut path = text(&mut v, "path")?;
            if let Some((base, query)) = path.split_once('?') {
                let mut rest = Vec::new();
                for param in query.split('&') {
                    if let Some(n) = param.strip_prefix("ed=") {
                        v["ed"] = json!(n
                            .parse::<u32>()
                            .map_err(|_| fail("invalid early data length"))?);
                    } else {
                        rest.push(param);
                    }
                }
                path = if rest.is_empty() {
                    base.to_owned()
                } else {
                    format!("{base}?{}", rest.join("&"))
                };
            }
            v["path"] = json!(path);
            if let Some(headers) = v["headers"].as_object() {
                if let Some(key) = headers
                    .keys()
                    .find(|k| k.eq_ignore_ascii_case("host"))
                    .cloned()
                {
                    if network != "websocket" {
                        return Err(fail("use host outside HTTPUpgrade headers"));
                    }
                    let host = take(&mut v["headers"], &key).unwrap();
                    if v["host"].as_str().unwrap_or_default().is_empty() {
                        v["host"] = host;
                    }
                }
            }
            rename(&mut v, "headers", "header");
            network
        }
        "xhttp" => {
            xhttp_defaults(&mut v)?;
            if let Some(raw) = take(&mut v, "downloadSettings").filter(|d| !d.is_null()) {
                if download || v["mode"] == "stream-one" {
                    return Err(fail("invalid nested XHTTP downloadSettings"));
                }
                let settings = serde_json::from_value(raw)
                    .map_err(|_| fail("invalid XHTTP download settings"))?;
                let nested = match model.map(|m| &m.transport) {
                    Some(xray_config::StreamTransport::Xhttp(x)) => {
                        x.download.as_ref().map(|d| &d.stream)
                    }
                    _ => None,
                };
                down = Some(build_stream(settings, true, nested)?);
            }
            "splithttp"
        }
        _ => return Err(fail("unsupported transport")),
    };
    let mut config = from_json(&format!("xray.transport.internet.{package}.Config"), v)?;
    if let Some(header) = raw_header {
        config.set_field_by_name("header_settings", pack(header)?);
    }
    if let Some(down) = down {
        config.set_field_by_name("downloadSettings", Value::Message(down));
    }
    Ok(Value::Message(msg(
        "xray.transport.internet.TransportConfig",
        [
            ("protocol_name", Value::String(network.into())),
            ("settings", pack(config)?),
        ],
    )?))
}

pub(super) fn build(
    s: Stream,
    model: Option<&xray_config::StreamSettings>,
) -> Result<DynamicMessage, CliError> {
    build_stream(s, false, model)
}

fn build_stream(
    s: Stream,
    download: bool,
    model: Option<&xray_config::StreamSettings>,
) -> Result<DynamicMessage, CliError> {
    let network = match s
        .method
        .as_deref()
        .unwrap_or(&s.network)
        .to_ascii_lowercase()
        .as_str()
    {
        "" | "tcp" | "raw" => "raw",
        "ws" | "websocket" => "websocket",
        "httpupgrade" => "httpupgrade",
        "grpc" => "grpc",
        "xhttp" | "splithttp" => "xhttp",
        "hysteria" => "hysteria",
        "masque" => "masque",
        "kcp" | "mkcp" => "mkcp",
        "xdrive" => "xdrive",
        _ => return Err(fail("unsupported protobuf stream transport")),
    };
    let mut cfg = msg(
        "xray.transport.internet.StreamConfig",
        [
            ("protocol_name", Value::String(network.into())),
            ("port", Value::U32(s.port.into())),
        ],
    )?;
    if let Some(v) = s.sockopt {
        cfg.set_field_by_name("socket_settings", Value::Message(socket(v)?));
    }
    if let Some(a) = s.address {
        cfg.set_field_by_name("address", address(&a)?);
    }
    let sec = match s.security.to_ascii_lowercase().as_str() {
        "" | "none" if s.tls_settings.is_none() && s.reality_settings.is_none() => None,
        "tls" if s.reality_settings.is_none() => {
            Some(tls(s.tls_settings.unwrap_or_else(|| json!({})))?)
        }
        "reality" if s.tls_settings.is_none() => Some(reality(
            s.reality_settings
                .ok_or_else(|| fail("missing REALITY settings"))?,
        )?),
        _ => return Err(fail("unsupported or inconsistent stream security")),
    };
    if let Some(sec) = sec {
        cfg.set_field_by_name(
            "security_type",
            Value::String(sec.descriptor().full_name().to_owned()),
        );
        cfg.set_field_by_name("security_settings", Value::List(vec![pack(sec)?]));
    }
    let mut transports = Vec::new();
    for (name, settings) in [
        ("raw", s.raw_settings),
        ("xhttp", s.xhttp_settings),
        ("mkcp", s.kcp_settings),
        ("grpc", s.grpc_settings),
        ("websocket", s.ws_settings),
        ("httpupgrade", s.httpupgrade_settings),
        ("hysteria", s.hysteria_settings),
    ] {
        if let Some(v) = settings {
            transports.push(transport(name, v, download, model)?);
        }
    }
    if s.masque_settings.is_some() {
        let parsed = match model.map(|stream| &stream.transport) {
            Some(xray_config::StreamTransport::Masque(settings)) => settings.as_ref(),
            _ => return Err(fail("missing MASQUE transport configuration")),
        };
        let config = masque_transport(&s.masque_settings.unwrap_or(Json::Null), parsed)?;
        transports.push(Value::Message(msg(
            "xray.transport.internet.TransportConfig",
            [
                ("protocol_name", Value::String("masque".into())),
                ("settings", pack(config)?),
            ],
        )?));
    }
    if let Some(mut v) = s.xdrive_settings {
        let Some(xray_config::StreamTransport::Xdrive(parsed)) = model.map(|m| &m.transport) else {
            return Err(fail("missing XDrive settings"));
        };
        if v["service"] == "Google Drive" {
            v["service"] = json!("google-drive");
        }
        if let Some(template) = &parsed.template {
            v["template"] = json!(template.as_str());
        }
        if v["service"] == "s3" && v["s3"]["pathStyle"].is_null() {
            v["s3"]["pathStyle"] = json!(true);
        }
        let mut xmux = take(&mut v, "xmux").unwrap_or(Json::Null);
        if parsed.xmux == xray_config::xdrive_default_xmux(4) {
            xmux = json!({"maxConnections":4,"hMaxReusableSecs":"1800-3000"});
        }
        let mut config = from_json("xray.transport.internet.xdrive.Config", v)?;
        config.set_field_by_name("xmux", Value::Message(xmux_message(Some(&xmux))?));
        transports.push(Value::Message(msg(
            "xray.transport.internet.TransportConfig",
            [
                ("protocol_name", Value::String("xdrive".into())),
                ("settings", pack(config)?),
            ],
        )?));
    }
    cfg.set_field_by_name("transport_settings", Value::List(transports));
    super::masks::build(&mut cfg, s.finalmask, model, s.freedom_proxy_protocol)?;
    Ok(cfg)
}

fn xmux_range(value: Option<&Json>) -> Result<(i32, i32), CliError> {
    let pair = match value {
        None | Some(Json::Null) => (0, 0),
        Some(Json::Number(n)) => {
            let n = n.as_i64().ok_or_else(|| fail("invalid xmux range"))?;
            let n = i32::try_from(n).map_err(|_| fail("invalid xmux range"))?;
            (n, n)
        }
        Some(Json::String(text)) => {
            if let Ok(n) = text.parse::<i64>() {
                let n = i32::try_from(n).map_err(|_| fail("invalid xmux range"))?;
                (n, n)
            } else if text.is_empty() {
                (0, 0)
            } else {
                let (left, right) = if let Some(rest) = text.strip_prefix('-') {
                    let Some(index) = rest[1..].find('-').map(|i| i + 1) else {
                        return Err(fail("invalid xmux range"));
                    };
                    (&text[..index], &text[index..])
                } else {
                    text.split_once('-')
                        .ok_or_else(|| fail("invalid xmux range"))?
                };
                (
                    left.parse::<i64>()
                        .ok()
                        .and_then(|n| i32::try_from(n).ok())
                        .ok_or_else(|| fail("invalid xmux range"))?,
                    right
                        .parse::<i64>()
                        .ok()
                        .and_then(|n| i32::try_from(n).ok())
                        .ok_or_else(|| fail("invalid xmux range"))?,
                )
            }
        }
        Some(_) => return Err(fail("invalid xmux range")),
    };
    Ok((pair.0.min(pair.1), pair.0.max(pair.1)))
}

fn xmux_message(value: Option<&Json>) -> Result<DynamicMessage, CliError> {
    let empty = serde_json::Map::new();
    let object = match value {
        None | Some(Json::Null) => &empty,
        Some(Json::Object(object)) => object,
        Some(_) => return Err(fail("xmux must be an object")),
    };
    let mut ranges = [
        ("maxConcurrency", xmux_range(object.get("maxConcurrency"))?),
        ("maxConnections", xmux_range(object.get("maxConnections"))?),
        ("cMaxReuseTimes", xmux_range(object.get("cMaxReuseTimes"))?),
        (
            "hMaxRequestTimes",
            xmux_range(object.get("hMaxRequestTimes"))?,
        ),
        (
            "hMaxReusableSecs",
            xmux_range(object.get("hMaxReusableSecs"))?,
        ),
    ];
    let keepalive = match object.get("hKeepAlivePeriod") {
        None | Some(Json::Null) => 0,
        Some(value) => value
            .as_i64()
            .ok_or_else(|| fail("hKeepAlivePeriod must be an integer"))?,
    };
    if ranges.iter().all(|(_, (a, b))| *a == 0 && *b == 0) && keepalive == 0 {
        ranges[1].1 = (1, 1);
        ranges[4].1 = (1800, 3000);
    }
    let mut xmux = msg("xray.transport.internet.splithttp.XmuxConfig", [])?;
    for (name, (from, to)) in ranges {
        let range = msg(
            "xray.transport.internet.splithttp.RangeConfig",
            [("from", Value::I32(from)), ("to", Value::I32(to))],
        )?;
        xmux.set_field_by_name(name, Value::Message(range));
    }
    if keepalive != 0 {
        xmux.set_field_by_name("hKeepAlivePeriod", Value::I64(keepalive));
    }
    Ok(xmux)
}

fn warp_pkcs8(scalar: &[u8]) -> Result<Vec<u8>, CliError> {
    if scalar.len() != 32 {
        return Err(fail("invalid P-256 private key scalar"));
    }
    let mut sec1 = Vec::with_capacity(51);
    sec1.extend_from_slice(&[0x30, 0x31, 0x02, 0x01, 0x01, 0x04, 0x20]);
    sec1.extend_from_slice(scalar);
    sec1.extend_from_slice(&[
        0xa0, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
    ]);
    let key = aws_lc_rs::signature::EcdsaKeyPair::from_private_key_der(
        &aws_lc_rs::signature::ECDSA_P256_SHA256_FIXED_SIGNING,
        &sec1,
    )
    .map_err(|_| fail("invalid WARP private key"))?;
    use aws_lc_rs::signature::KeyPair as _;
    let public = key.public_key().as_ref();
    if public.len() != 65 || public[0] != 4 {
        return Err(fail("invalid WARP public key"));
    }
    let mut der = Vec::with_capacity(138);
    der.extend_from_slice(&[
        0x30, 0x81, 0x87, 0x02, 0x01, 0x00, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d,
        0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x04, 0x6d, 0x30,
        0x6b, 0x02, 0x01, 0x01, 0x04, 0x20,
    ]);
    der.extend_from_slice(scalar);
    der.extend_from_slice(&[0xa1, 0x44, 0x03, 0x42, 0x00]);
    der.extend_from_slice(public);
    Ok(der)
}

fn masque_transport(
    raw: &Json,
    model: &xray_config::MasqueSettings,
) -> Result<DynamicMessage, CliError> {
    let object = raw
        .as_object()
        .ok_or_else(|| fail("masqueSettings must be an object"))?;
    let mut host = text_from(object, "host")?;
    let mut path = text_from(object, "path")?;
    let user = text_from(object, "user")?;
    let pass = text_from(object, "pass")?;
    let mut headers = match object.get("headers").filter(|v| !v.is_null()) {
        None => serde_json::Map::new(),
        Some(Json::Object(map)) => {
            let mut out = serde_json::Map::new();
            for (key, value) in map {
                let value = match value {
                    Json::Null => "",
                    Json::String(text) => text.as_str(),
                    _ => return Err(fail("MASQUE header value must be a string")),
                };
                out.insert(key.clone(), Json::String(value.to_owned()));
            }
            out
        }
        Some(_) => return Err(fail("MASQUE headers must be an object")),
    };
    let warp_value = object.get("warp").filter(|v| !v.is_null());
    let mut warp = None;
    if warp_value.is_some() {
        let model_warp = model
            .warp
            .as_ref()
            .ok_or_else(|| fail("missing parsed WARP configuration"))?;
        if host.is_empty() {
            host = "cloudflareaccess.com".to_owned();
        }
        if path.is_empty() {
            path = "/".to_owned();
        }
        let mut message = msg("xray.transport.internet.masque.Warp", [])?;
        message.set_field_by_name(
            "private_key",
            Value::Bytes(warp_pkcs8(&model_warp.private_key)?.into()),
        );
        message.set_field_by_name(
            "public_key",
            Value::Bytes(model_warp.public_key.clone().into()),
        );
        let addresses = model_warp
            .addresses
            .iter()
            .map(|(ip, prefix)| Value::String(format!("{ip}/{prefix}")))
            .collect::<Vec<_>>();
        if !addresses.is_empty() {
            message.set_field_by_name("address", Value::List(addresses));
        }
        warp = Some(Value::Message(message));
    }
    if path.is_empty() {
        path = "/.well-known/masque/ip/*/*/".to_owned();
    }
    for (from, to) in [
        ("{target}", "*"),
        ("{ipproto}", "*"),
        ("{?target,ipproto}", "?target=*&ipproto=*"),
        ("{?ipproto,target}", "?ipproto=*&target=*"),
        ("{&target,ipproto}", "&target=*&ipproto=*"),
        ("{&ipproto,target}", "&ipproto=*&target=*"),
    ] {
        path = path.replace(from, to);
    }
    if !path.starts_with('/') || path.contains(['{', '}']) {
        return Err(fail("invalid MASQUE path"));
    }
    if !user.is_empty() || !pass.is_empty() {
        let encoded = STANDARD.encode(format!("{user}:{pass}").as_bytes());
        headers.insert("Authorization".into(), json!(format!("Basic {encoded}")));
    }
    let mut config = msg("xray.transport.internet.masque.Config", [])?;
    if !host.is_empty() {
        config.set_field_by_name("host", Value::String(host));
    }
    if !path.is_empty() {
        config.set_field_by_name("path", Value::String(path));
    }
    if !headers.is_empty() {
        config.set_field_by_name(
            "headers",
            Value::Map(
                headers
                    .into_iter()
                    .map(|(key, value)| {
                        (
                            MapKey::String(key),
                            Value::String(value.as_str().unwrap_or_default().to_owned()),
                        )
                    })
                    .collect(),
            ),
        );
    }
    if let Some(warp) = warp {
        config.set_field_by_name("warp", warp);
    }
    config.set_field_by_name("xmux", Value::Message(xmux_message(object.get("xmux"))?));
    Ok(config)
}

fn text_from(object: &serde_json::Map<String, Json>, key: &str) -> Result<String, CliError> {
    match object.get(key) {
        None | Some(Json::Null) => Ok(String::new()),
        Some(Json::String(text)) => Ok(text.clone()),
        Some(_) => Err(fail("MASQUE string setting is not a string")),
    }
}

pub(super) fn restore(src: &Json) -> Result<Json, CliError> {
    let mut out = Json::Object(serde_json::Map::new());
    if let Some(name) = src.get("protocolName").and_then(Json::as_str) {
        if !name.is_empty() {
            out["network"] = json!(name);
        }
    }
    if let Some(v) = src.get("socketSettings") {
        out["sockopt"] = restore_socket(v.clone())?;
    }
    if let Some(a) = src.get("address").and_then(Json::as_str) {
        out["address"] = json!(a.trim_matches(['[', ']']));
    }
    if let Some(port) = src.get("port") {
        out["port"] = port.clone();
    }
    if let Some(name) = src.get("securityType").and_then(Json::as_str) {
        let key = match name {
            TLS => "tls",
            REALITY => "reality",
            _ => return Err(fail("unknown security type")),
        };
        out["security"] = json!(key);
        let settings = src
            .get("securitySettings")
            .and_then(|v| v.get(0))
            .ok_or_else(|| fail("missing security settings"))?;
        out[format!("{key}Settings")] = restore_security(name, settings.clone())?;
    }
    super::masks::restore(src, &mut out)?;
    for t in src["transportSettings"].as_array().into_iter().flatten() {
        let mut v = t["settings"].clone();
        if !v.is_object() {
            return Err(fail("invalid transport message"));
        }
        take(&mut v, "_TypedMessage_");
        let key = match t["protocolName"].as_str() {
            Some("raw") => {
                if let Some(header) = take(&mut v, "headerSettings") {
                    v["header"] = restore_header(&header)?;
                }
                "rawSettings"
            }
            Some("mkcp") => {
                for key in ["uplinkCapacity", "downlinkCapacity"] {
                    if v[key].is_null() {
                        v[key] = json!(0);
                    }
                }
                "kcpSettings"
            }
            Some("xdrive") => {
                if v["s3"].is_object() && v["s3"]["pathStyle"].is_null() {
                    v["s3"]["pathStyle"] = json!(false);
                }
                restore_xhttp(&mut v)?;
                "xdriveSettings"
            }
            Some("grpc") => {
                for (a, b) in [
                    ("idleTimeout", "idle_timeout"),
                    ("healthCheckTimeout", "health_check_timeout"),
                    ("initialWindowsSize", "initial_windows_size"),
                    ("permitWithoutStream", "permit_without_stream"),
                    ("userAgent", "user_agent"),
                ] {
                    rename(&mut v, a, b);
                }
                "grpcSettings"
            }
            Some("xhttp") => {
                restore_xhttp(&mut v)?;
                "xhttpSettings"
            }
            Some(n @ ("websocket" | "httpupgrade")) => {
                rename(&mut v, "header", "headers");
                if let Some(ed) = take(&mut v, "ed") {
                    let mut path = text(&mut v, "path")?;
                    path.push(if path.contains('?') { '&' } else { '?' });
                    v["path"] = json!(format!("{path}ed={ed}"));
                }
                if n == "websocket" {
                    "wsSettings"
                } else {
                    "httpupgradeSettings"
                }
            }
            Some("hysteria") => {
                let auth = v["auth"]
                    .as_str()
                    .ok_or_else(|| fail("missing Hysteria authentication"))?;
                out["hysteriaSettings"] = json!({"version": 2, "auth": auth});
                continue;
            }
            Some("masque") => {
                out["masqueSettings"] = restore_masque_settings(&v)?;
                continue;
            }
            _ => return Err(fail("unsupported protobuf transport")),
        };
        out[key] = v;
    }
    Ok(out)
}

fn restore_masque_settings(v: &Json) -> Result<Json, CliError> {
    let object = v
        .as_object()
        .ok_or_else(|| fail("invalid MASQUE transport message"))?;
    let mut out = serde_json::Map::new();
    if let Some(host) = object
        .get("host")
        .and_then(Json::as_str)
        .filter(|s| !s.is_empty())
    {
        out.insert("host".into(), json!(host));
    }
    if let Some(path) = object
        .get("path")
        .and_then(Json::as_str)
        .filter(|s| !s.is_empty())
    {
        out.insert("path".into(), json!(path));
    }
    if let Some(headers) = object.get("headers").and_then(Json::as_object) {
        if !headers.is_empty() {
            out.insert("headers".into(), Json::Object(headers.clone()));
        }
    }
    if let Some(warp) = object.get("warp").and_then(Json::as_object) {
        let mut restored = serde_json::Map::new();
        for (source, target) in [("privateKey", "privateKey"), ("publicKey", "publicKey")] {
            if let Some(raw) = warp.get(source) {
                let bytes: Vec<u8> = serde_json::from_value(raw.clone())
                    .map_err(|_| fail("invalid WARP key bytes"))?;
                restored.insert(target.into(), json!(STANDARD.encode(bytes)));
            }
        }
        if let Some(addresses) = warp.get("address").and_then(Json::as_array) {
            if !addresses.is_empty() {
                restored.insert("address".into(), Json::Array(addresses.clone()));
            }
        }
        out.insert("warp".into(), Json::Object(restored));
    }
    if let Some(xmux) = object.get("xmux").and_then(Json::as_object) {
        let mut restored = serde_json::Map::new();
        for name in [
            "maxConcurrency",
            "maxConnections",
            "cMaxReuseTimes",
            "hMaxRequestTimes",
            "hMaxReusableSecs",
        ] {
            if let Some(range) = xmux.get(name) {
                let from = range.get("from").and_then(Json::as_i64).unwrap_or(0);
                let to = range.get("to").and_then(Json::as_i64).unwrap_or(0);
                restored.insert(
                    name.into(),
                    if from == to {
                        json!(from)
                    } else {
                        json!(format!("{from}-{to}"))
                    },
                );
            }
        }
        if let Some(keepalive) = xmux.get("hKeepAlivePeriod").and_then(Json::as_i64) {
            if keepalive != 0 {
                restored.insert("hKeepAlivePeriod".into(), json!(keepalive));
            }
        }
        out.insert("xmux".into(), Json::Object(restored));
    }
    Ok(Json::Object(out))
}

const RANGES: [&str; 6] = [
    "xPaddingBytes",
    "scMaxEachPostBytes",
    "scMinPostsIntervalMs",
    "scStreamUpServerSecs",
    "uplinkChunkSize",
    "sessionIDLength",
];
const XMUX: [&str; 5] = [
    "maxConcurrency",
    "maxConnections",
    "cMaxReuseTimes",
    "hMaxRequestTimes",
    "hMaxReusableSecs",
];

fn expand_range(v: &mut Json) -> Result<(), CliError> {
    let (a, b) = match &*v {
        Json::Null => (0, 0),
        Json::Number(n) => {
            let n = n.as_i64().ok_or_else(|| fail("invalid range number"))?;
            (n, n)
        }
        Json::String(s) => {
            let (a, b) = s.split_once('-').unwrap_or((s, s));
            (
                a.parse().map_err(|_| fail("invalid range start"))?,
                b.parse().map_err(|_| fail("invalid range end"))?,
            )
        }
        _ => return Err(fail("unsupported XHTTP range")),
    };
    *v = json!({"from":a,"to":b});
    Ok(())
}

fn xhttp_defaults(v: &mut Json) -> Result<(), CliError> {
    if let Some(mut extra) = take(v, "extra") {
        if !extra.is_object() {
            return Err(fail("expected XHTTP extra object"));
        }
        for key in ["host", "path", "mode"] {
            take(&mut extra, key);
            if let Some(x) = take(v, key) {
                extra[key] = x;
            }
        }
        take(&mut extra, "extra");
        *v = extra;
    }
    if let Some(params) = take(v, "h2Params") {
        v["h2Params"] = json!(STANDARD.encode(
            params
                .as_str()
                .ok_or_else(|| fail("expected raw h2Params JSON"))?
        ));
    }
    if let Some(table) = v["sessionIDTable"].as_str() {
        v["sessionIDTable"] = json!(match table {
            "ALPHABET" => "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
            "Alphabet" => "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
            "BASE36" => "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ",
            "Base62" => "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
            "HEX" => "0123456789ABCDEF",
            "alphabet" => "abcdefghijklmnopqrstuvwxyz",
            "base36" => "0123456789abcdefghijklmnopqrstuvwxyz",
            "hex" => "0123456789abcdef",
            "number" => "0123456789",
            custom => custom,
        });
    }
    for (key, default) in [
        ("mode", "auto"),
        ("xPaddingKey", "x_padding"),
        ("xPaddingHeader", "X-Padding"),
        ("xPaddingPlacement", "queryInHeader"),
        ("xPaddingMethod", "repeat-x"),
        ("uplinkHTTPMethod", "POST"),
        ("sessionIDPlacement", "path"),
        ("seqPlacement", "path"),
        ("uplinkDataPlacement", "auto"),
    ] {
        if v[key].is_null() || v[key] == "" {
            v[key] = json!(default);
        }
    }
    v["uplinkHTTPMethod"] = json!(text(v, "uplinkHTTPMethod")?.to_ascii_uppercase());
    for (key, placement, header, cookie) in [
        (
            "sessionIDKey",
            "sessionIDPlacement",
            "X-Session",
            "x_session",
        ),
        ("seqKey", "seqPlacement", "X-Seq", "x_seq"),
        ("uplinkDataKey", "uplinkDataPlacement", "X-Data", "x_data"),
    ] {
        if v[key].is_null() || v[key] == "" {
            match v[placement].as_str() {
                Some("cookie" | "query") => v[key] = json!(cookie),
                Some("header" | "auto") => v[key] = json!(header),
                _ => {}
            }
        }
    }
    for key in RANGES {
        expand_range(&mut v[key])?;
    }
    let xmux = &mut v["xmux"];
    if !xmux.is_null() && !xmux.is_object() {
        return Err(fail("invalid xmux settings"));
    }
    for key in XMUX {
        expand_range(&mut xmux[key])?;
    }
    if XMUX
        .iter()
        .all(|k| xmux[*k]["from"] == 0 && xmux[*k]["to"] == 0)
        && xmux["hKeepAlivePeriod"].as_i64().unwrap_or_default() == 0
    {
        xmux["maxConnections"] = json!({"from":3,"to":3});
        xmux["hMaxRequestTimes"] = json!({"from":600,"to":900});
        xmux["hMaxReusableSecs"] = json!({"from":1800,"to":3000});
    }
    Ok(())
}

fn restore_xhttp(v: &mut Json) -> Result<(), CliError> {
    if let Some(down) = take(v, "downloadSettings") {
        v["downloadSettings"] = restore(&down)?;
    }
    if let Some(params) = v.get("h2Params") {
        v["h2Params"] = Json::String(
            String::from_utf8(bytes(params)?).map_err(|_| fail("invalid XHTTP h2Params JSON"))?,
        );
    }
    for (obj, keys) in [(false, &RANGES[..]), (true, &XMUX[..])] {
        let obj = if obj { &mut v["xmux"] } else { &mut *v };
        for key in keys.iter().copied() {
            if let Some(range) = take(obj, key) {
                let a = range["from"].as_i64().unwrap_or_default();
                let b = range["to"].as_i64().unwrap_or_default();
                if (a, b) != (0, 0) {
                    obj[key] = if a == b {
                        json!(a)
                    } else {
                        json!(format!("{a}-{b}"))
                    };
                }
            }
        }
    }
    Ok(())
}

const SOCKET_DOMAINS: &[(&str, &str)] = &[
    ("AsIs", "AS_IS"),
    ("UseIP", "USE_IP"),
    ("UseIPv4", "USE_IP4"),
    ("UseIPv6", "USE_IP6"),
    ("UseIPv4v6", "USE_IP46"),
    ("UseIPv6v4", "USE_IP64"),
    ("ForceIP", "FORCE_IP"),
    ("ForceIPv4", "FORCE_IP4"),
    ("ForceIPv6", "FORCE_IP6"),
    ("ForceIPv4v6", "FORCE_IP46"),
    ("ForceIPv6v4", "FORCE_IP64"),
];

fn socket(mut v: Json) -> Result<DynamicMessage, CliError> {
    if !v.is_object() || v.get("tfo").is_some() {
        return Err(fail("invalid sockopt"));
    }
    // TCP_NODELAY is always enabled and has no protobuf setting.
    take(&mut v, "tcpNoDelay");
    if let Some(tfo) = take(&mut v, "tcpFastOpen") {
        v["tfo"] = json!(match tfo {
            Json::Bool(true) => 256,
            Json::Bool(false) => -1,
            Json::Number(n) => n.as_f64().ok_or_else(|| fail("invalid tcpFastOpen"))? as i32,
            _ => return Err(fail("invalid tcpFastOpen")),
        });
    }
    let domain = text(&mut v, "domainStrategy")?;
    if !domain.is_empty() {
        v["domainStrategy"] = json!(
            SOCKET_DOMAINS
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(&domain))
                .ok_or_else(|| fail("invalid socket domainStrategy"))?
                .1
        );
    }
    for (key, names) in [
        ("tproxy", &["Off", "TProxy", "Redirect"][..]),
        (
            "addressPortStrategy",
            &[
                "None",
                "SrvPortOnly",
                "SrvAddressOnly",
                "SrvPortAndAddress",
                "TxtPortOnly",
                "TxtAddressOnly",
                "TxtPortAndAddress",
            ][..],
        ),
    ] {
        let name = text(&mut v, key)?;
        if !name.is_empty() {
            v[key] = json!(names
                .iter()
                .find(|k| k.eq_ignore_ascii_case(&name))
                .ok_or_else(|| fail("invalid socket strategy"))?)
        }
    }
    let mut happy = take(&mut v, "happyEyeballs").unwrap_or_else(|| json!({}));
    rename(&mut happy, "prioritizeIPv6", "prioritizeIpv6");
    let obj = happy
        .as_object_mut()
        .ok_or_else(|| fail("invalid happyEyeballs"))?;
    obj.entry("interleave").or_insert(json!(1));
    obj.entry("maxConcurrentTry").or_insert(json!(4));
    v["happyEyeballs"] = happy;
    from_json("xray.transport.internet.SocketConfig", v)
}

fn restore_socket(mut v: Json) -> Result<Json, CliError> {
    if let Some(tfo) = take(&mut v, "tfo") {
        v["tcpFastOpen"] = match tfo.as_i64() {
            Some(-1) => json!(false),
            Some(256) => json!(true),
            _ => tfo,
        };
    }
    if let Some(domain) = v.get_mut("domainStrategy") {
        *domain = json!(
            SOCKET_DOMAINS
                .iter()
                .find(|(_, k)| *k == domain)
                .ok_or_else(|| fail("unknown socket domainStrategy"))?
                .0
        );
    }
    if let Some(tproxy) = v.get_mut("tproxy") {
        *tproxy = json!(match tproxy.as_str() {
            Some("TProxy") | Some("tproxy") => "tproxy",
            Some("Redirect") | Some("redirect") => "redirect",
            Some("Off") | Some("off") | Some("") => "off",
            _ => return Err(fail("unknown socket tproxy mode")),
        });
    }
    if let Some(happy) = v.get_mut("happyEyeballs") {
        rename(happy, "prioritizeIpv6", "prioritizeIPv6");
        let obj = happy
            .as_object_mut()
            .ok_or_else(|| fail("invalid happyEyeballs"))?;
        obj.entry("interleave").or_insert(json!(0));
        obj.entry("maxConcurrentTry").or_insert(json!(0));
    }
    Ok(v)
}

const HTTP_HEADER: &str = "xray.transport.internet.headers.http.Config";
const NO_HEADER: &str = "xray.transport.internet.headers.noop.ConnectionConfig";

// Default header order is significant and differs from sorted user headers.
fn header_defaults() -> Json {
    serde_json::from_str(include_str!("raw-header-defaults.json"))
        .expect("pinned HTTP header defaults")
}
fn build_header(h: Json) -> Result<DynamicMessage, CliError> {
    match h["type"].as_str() {
        Some("none") => return msg(NO_HEADER, []),
        Some("http") => {}
        _ => return Err(fail("unsupported raw header")),
    }
    let mut config = header_defaults();
    for key in ["request", "response"] {
        let src = &h[key];
        let dst = &mut config[key];
        for k in ["version", "method"] {
            if let Some(value) = src[k].as_str().filter(|s| !s.is_empty()) {
                dst[k] = json!({"value":value});
            }
        }
        if let Some(headers) = src["headers"].as_object().filter(|m| !m.is_empty()) {
            let mut entries = Vec::new();
            let mut names = headers.keys().collect::<Vec<_>>();
            names.sort();
            for name in names {
                entries.push(json!({"name":name,"value":header_values(&headers[name])?}));
            }
            dst["header"] = Json::Array(entries);
        }
    }
    if !h["request"]["path"].is_null() {
        let paths = header_values(&h["request"]["path"])?;
        if !paths.is_empty() {
            config["request"]["uri"] = json!(paths);
        }
    }
    let status = h["response"]["status"].as_str().filter(|s| !s.is_empty());
    let reason = h["response"]["reason"].as_str().filter(|s| !s.is_empty());
    if status.is_some() || reason.is_some() {
        config["response"]["status"] =
            json!({"code":status.unwrap_or("200"),"reason":reason.unwrap_or("OK")});
    }
    from_json(HTTP_HEADER, config)
}
fn header_values(v: &Json) -> Result<Vec<String>, CliError> {
    if let Some(text) = v.as_str() {
        return Ok(text.split(',').map(str::to_owned).collect());
    }
    serde_json::from_value(v.clone()).map_err(|_| fail("invalid HTTP header values"))
}
fn restore_header(h: &Json) -> Result<Json, CliError> {
    match h["_TypedMessage_"].as_str() {
        Some(NO_HEADER) => return Ok(json!({"type":"none"})),
        Some(HTTP_HEADER) => {}
        _ => return Err(fail("unknown raw header message")),
    }
    let defaults = header_defaults();
    let mut result = json!({"type":"http","request":{"path":h["request"]["uri"]},"response":{}});
    for key in ["request", "response"] {
        for k in ["version", "method"] {
            if let Some(value) = h[key][k].get("value") {
                result[key][k] = value.clone();
            }
        }
        if h[key]["header"] != defaults[key]["header"] {
            for entry in h[key]["header"].as_array().into_iter().flatten() {
                let name = entry["name"]
                    .as_str()
                    .ok_or_else(|| fail("missing header name"))?;
                result[key]["headers"][name] = entry.get("value").cloned().unwrap_or(json!([]));
            }
        }
    }
    if let Some(status) = h["response"].get("status") {
        result["response"]["status"] = status["code"].clone();
        result["response"]["reason"] = status["reason"].clone();
    }
    Ok(result)
}

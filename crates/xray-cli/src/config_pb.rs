//! Text adapters for the supported handler set. Never discard unknown
//! settings when translating configurations that will actually be executed.
use crate::{
    convert::{decode, fail, render},
    CliError,
};
mod apps;
mod clients;
pub(super) mod dns;
mod dns_out;
mod freedom;
mod masks;
mod routing;
mod sniffing;
mod stream;
mod wireguard;
use prost_reflect::{prost::Message, DynamicMessage, MapKey, ReflectMessage, Value};
use serde::Deserialize;
use serde_json::{json, Map, Value as Json};
use std::net::IpAddr;

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
struct Config {
    log: Option<apps::Log>,
    stats: Option<Empty>,
    api: Option<apps::Api>,
    policy: Option<apps::Policy>,
    routing: Option<routing::Routing>,
    observatory: Option<Json>,
    #[serde(rename = "burstObservatory")]
    burst_observatory: Option<Json>,
    dns: Option<dns::Dns>,
    inbounds: Vec<Inbound>,
    outbounds: Vec<Outbound>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Inbound {
    protocol: String,
    #[serde(default)]
    tag: String,
    listen: Option<String>,
    port: Option<Json>,
    #[serde(default)]
    settings: Json,
    #[serde(rename = "streamSettings")]
    stream: Option<stream::Stream>,
    sniffing: Option<Json>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Outbound {
    protocol: String,
    #[serde(default)]
    tag: String,
    #[serde(default)]
    settings: Json,
    #[serde(rename = "streamSettings")]
    stream: Option<stream::Stream>,
    #[serde(default, rename = "targetStrategy")]
    target_strategy: String,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Empty {}

pub(super) fn msg<const N: usize>(
    name: &str,
    fields: [(&str, Value); N],
) -> Result<DynamicMessage, CliError> {
    let mut m = decode(name, &[])?;
    for (field, val) in fields {
        m.try_set_field_by_name(field, val)
            .map_err(|_| fail("pinned protobuf field mismatch"))?;
    }
    Ok(m)
}

pub(super) fn pack(m: DynamicMessage) -> Result<Value, CliError> {
    Ok(Value::Message(msg(
        "xray.common.serial.TypedMessage",
        [
            ("type", Value::String(m.descriptor().full_name().to_owned())),
            ("value", Value::Bytes(m.encode_to_vec().into())),
        ],
    )?))
}

fn address(text: &str) -> Result<Value, CliError> {
    freedom::endpoint_address(text)
}

fn object<'a>(value: &'a Json, what: &str) -> Result<&'a Map<String, Json>, CliError> {
    value.as_object().ok_or_else(|| fail(what))
}

fn string_value(value: Option<&Json>, what: &str) -> Result<String, CliError> {
    match value {
        None | Some(Json::Null) => Ok(String::new()),
        Some(Json::String(text)) => Ok(text.clone()),
        Some(_) => Err(fail(what)),
    }
}

// Both convert pb and api adu follow VMessAccount.Build in Xray-core.
// Only the two explicit AEAD names select a cipher. All other strings,
// including legacy "none" and "zero", select AUTO.
pub(super) fn vmess_account(
    id: String,
    security: Option<&Json>,
    experiments: Option<&Json>,
) -> Result<DynamicMessage, CliError> {
    let security = string_value(security, "VMess security must be a string")?;
    let experiments = string_value(experiments, "VMess experiments must be a string")?;
    let kind = match security.to_ascii_lowercase().as_str() {
        "aes-128-gcm" => 3,
        "chacha20-poly1305" => 4,
        _ => 2,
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
            ("tests_enabled", Value::String(experiments)),
        ],
    )
}

fn string_object(object: &Map<String, Json>, key: &str, what: &str) -> Result<String, CliError> {
    string_value(object.get(key), what)
}

fn bool_object(object: &Map<String, Json>, key: &str, what: &str) -> Result<bool, CliError> {
    match object.get(key) {
        None | Some(Json::Null) => Ok(false),
        Some(Json::Bool(flag)) => Ok(*flag),
        Some(_) => Err(fail(what)),
    }
}

fn u32_object(object: &Map<String, Json>, key: &str, what: &str) -> Result<u32, CliError> {
    match object.get(key) {
        None | Some(Json::Null) => Ok(0),
        Some(value) => value
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .ok_or_else(|| fail(what)),
    }
}

fn u16_object(object: &Map<String, Json>, key: &str, what: &str) -> Result<u16, CliError> {
    match object.get(key) {
        None | Some(Json::Null) => Ok(0),
        Some(value) => value
            .as_u64()
            .and_then(|n| u16::try_from(n).ok())
            .ok_or_else(|| fail(what)),
    }
}

fn get_ci<'a>(object: &'a Map<String, Json>, key: &str) -> Option<&'a Json> {
    object.get(key).or_else(|| {
        object
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case(key))
            .map(|(_, v)| v)
    })
}

fn string_list_field(
    object: &Map<String, Json>,
    key: &str,
    what: &str,
) -> Result<Vec<String>, CliError> {
    match get_ci(object, key) {
        None | Some(Json::Null) => Ok(Vec::new()),
        Some(Json::Array(items)) => items
            .iter()
            .map(|item| match item {
                Json::String(text) => Ok(text.clone()),
                Json::Null => Ok(String::new()),
                _ => Err(fail(what)),
            })
            .collect(),
        Some(_) => Err(fail(what)),
    }
}

fn port_ranges(value: &Json, allow_number: bool) -> Result<Vec<(u16, u16)>, CliError> {
    let mut ranges = Vec::new();
    match value {
        Json::Number(_) if allow_number => {
            let number = value
                .as_u64()
                .and_then(|n| u16::try_from(n).ok())
                .ok_or_else(|| fail("invalid port"))?;
            if number != 0 {
                ranges.push((number, number));
            }
        }
        Json::String(text) => {
            for part in text.split(',') {
                let part = part.trim();
                if part.is_empty() {
                    continue;
                }
                let (from, to) = if let Some((left, right)) = part.split_once('-') {
                    (
                        left.parse::<u16>()
                            .map_err(|_| fail("invalid port range"))?,
                        right
                            .parse::<u16>()
                            .map_err(|_| fail("invalid port range"))?,
                    )
                } else {
                    let port = part.parse::<u16>().map_err(|_| fail("invalid port"))?;
                    (port, port)
                };
                if from > to {
                    return Err(fail("invalid port range"));
                }
                ranges.push((from, to));
            }
        }
        _ => return Err(fail("invalid port list")),
    }
    Ok(ranges)
}

fn port_list_message(ranges: Vec<(u16, u16)>) -> Result<DynamicMessage, CliError> {
    let mut items = Vec::with_capacity(ranges.len());
    for (from, to) in ranges {
        items.push(Value::Message(msg(
            "xray.common.net.PortRange",
            [
                ("From", Value::U32(from.into())),
                ("To", Value::U32(to.into())),
            ],
        )?));
    }
    msg("xray.common.net.PortList", [("range", Value::List(items))])
}

// Handler conversion and api adu can run without the full runtime parser.
// Go accepts differently cased keys. Never convert credentials we would
// silently skip into an unauthenticated listener or an empty password.
pub(super) fn validate_local_auth_keys(settings: &Json) -> Result<(), CliError> {
    fn check(value: &Json, names: &[&str]) -> Result<(), CliError> {
        if let Some(fields) = value.as_object() {
            for &name in names {
                if fields
                    .keys()
                    .any(|key| key != name && key.eq_ignore_ascii_case(name))
                {
                    return Err(fail(&format!(
                        "use the canonical spelling `{name}` for this account field"
                    )));
                }
            }
        }
        Ok(())
    }

    check(settings, &["auth", "accounts", "users", "userLevel"])?;
    for key in ["accounts", "users"] {
        if let Some(entries) = settings[key].as_array() {
            for entry in entries {
                check(entry, &["user", "pass"])?;
            }
        }
    }
    Ok(())
}

fn accounts(settings: &Map<String, Json>) -> Result<Option<Vec<(String, String)>>, CliError> {
    let selected = if settings.get("accounts").is_some_and(|v| !v.is_null()) {
        Some("accounts")
    } else if settings.get("users").is_some_and(|v| !v.is_null()) {
        Some("users")
    } else {
        None
    };
    let Some(key) = selected else {
        return Ok(None);
    };
    let items = settings[key]
        .as_array()
        .ok_or_else(|| fail("inbound accounts must be an array"))?;
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let entry = object(item, "inbound account must be an object")?;
        out.push((
            string_object(entry, "user", "account user must be a string")?,
            string_object(entry, "pass", "account pass must be a string")?,
        ));
    }
    Ok(Some(out))
}

fn account_map(
    entries: Option<Vec<(String, String)>>,
    proxy: &mut DynamicMessage,
) -> Result<(), CliError> {
    if let Some(entries) = entries {
        proxy.set_field_by_name(
            "accounts",
            Value::Map(
                entries
                    .into_iter()
                    .map(|(user, pass)| (MapKey::String(user), Value::String(pass)))
                    .collect(),
            ),
        );
    }
    Ok(())
}

fn build_network_list(value: &Json) -> Result<Vec<i32>, CliError> {
    let names = match value {
        Json::String(text) => text.split(',').map(str::to_owned).collect(),
        Json::Array(items) => items
            .iter()
            .map(|item| {
                item.as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| fail("network list must contain strings"))
            })
            .collect::<Result<Vec<_>, _>>()?,
        _ => return Err(fail("invalid network list")),
    };
    Ok(names
        .into_iter()
        .map(|name| match name.to_ascii_lowercase().as_str() {
            "tcp" => 2,
            "udp" => 3,
            "unix" => 4,
            _ => 0,
        })
        .collect())
}

fn build_dokodemo(object: &Map<String, Json>) -> Result<DynamicMessage, CliError> {
    let mut config = msg("xray.proxy.dokodemo.Config", [])?;
    let network = object
        .get("network")
        .filter(|v| !v.is_null())
        .or_else(|| object.get("allowedNetwork").filter(|v| !v.is_null()));
    let networks = match network {
        Some(value) => build_network_list(value)?,
        None => vec![2],
    };
    if !networks.is_empty() {
        config.set_field_by_name(
            "allowed_networks",
            Value::List(networks.into_iter().map(Value::EnumNumber).collect()),
        );
    }
    let rewrite_address = match object.get("address") {
        Some(value) if !value.is_null() => Some(value),
        _ => object.get("rewriteAddress").filter(|v| !v.is_null()),
    };
    if let Some(value) = rewrite_address {
        let text = value
            .as_str()
            .ok_or_else(|| fail("dokodemo address must be a string"))?;
        config.set_field_by_name("rewrite_address", address(text)?);
    }
    let port = u16_object(object, "port", "invalid dokodemo port")?;
    let rewrite_port = u16_object(object, "rewritePort", "invalid dokodemo rewritePort")?;
    let effective_port = if port != 0 { port } else { rewrite_port };
    config.set_field_by_name("rewrite_port", Value::U32(effective_port.into()));
    if let Some(value) = object.get("portMap").filter(|v| !v.is_null()) {
        let map = value
            .as_object()
            .ok_or_else(|| fail("portMap must be an object"))?;
        let mut entries = Vec::with_capacity(map.len());
        for (key, raw) in map {
            let value = raw
                .as_str()
                .ok_or_else(|| fail("portMap values must be strings"))?;
            let _ =
                freedom::split_host_port_value(value).map_err(|_| fail("invalid portMap value"))?;
            entries.push((MapKey::String(key.clone()), Value::String(value.to_owned())));
        }
        if !entries.is_empty() {
            config.set_field_by_name("port_map", Value::Map(entries.into_iter().collect()));
        }
    }
    if bool_object(object, "followRedirect", "followRedirect must be a boolean")? {
        config.set_field_by_name("follow_redirect", Value::Bool(true));
    }
    config.set_field_by_name(
        "user_level",
        Value::U32(u32_object(object, "userLevel", "invalid userLevel")?),
    );
    Ok(config)
}

fn build_tun(object: &Map<String, Json>) -> Result<DynamicMessage, CliError> {
    let mut config = msg("xray.proxy.tun.Config", [])?;
    let name = string_value(get_ci(object, "name"), "TUN name must be a string")?;
    if !name.is_empty() {
        config.set_field_by_name("name", Value::String(name));
    }
    let desc = string_value(get_ci(object, "desc"), "TUN desc must be a string")?;
    let desc = if desc.is_empty() {
        "Wintun".to_owned()
    } else {
        desc
    };
    config.set_field_by_name("desc", Value::String(desc));
    let mut mtu = u32_object(object, "mtu", "TUN MTU must be an integer")?;
    if mtu == 0 {
        mtu = 1500;
    }
    config.set_field_by_name("MTU", Value::U32(mtu));
    let gateway = string_list_field(object, "gateway", "TUN gateway must be a string list")?;
    let has_gateway = !gateway.is_empty();
    if !gateway.is_empty() {
        config.set_field_by_name(
            "gateway",
            Value::List(gateway.into_iter().map(Value::String).collect()),
        );
    }
    let dns = string_list_field(object, "dns", "TUN dns must be a string list")?;
    let has_dns = !dns.is_empty();
    if !dns.is_empty() {
        config.set_field_by_name(
            "DNS",
            Value::List(dns.into_iter().map(Value::String).collect()),
        );
    }
    config.set_field_by_name(
        "user_level",
        Value::U32(u32_object(object, "userLevel", "invalid userLevel")?),
    );
    let routing = string_list_field(
        object,
        "autoSystemRoutingTable",
        "autoSystemRoutingTable must be a string list",
    )?;
    let has_routing = !routing.is_empty();
    if !routing.is_empty() {
        config.set_field_by_name(
            "auto_system_routing_table",
            Value::List(routing.clone().into_iter().map(Value::String).collect()),
        );
    }
    let mut outbound_interface = match get_ci(object, "autoOutboundsInterface") {
        None | Some(Json::Null) => None,
        Some(Json::String(value)) => Some(value.clone()),
        Some(_) => return Err(fail("autoOutboundsInterface must be a string")),
    };
    if outbound_interface.is_none() && !routing.is_empty() {
        outbound_interface = Some("auto".to_owned());
    }
    if let Some(value) = outbound_interface.filter(|v| !v.is_empty()) {
        config.set_field_by_name("auto_outbounds_interface", Value::String(value));
    }
    let auto_dns_to_gateway = bool_object(
        object,
        "autoSystemDnsToGateway",
        "autoSystemDnsToGateway must be a boolean",
    )?;
    if auto_dns_to_gateway {
        config.set_field_by_name("auto_system_dns_to_gateway", Value::Bool(true));
    }
    let leaks = string_list_field(
        object,
        "autoSystemWfpBlockLeak",
        "autoSystemWfpBlockLeak must be a string list",
    )?;
    let expanded = expand_wfp_block_leak(&leaks)?;
    if cfg!(windows) {
        if !expanded.is_empty() && !has_routing {
            return Err(fail(
                "autoSystemWfpBlockLeak needs autoSystemRoutingTable to be set",
            ));
        }
        if !has_dns
            && expanded
                .iter()
                .map(|value| parse_leak(value))
                .collect::<Result<Vec<_>, _>>()?
                .iter()
                .any(Leak::blocks_dns)
        {
            return Err(fail("autoSystemWfpBlockLeak keeping system DNS needs dns"));
        }
    } else if cfg!(any(target_os = "linux", target_os = "freebsd"))
        && auto_dns_to_gateway
        && !has_gateway
    {
        return Err(fail("autoSystemDnsToGateway needs gateway to be set"));
    }
    if !expanded.is_empty() {
        config.set_field_by_name(
            "auto_system_wfp_block_leak",
            Value::List(expanded.iter().cloned().map(Value::String).collect()),
        );
    }
    let guid = string_value(get_ci(object, "guid"), "TUN guid must be a string")?;
    if !guid.is_empty() {
        let guid = guid.to_ascii_lowercase();
        parse_tun_guid(&guid)?;
        config.set_field_by_name("GUID", Value::String(guid));
    }
    Ok(config)
}

#[derive(Clone)]
struct Leak {
    prefix: Option<(IpAddr, u8)>,
    name: String,
    low: u16,
    high: u16,
}

impl Leak {
    fn covers(&self, protocol: &str, port: u16) -> bool {
        match self.name.as_str() {
            "all" => true,
            name if name.is_empty() || name == protocol => {
                self.low == 0 || (self.low <= port && port <= self.high)
            }
            _ => false,
        }
    }
    fn blocks_dns(&self) -> bool {
        self.name == "windnsclient" || self.covers("udp", 53) || self.covers("tcp", 53)
    }
    fn text(&self) -> String {
        let mut text = self.name.clone();
        if self.low != 0 {
            if !text.is_empty() {
                text.push('/');
            }
            text.push_str(&self.low.to_string());
            if self.high != self.low {
                text.push('-');
                text.push_str(&self.high.to_string());
            }
        }
        match self.prefix {
            None => text,
            Some((addr, prefix)) => match addr {
                IpAddr::V4(addr) => format!("{addr}/{prefix}:{text}"),
                IpAddr::V6(addr) => format!("[{addr}/{prefix}]:{text}"),
            },
        }
    }
}

fn mask_prefix(addr: IpAddr, prefix: u8) -> Option<(IpAddr, u8)> {
    match addr {
        IpAddr::V4(addr) if prefix <= 32 => {
            let bits = u32::from_be_bytes(addr.octets());
            let mask = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - prefix)
            };
            Some((IpAddr::V4((bits & mask).into()), prefix))
        }
        IpAddr::V6(addr) if prefix <= 128 => {
            let bits = u128::from_be_bytes(addr.octets());
            let mask = if prefix == 0 {
                0
            } else {
                u128::MAX << (128 - prefix)
            };
            Some((IpAddr::V6((bits & mask).into()), prefix))
        }
        _ => None,
    }
}

fn parse_leak(raw: &str) -> Result<Leak, CliError> {
    let value = raw.to_ascii_lowercase();
    let mut prefix = None;
    let mut rest = &value[..];
    let ipv6 = value.starts_with('[');
    if ipv6 {
        let Some((cidr, tail)) = value[1..].split_once("]:") else {
            return Err(fail("unknown autoSystemWfpBlockLeak value"));
        };
        let (addr, bits) = parse_prefix(cidr).ok_or_else(|| fail("invalid WFP CIDR"))?;
        if !addr.is_ipv6() {
            return Err(fail("invalid WFP CIDR"));
        }
        prefix = Some(mask_prefix(addr, bits).ok_or_else(|| fail("invalid WFP CIDR"))?);
        rest = tail;
    } else if let Some((cidr, tail)) = value.split_once(':') {
        let (addr, bits) = parse_prefix(cidr).ok_or_else(|| fail("invalid WFP CIDR"))?;
        if addr.is_ipv6() {
            return Err(fail("invalid WFP CIDR"));
        }
        prefix = Some(mask_prefix(addr, bits).ok_or_else(|| fail("invalid WFP CIDR"))?);
        rest = tail;
    }
    let (name, ports, has_ports) = match rest.split_once('/') {
        Some((name, ports)) => (name, ports, true),
        None => (rest, rest, false),
    };
    let mut leak = Leak {
        prefix,
        name: String::new(),
        low: 0,
        high: 0,
    };
    let ports = match name {
        "tcp" | "udp" => {
            leak.name = name.to_owned();
            if !has_ports {
                return Ok(leak);
            }
            ports
        }
        "dns" | "windnsclient" | "misconfigtun" | "all" | "allexceptlan" | "icmp" => {
            leak.name = name.to_owned();
            if has_ports {
                return Err(fail("unknown autoSystemWfpBlockLeak value"));
            }
            return Ok(leak);
        }
        _ => {
            if has_ports {
                return Err(fail("unknown autoSystemWfpBlockLeak value"));
            }
            rest
        }
    };
    let (low_text, high_text, is_range) = match ports.split_once('-') {
        Some((low, high)) => (low, high, true),
        None => (ports, ports, false),
    };
    let low = low_text
        .parse::<u16>()
        .map_err(|_| fail("invalid WFP port"))?;
    if low == 0 {
        return Err(fail("invalid WFP port"));
    }
    let high = if is_range {
        let high = high_text
            .parse::<u16>()
            .map_err(|_| fail("invalid WFP port"))?;
        if high < low {
            return Err(fail("invalid WFP port"));
        }
        high
    } else {
        low
    };
    if !leak.name.is_empty() || low != 1 || high != 65535 {
        leak.low = low;
        leak.high = high;
    }
    Ok(leak)
}

fn parse_prefix(text: &str) -> Option<(IpAddr, u8)> {
    let (addr, bits) = text.split_once('/')?;
    let addr: IpAddr = addr.parse().ok()?;
    let bits: u8 = bits.parse().ok()?;
    let max = if addr.is_ipv4() { 32 } else { 128 };
    (bits <= max).then_some((addr, bits))
}

fn expand_wfp_block_leak(values: &[String]) -> Result<Vec<String>, CliError> {
    let mut expanded: Vec<String> = Vec::new();
    let mut add = |leak: Leak| {
        let value = leak.text();
        if !expanded.contains(&value) {
            expanded.push(value);
        }
    };
    for value in values {
        let leak = parse_leak(value)?;
        if leak.name != "dns" {
            add(leak.clone());
        }
        if leak.name == "dns" || leak.name == "allexceptlan" {
            for dns in ["53", "853", "windnsclient"] {
                let mut entry = parse_leak(dns)?;
                entry.prefix = leak.prefix;
                add(entry);
            }
        }
    }
    Ok(expanded)
}

fn parse_tun_guid(guid: &str) -> Result<(), CliError> {
    if guid.len() != 36 || uuid::Uuid::parse_str(guid).is_err() {
        return Err(fail("invalid TUN GUID"));
    }
    Ok(())
}

fn build_socks(object: &Map<String, Json>) -> Result<DynamicMessage, CliError> {
    let auth = match string_object(object, "auth", "auth must be a string")?.as_str() {
        "password" => 1,
        "" | "noauth" => 0,
        _ => return Err(fail("unsupported SOCKS authentication method")),
    };
    let mut socks = msg(
        "xray.proxy.socks.ServerConfig",
        [
            ("auth_type", Value::EnumNumber(auth)),
            (
                "udp_enabled",
                Value::Bool(bool_object(object, "udp", "udp must be a boolean")?),
            ),
        ],
    )?;
    if let Some(value) = object.get("ip").filter(|v| !v.is_null()) {
        let text = value
            .as_str()
            .ok_or_else(|| fail("SOCKS ip must be a string"))?;
        socks.set_field_by_name("address", address(text)?);
    }
    socks.set_field_by_name(
        "user_level",
        Value::U32(u32_object(object, "userLevel", "invalid userLevel")?),
    );
    account_map(accounts(object)?, &mut socks)?;
    Ok(socks)
}

fn build_http_inbound(object: &Map<String, Json>) -> Result<DynamicMessage, CliError> {
    let mut http = msg(
        "xray.proxy.http.ServerConfig",
        [(
            "allow_transparent",
            Value::Bool(bool_object(
                object,
                "allowTransparent",
                "allowTransparent must be a boolean",
            )?),
        )],
    )?;
    http.set_field_by_name(
        "user_level",
        Value::U32(u32_object(object, "userLevel", "invalid userLevel")?),
    );
    account_map(accounts(object)?, &mut http)?;
    Ok(http)
}

fn inbound(input: Inbound) -> Result<Value, CliError> {
    let protocol = match input.protocol.to_ascii_lowercase().as_str() {
        "socks" | "mixed" => "socks",
        "http" => "http",
        "dokodemo-door" | "tunnel" => "dokodemo-door",
        "tun" => "tun",
        _ => return Err(fail("unsupported inbound for protobuf conversion")),
    };
    let settings = if input.settings.is_null() {
        Json::Object(Map::new())
    } else {
        input.settings.clone()
    };
    let object = object(&settings, "inbound settings must be an object")?;
    if matches!(protocol, "socks" | "http") {
        validate_local_auth_keys(&settings)?;
    }
    let follow_redirect = protocol == "dokodemo-door"
        && bool_object(object, "followRedirect", "followRedirect must be a boolean")?;
    let proxy = match protocol {
        "socks" => build_socks(object)?,
        "http" => build_http_inbound(object)?,
        "dokodemo-door" => build_dokodemo(object)?,
        "tun" => build_tun(object)?,
        _ => unreachable!(),
    };
    let mut receiver = msg("xray.app.proxyman.ReceiverConfig", [])?;
    if protocol != "tun" {
        let port_list = match input.port.as_ref() {
            None | Some(Json::Null) => {
                return Err(fail("Listen on AnyIP but no Port(s) set in InboundDetour."))
            }
            Some(value) => {
                let ranges = port_ranges(value, true)?;
                port_list_message(ranges)?
            }
        };
        receiver.set_field_by_name("port_list", Value::Message(port_list));
        if let Some(listen) = input.listen.as_deref().filter(|s| !s.is_empty()) {
            receiver.set_field_by_name("listen", address(listen)?);
        }
    }
    if let Some(sniffing) = input.sniffing.as_ref().filter(|v| !v.is_null()) {
        receiver.set_field_by_name(
            "sniffing_settings",
            Value::Message(sniffing::build(sniffing)?),
        );
    }
    if let Some(stream) = input.stream {
        receiver.set_field_by_name(
            "stream_settings",
            Value::Message(stream::build(stream, None)?),
        );
    }
    if follow_redirect {
        receiver.set_field_by_name("receive_original_destination", Value::Bool(true));
    }
    Ok(Value::Message(msg(
        "xray.core.InboundHandlerConfig",
        [
            ("tag", Value::String(input.tag)),
            ("receiver_settings", pack(receiver)?),
            ("proxy_settings", pack(proxy)?),
        ],
    )?))
}

fn outbound(
    input: Outbound,
    model: Option<&xray_config::OutboundConfig>,
) -> Result<Value, CliError> {
    let freedom_protocol = matches!(input.protocol.as_str(), "freedom" | "direct");
    let target_strategy = freedom::sender_domain_strategy(&Json::Null, &input.target_strategy)?;
    let freedom_strategy = if freedom_protocol {
        freedom::sender_domain_strategy(&input.settings, &input.target_strategy)?
    } else {
        0
    };
    let proxy_protocol = if freedom_protocol {
        freedom::proxy_protocol(&input.settings)?
    } else {
        None
    };
    let mut proxy = clients::build(&input.protocol, input.settings.clone())?;
    let stream = if let Some(mut stream) = input.stream {
        if freedom_protocol {
            if freedom_strategy != 0 {
                stream.force_socket_domain(freedom::domain_strategy_name(freedom_strategy)?)?;
            }
            stream.set_freedom_proxy_protocol(proxy_protocol);
        }
        if input.protocol == "vless"
            && model.is_some_and(|o| {
                matches!(o.stream.transport, xray_config::StreamTransport::Xdrive(_))
            })
            && !proxy.has_field_by_name("multiplex")
        {
            // validateXDrive inserts this after normal multiplex defaults.
            proxy.set_field_by_name(
                "multiplex",
                Value::Message(stream::from_json(
                    "xray.proxy.vless.Multiplex",
                    json!({"maxInnerConns":128}),
                )?),
            );
        }
        Some(stream::build(
            stream,
            model.map(|outbound| &outbound.stream),
        )?)
    } else if freedom_protocol && (freedom_strategy != 0 || proxy_protocol.is_some()) {
        let mut config = msg("xray.transport.internet.StreamConfig", [])?;
        if freedom_strategy != 0 {
            let socket = msg(
                "xray.transport.internet.SocketConfig",
                [(
                    "domain_strategy",
                    Value::EnumNumber(freedom_strategy as i32),
                )],
            )?;
            config.set_field_by_name("socket_settings", Value::Message(socket));
        }
        if let Some(version) = proxy_protocol {
            let mask = msg(
                "xray.transport.internet.finalmask.proxyprotocol.Config",
                [("version", Value::U32(version))],
            )?;
            config.set_field_by_name("tcpmasks", Value::List(vec![pack(mask)?]));
        }
        Some(config)
    } else {
        let _ = target_strategy;
        None
    };
    let mut sender = msg("xray.app.proxyman.SenderConfig", [])?;
    if let Some(stream) = stream {
        sender.set_field_by_name("stream_settings", Value::Message(stream));
    }
    Ok(Value::Message(msg(
        "xray.core.OutboundHandlerConfig",
        [
            ("tag", Value::String(input.tag)),
            ("sender_settings", pack(sender)?),
            ("proxy_settings", pack(proxy)?),
        ],
    )?))
}

fn references_geodata(value: &Json) -> bool {
    fn selector(s: &str) -> bool {
        matches!(
            s.trim_start_matches('!').split_once(':'),
            Some((
                "geoip" | "geosite" | "ext" | "ext-site" | "ext-domain" | "ext-ip",
                _
            ))
        )
    }
    match value {
        Json::String(s) => selector(s),
        Json::Array(items) => items.iter().any(references_geodata),
        Json::Object(map) => map
            .iter()
            .any(|(key, v)| selector(key) || references_geodata(v)),
        _ => false,
    }
}

pub fn encode(value: Json) -> Result<DynamicMessage, CliError> {
    // Match Xray's asset checks on conversion. Binary startup resolves
    // references later using the binary config's own search directories.
    let check_assets = references_geodata(&value["routing"]) || references_geodata(&value["dns"]);
    build_config(value, check_assets)
}

fn build_config(value: Json, check_assets: bool) -> Result<DynamicMessage, CliError> {
    // Retain the core's transport, public endpoint and extended protocol
    // validation when building credentials. Pure freedom configs without
    // extra settings stay on the translation-only path, as before, so
    // runtime-only conflicts remain loadable as Go binary configs.
    let parsed = if check_assets
        || value["outbounds"].as_array().is_some_and(|outs| {
            outs.iter().any(|outbound| {
                outbound["protocol"] != "freedom"
                    || outbound.get("streamSettings").is_some()
                    || outbound
                        .get("settings")
                        .and_then(Json::as_object)
                        .is_some_and(|settings| !settings.is_empty())
            })
        }) {
        Some(
            xray_config::parse_xray_json(&dns::validation_text(&value, false)?)
                .map_err(|e| CliError::ConfigParse(crate::format_diagnostics(&e.diagnostics)))?,
        )
    } else {
        None
    };
    let config: Config = serde_json::from_value(value)
        .map_err(|e| CliError::Tool(format!("unsupported protobuf config: {e}")))?;
    let mut apps = vec![
        pack(apps::log(config.log)?)?,
        pack(msg("xray.app.dispatcher.Config", [])?)?,
        pack(msg("xray.app.proxyman.OutboundConfig", [])?)?,
    ];
    if let Some(api) = config.api {
        apps.push(pack(apps::api(api)?)?);
    }
    if config.stats.is_some() {
        apps.push(pack(msg("xray.app.stats.Config", [])?)?);
    }
    if let Some(routing) = config.routing {
        apps.push(pack(routing::build(routing)?)?);
    }
    if let Some(dns) = config.dns {
        apps.push(pack(dns::build(dns)?)?);
    }
    if let Some(policy) = config.policy {
        apps.push(pack(apps::policy(policy)?)?);
    }
    if let Some(obs) = config.observatory {
        apps.push(pack(routing::observatory(obs)?)?);
    }
    if let Some(obs) = config.burst_observatory {
        apps.push(pack(routing::burst(obs)?)?);
    }
    apps.push(pack(msg("xray.app.proxyman.InboundConfig", [])?)?);
    let inbounds = config
        .inbounds
        .into_iter()
        .map(inbound)
        .collect::<Result<Vec<_>, _>>()?;
    let parsed_outbounds = parsed
        .as_ref()
        .map(|config| config.config.outbounds.as_slice());
    let outbounds = config
        .outbounds
        .into_iter()
        .enumerate()
        .map(|(index, item)| {
            outbound(
                item,
                parsed_outbounds.and_then(|outbounds| outbounds.get(index)),
            )
        })
        .collect::<Result<Vec<_>, _>>()?;
    msg(
        "xray.core.Config",
        [
            ("inbound", Value::List(inbounds)),
            ("outbound", Value::List(outbounds)),
            ("app", Value::List(apps)),
        ],
    )
}

fn restore_accounts(proxy: &Json, settings: &mut Map<String, Json>) -> Result<(), CliError> {
    if let Some(accounts) = proxy.get("accounts").and_then(Json::as_object) {
        if !accounts.is_empty() {
            settings.insert(
                "accounts".into(),
                Json::Array(
                    accounts
                        .iter()
                        .map(|(user, pass)| json!({"user": user, "pass": pass}))
                        .collect(),
                ),
            );
        }
    }
    Ok(())
}

pub(super) fn restore_inbound(handler: &Json) -> Result<Json, CliError> {
    let proxy = &handler["proxySettings"];
    let receiver = &handler["receiverSettings"];
    let protocol = match proxy["_TypedMessage_"].as_str() {
        Some("xray.proxy.socks.ServerConfig") => "socks",
        Some("xray.proxy.http.ServerConfig") => "http",
        Some("xray.proxy.dokodemo.Config") => "dokodemo-door",
        Some("xray.proxy.tun.Config") => "tun",
        _ => return Err(fail("unsupported protobuf inbound")),
    };
    let mut item = json!({"protocol": protocol});
    if let Some(tag) = handler.get("tag") {
        item["tag"] = tag.clone();
    }
    if protocol != "tun" {
        if let Some(port) = receiver.get("portList") {
            item["port"] = if port.as_str() == Some("") {
                json!(0)
            } else {
                port.clone()
            };
        }
        if let Some(listen) = receiver.get("listen").and_then(Json::as_str) {
            item["listen"] = json!(listen.trim_matches(['[', ']']));
        }
    }
    if let Some(sniffing) = receiver.get("sniffingSettings") {
        item["sniffing"] = sniffing::restore(sniffing)?;
    }
    if let Some(stream) = receiver.get("streamSettings") {
        item["streamSettings"] = stream::restore(stream)?;
    }
    let mut settings = Map::new();
    match protocol {
        "socks" => {
            if proxy.get("udpEnabled").and_then(Json::as_bool) == Some(true) {
                settings.insert("udp".into(), json!(true));
            }
            match proxy.get("authType").and_then(Json::as_str) {
                None | Some("NO_AUTH") => {}
                Some("PASSWORD") => {
                    settings.insert("auth".into(), json!("password"));
                }
                Some(_) => return Err(fail("unknown SOCKS authentication method")),
            }
            if let Some(ip) = proxy.get("address").and_then(Json::as_str) {
                settings.insert("ip".into(), json!(ip.trim_matches(['[', ']'])));
            }
            if let Some(level) = proxy.get("userLevel").and_then(Json::as_u64) {
                if level != 0 {
                    settings.insert("userLevel".into(), json!(level));
                }
            }
            restore_accounts(proxy, &mut settings)?;
        }
        "http" => {
            if proxy.get("allowTransparent").and_then(Json::as_bool) == Some(true) {
                settings.insert("allowTransparent".into(), json!(true));
            }
            if let Some(level) = proxy.get("userLevel").and_then(Json::as_u64) {
                if level != 0 {
                    settings.insert("userLevel".into(), json!(level));
                }
            }
            restore_accounts(proxy, &mut settings)?;
        }
        "dokodemo-door" => {
            if let Some(networks) = proxy.get("allowedNetworks").and_then(Json::as_array) {
                let mut names = Vec::new();
                for network in networks {
                    let name = match network.as_str() {
                        Some("TCP") => "tcp",
                        Some("UDP") => "udp",
                        Some("UNIX") => "unix",
                        Some("Unknown") => "unknown",
                        _ => return Err(fail("unknown dokodemo network")),
                    };
                    names.push(name);
                }
                if !names.is_empty() {
                    settings.insert("network".into(), json!(names.join(",")));
                }
            }
            if let Some(address) = proxy.get("rewriteAddress").and_then(Json::as_str) {
                settings.insert("address".into(), json!(address.trim_matches(['[', ']'])));
            }
            if let Some(port) = proxy.get("rewritePort").and_then(Json::as_u64) {
                if port != 0 {
                    settings.insert("port".into(), json!(port));
                }
            }
            if let Some(map) = proxy.get("portMap").and_then(Json::as_object) {
                if !map.is_empty() {
                    settings.insert("portMap".into(), Json::Object(map.clone()));
                }
            }
            if proxy.get("followRedirect").and_then(Json::as_bool) == Some(true) {
                settings.insert("followRedirect".into(), json!(true));
            }
            if let Some(level) = proxy.get("userLevel").and_then(Json::as_u64) {
                if level != 0 {
                    settings.insert("userLevel".into(), json!(level));
                }
            }
        }
        "tun" => {
            for (source, target) in [
                ("name", "name"),
                ("desc", "desc"),
                ("GUID", "guid"),
                ("MTU", "mtu"),
                ("gateway", "gateway"),
                ("DNS", "dns"),
                ("userLevel", "userLevel"),
                ("autoSystemRoutingTable", "autoSystemRoutingTable"),
                ("autoOutboundsInterface", "autoOutboundsInterface"),
                ("autoSystemDnsToGateway", "autoSystemDnsToGateway"),
                ("autoSystemWfpBlockLeak", "autoSystemWfpBlockLeak"),
            ] {
                if let Some(value) = proxy.get(source) {
                    settings.insert(target.into(), value.clone());
                }
            }
            if settings
                .get("autoSystemRoutingTable")
                .and_then(Json::as_array)
                .is_some_and(|routes| !routes.is_empty())
                && !settings.contains_key("autoOutboundsInterface")
            {
                // Go only leaves the proto field empty while routing is set
                // when the input explicitly held an empty string.
                settings.insert("autoOutboundsInterface".into(), json!(""));
            }
        }
        _ => unreachable!(),
    }
    if !settings.is_empty() {
        item["settings"] = Json::Object(settings);
    }
    Ok(item)
}

pub(super) fn restore_outbound(handler: &Json) -> Result<Json, CliError> {
    let mut item = clients::restore(&handler["proxySettings"])?;
    if let Some(tag) = handler.get("tag") {
        item["tag"] = tag.clone();
    }
    if let Some(stream) = handler["senderSettings"]
        .get("streamSettings")
        .filter(|value| value.is_object())
    {
        let mut remaining = stream.as_object().unwrap().clone();
        // A legacy Freedom proxyProtocol without explicit streamSettings
        // has no protocolName. Preserve that distinction when rebuilding.
        if item["protocol"] == "freedom" && !remaining.contains_key("protocolName") {
            if let Some(masks) = remaining.remove("tcpmasks") {
                let mask = &masks[0];
                if masks.as_array().map(Vec::len) != Some(1)
                    || mask["_TypedMessage_"]
                        != "xray.transport.internet.finalmask.proxyprotocol.Config"
                    || !matches!(mask["version"].as_u64(), Some(1 | 2))
                {
                    return Err(fail("invalid legacy Freedom mask"));
                }
                item["settings"]["proxyProtocol"] = mask["version"].clone();
            }
        }
        if !remaining.is_empty() {
            let socket_only = remaining.len() == 1
                && remaining
                    .get("socketSettings")
                    .and_then(Json::as_object)
                    .is_some_and(|object| {
                        object.len() == 1 && object.contains_key("domainStrategy")
                    });
            if socket_only {
                if item["protocol"] != "freedom" {
                    return Err(fail("unsupported protobuf socket settings"));
                }
                let strategy = remaining["socketSettings"]["domainStrategy"]
                    .as_str()
                    .ok_or_else(|| fail("invalid socket domain strategy"))?;
                let proxy_strategy = handler["proxySettings"]["domainStrategy"].as_str();
                if proxy_strategy != Some(strategy) {
                    item["targetStrategy"] = json!(freedom::restore_domain_strategy(strategy)?);
                }
            } else {
                let mut restored = stream::restore(&Json::Object(remaining))?;
                if item["protocol"] == "wireguard" {
                    if let Some(object) = restored.as_object_mut() {
                        if matches!(
                            object.get("network").and_then(Json::as_str),
                            Some("raw" | "tcp")
                        ) {
                            object.remove("network");
                        }
                    }
                }
                if restored["network"] == "xdrive"
                    && item["settings"]["multiplex"] == json!({"maxInnerConns":128})
                {
                    item["settings"]
                        .as_object_mut()
                        .unwrap()
                        .remove("multiplex");
                }
                item["streamSettings"] = restored;
            }
        }
    }
    Ok(item)
}

pub fn runtime_json(bytes: &[u8]) -> Result<String, CliError> {
    let original = decode("xray.core.Config", bytes)?;
    let debug = render(&original, true, 0)?;
    let mut ins = Vec::new();
    let mut outs = Vec::new();
    for handler in debug["inbound"].as_array().into_iter().flatten() {
        ins.push(restore_inbound(handler)?);
    }
    for handler in debug["outbound"].as_array().into_iter().flatten() {
        outs.push(restore_outbound(handler)?);
    }
    let mut value = json!({"inbounds":ins,"outbounds":outs});
    for app in debug["app"].as_array().into_iter().flatten() {
        apps::restore(app, &mut value)?;
    }
    if unpack(build_config(value.clone(), false)?)? != unpack(original)? {
        return Err(fail(
            "unsupported protobuf settings: refusing lossy conversion",
        ));
    }
    crate::merge::config_text(&value)
}

// Compare envelopes and decoded payloads separately. Map iteration order can
// change inside TypedMessage.value even when all entries are identical.
pub(super) fn unpack(
    mut config: DynamicMessage,
) -> Result<(Vec<u8>, Vec<DynamicMessage>), CliError> {
    fn visit(
        message: &mut DynamicMessage,
        payloads: &mut Vec<DynamicMessage>,
        depth: usize,
    ) -> Result<(), CliError> {
        if depth >= 48 {
            return Err(fail("nested protobuf depth exceeded"));
        }
        if message.descriptor().full_name() == "xray.common.serial.TypedMessage" {
            let name = message.get_field_by_number(1).unwrap();
            let bytes = message.get_field_by_number(2).unwrap();
            let mut decoded = decode(name.as_str().unwrap(), bytes.as_bytes().unwrap())?;
            visit(&mut decoded, payloads, depth + 1)?;
            // Xray emits the hosts map in arbitrary order. Preserve IP order within each entry.
            if decoded.descriptor().full_name() == "xray.app.dns.Config" {
                if let Some(Value::List(hosts)) = decoded.get_field_by_name_mut("static_hosts") {
                    hosts.sort_by_cached_key(|host| host.as_message().unwrap().encode_to_vec());
                }
            }
            if decoded.descriptor().full_name() == "xray.proxy.http.ClientConfig" {
                if let Some(Value::List(headers)) = decoded.get_field_by_name_mut("header") {
                    headers
                        .sort_by_cached_key(|header| header.as_message().unwrap().encode_to_vec());
                }
            }
            payloads.push(decoded);
            message.clear_field_by_number(2);
        } else {
            for (_, v) in message.fields_mut() {
                match v {
                    Value::Message(m) => visit(m, payloads, depth + 1)?,
                    Value::List(items) => {
                        for item in items {
                            if let Value::Message(m) = item {
                                visit(m, payloads, depth + 1)?;
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        Ok(())
    }
    let mut payloads = Vec::new();
    visit(&mut config, &mut payloads, 0)?;
    Ok((config.encode_to_vec(), payloads))
}

pub(super) fn encode_routing(input: Json) -> Result<DynamicMessage, CliError> {
    routing::build(
        serde_json::from_value(input).map_err(|_| fail("unsupported routing configuration"))?,
    )
}
pub(super) fn restore_routing(input: &Json) -> Result<Json, CliError> {
    routing::restore(input)
}
pub(super) fn handler(
    input: Json,
    model: Option<&xray_config::OutboundConfig>,
) -> Result<DynamicMessage, CliError> {
    let v = if model.is_some() {
        outbound(
            serde_json::from_value(input)
                .map_err(|_| fail("unsupported outbound configuration"))?,
            model,
        )?
    } else {
        inbound(
            serde_json::from_value(input).map_err(|_| fail("unsupported inbound configuration"))?,
        )?
    };
    match v {
        Value::Message(m) => Ok(m),
        _ => Err(fail("invalid handler")),
    }
}

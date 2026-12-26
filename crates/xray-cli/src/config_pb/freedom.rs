//! Xray `proxy/freedom` configuration translation, matching
//! `infra/conf/freedom.go` at the pinned reference.
use super::routing;
use super::{address, fail, msg, CliError, DynamicMessage, Json, Value};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use serde_json::{json, Map};
use std::net::IpAddr;

fn object(value: &Json) -> Result<&Map<String, Json>, CliError> {
    value
        .as_object()
        .ok_or_else(|| fail("freedom settings must be an object"))
}

fn string_field(object: &Map<String, Json>, key: &str) -> Result<Option<String>, CliError> {
    match object.get(key) {
        None => Ok(None),
        Some(Json::Null) => Ok(Some(String::new())),
        Some(Json::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(fail("freedom string field has a non-string value")),
    }
}

fn nonnegative_u32(value: &Json) -> Result<u32, CliError> {
    if value.is_null() {
        return Ok(0);
    }
    value
        .as_u64()
        .and_then(|n| u32::try_from(n).ok())
        .ok_or_else(|| fail("freedom integer field is out of range"))
}

fn domain_strategy_number(input: &str) -> Result<u32, CliError> {
    match input.to_ascii_lowercase().as_str() {
        "" | "asis" => Ok(0),
        "useip" => Ok(1),
        "useipv4" => Ok(2),
        "useipv6" => Ok(3),
        "useipv4v6" => Ok(4),
        "useipv6v4" => Ok(5),
        "forceip" => Ok(6),
        "forceipv4" => Ok(7),
        "forceipv6" => Ok(8),
        "forceipv4v6" => Ok(9),
        "forceipv6v4" => Ok(10),
        _ => Err(fail("unsupported freedom domain strategy")),
    }
}

pub(super) fn domain_strategy_name(value: u32) -> Result<&'static str, CliError> {
    match value {
        0 => Ok("AsIs"),
        1 => Ok("UseIP"),
        2 => Ok("UseIPv4"),
        3 => Ok("UseIPv6"),
        4 => Ok("UseIPv4v6"),
        5 => Ok("UseIPv6v4"),
        6 => Ok("ForceIP"),
        7 => Ok("ForceIPv4"),
        8 => Ok("ForceIPv6"),
        9 => Ok("ForceIPv4v6"),
        10 => Ok("ForceIPv6v4"),
        _ => Err(fail("unknown freedom domain strategy")),
    }
}

pub(super) fn restore_domain_strategy(name: &str) -> Result<&'static str, CliError> {
    match name {
        "AS_IS" => Ok("AsIs"),
        "USE_IP" => Ok("UseIP"),
        "USE_IP4" => Ok("UseIPv4"),
        "USE_IP6" => Ok("UseIPv6"),
        "USE_IP46" => Ok("UseIPv4v6"),
        "USE_IP64" => Ok("UseIPv6v4"),
        "FORCE_IP" => Ok("ForceIP"),
        "FORCE_IP4" => Ok("ForceIPv4"),
        "FORCE_IP6" => Ok("ForceIPv6"),
        "FORCE_IP46" => Ok("ForceIPv4v6"),
        "FORCE_IP64" => Ok("ForceIPv6v4"),
        _ => Err(fail("unknown freedom domain strategy enum")),
    }
}

fn settings_domain_strategy_number(settings: &Json) -> Result<u32, CliError> {
    let Json::Object(object) = settings else {
        if settings.is_null() {
            return Ok(0);
        }
        return Err(fail("freedom settings must be an object"));
    };
    let target = string_field(object, "targetStrategy")?.unwrap_or_default();
    if !target.is_empty() {
        return domain_strategy_number(&target);
    }
    let domain = string_field(object, "domainStrategy")?.unwrap_or_default();
    if !domain.is_empty() {
        return domain_strategy_number(&domain);
    }
    Ok(0)
}

/// The strategy Xray copies into `senderSettings.streamSettings.socketSettings`.
pub(super) fn sender_domain_strategy(
    settings: &Json,
    outbound_target_strategy: &str,
) -> Result<u32, CliError> {
    let outbound = domain_strategy_number(outbound_target_strategy)?;
    if outbound != 0 {
        return Ok(outbound);
    }
    settings_domain_strategy_number(settings)
}

fn json_int(value: &Json) -> Result<i32, CliError> {
    let n = value.as_i64().ok_or_else(|| fail("expected an integer"))?;
    i32::try_from(n).map_err(|_| fail("integer out of range"))
}

fn parse_range_string(text: &str) -> Result<(i64, i64), CliError> {
    if let Ok(number) = text.parse::<i64>() {
        return Ok((number, number));
    }
    if text.is_empty() {
        return Ok((0, 0));
    }
    let (left, right) = if let Some(rest) = text.strip_prefix('-') {
        let mut dash = None;
        let bytes = rest.as_bytes();
        let mut index = 1;
        while index < bytes.len() {
            if bytes[index] == b'-' {
                dash = Some(index + 1);
                break;
            }
            index += 1;
        }
        let Some(index) = dash else {
            return Err(fail("invalid range string"));
        };
        (&text[..index], &text[index + 1..])
    } else {
        let Some((left, right)) = text.split_once('-') else {
            return Err(fail("invalid range string"));
        };
        (left, right)
    };
    let left = left
        .parse::<i64>()
        .map_err(|_| fail("invalid range string"))?;
    let right = right
        .parse::<i64>()
        .map_err(|_| fail("invalid range string"))?;
    Ok((left, right))
}

/// Go's `Int32Range`: a number or a range string, ordered into min/max.
fn int32_range(value: &Json) -> Result<Option<(i32, i32)>, CliError> {
    if value.is_null() {
        return Ok(None);
    }
    let (left, right) = match value {
        Json::Number(_) => {
            let number = json_int(value)?;
            (number, number)
        }
        Json::String(text) => {
            let (left, right) = parse_range_string(text)?;
            (
                i32::try_from(left).map_err(|_| fail("range out of range"))?,
                i32::try_from(right).map_err(|_| fail("range out of range"))?,
            )
        }
        _ => return Err(fail("expected an integer or range string")),
    };
    Ok(Some((left.min(right), left.max(right))))
}

fn format_range(min: i64, max: i64) -> Json {
    if min == max {
        json!(min)
    } else {
        json!(format!("{min}-{max}"))
    }
}

fn build_fragment(value: &Json) -> Result<DynamicMessage, CliError> {
    let object = value
        .as_object()
        .ok_or_else(|| fail("freedom fragment must be an object"))?;
    let packets = string_field(object, "packets")?.unwrap_or_default();
    let (packets_from, packets_to) = if packets.eq_ignore_ascii_case("tlshello") {
        (0, 1)
    } else if packets.is_empty() {
        (0, 0)
    } else {
        let (from, to) = parse_range_string(&packets)?;
        if from == 0 {
            return Err(fail("PacketsFrom can't be 0"));
        }
        if from < 0 || to < 0 {
            return Err(fail("fragment packets must be nonnegative"));
        }
        (from as u64, to as u64)
    };
    let length = object
        .get("length")
        .ok_or_else(|| fail("Length can't be empty"))?;
    let Some((length_min, length_max)) = int32_range(length)? else {
        return Err(fail("Length can't be empty"));
    };
    if length_min <= 0 {
        return Err(fail("LengthMin can't be 0"));
    }
    let interval = object
        .get("interval")
        .ok_or_else(|| fail("Interval can't be empty"))?;
    let Some((interval_min, interval_max)) = int32_range(interval)? else {
        return Err(fail("Interval can't be empty"));
    };
    let max_split = match object.get("maxSplit") {
        Some(value) => int32_range(value)?.unwrap_or((0, 0)),
        None => (0, 0),
    };
    if length_min < 0
        || length_max < 0
        || interval_min < 0
        || interval_max < 0
        || max_split.0 < 0
        || max_split.1 < 0
    {
        return Err(fail("freedom fragment ranges must be nonnegative"));
    }
    msg(
        "xray.proxy.freedom.Fragment",
        [
            ("packets_from", Value::U64(packets_from)),
            ("packets_to", Value::U64(packets_to)),
            ("length_min", Value::U64(length_min as u64)),
            ("length_max", Value::U64(length_max as u64)),
            ("interval_min", Value::U64(interval_min as u64)),
            ("interval_max", Value::U64(interval_max as u64)),
            ("max_split_min", Value::U64(max_split.0 as u64)),
            ("max_split_max", Value::U64(max_split.1 as u64)),
        ],
    )
}

type NoisePacket = (Option<(u64, u64)>, Vec<u8>);

fn decode_noise_packet(kind: &str, packet: &str) -> Result<NoisePacket, CliError> {
    match kind {
        "rand" => {
            let (first, second) = parse_range_string(packet)?;
            if first <= 0 || second < 0 {
                return Err(fail("rand lengthMin or lengthMax cannot be 0"));
            }
            Ok((Some((first as u64, second as u64)), Vec::new()))
        }
        "str" => Ok((None, packet.as_bytes().to_vec())),
        "hex" => {
            if !packet.len().is_multiple_of(2) {
                return Err(fail("Invalid hex string"));
            }
            let mut bytes = Vec::with_capacity(packet.len() / 2);
            for pair in packet.as_bytes().chunks_exact(2) {
                let high = (pair[0] as char)
                    .to_digit(16)
                    .ok_or_else(|| fail("Invalid hex string"))?;
                let low = (pair[1] as char)
                    .to_digit(16)
                    .ok_or_else(|| fail("Invalid hex string"))?;
                bytes.push((high * 16 + low) as u8);
            }
            Ok((None, bytes))
        }
        "base64" => {
            let cleaned: String = packet
                .chars()
                .filter(|c| !matches!(c, '=' | '\r' | '\n'))
                .map(|c| match c {
                    '+' => '-',
                    '/' => '_',
                    other => other,
                })
                .collect();
            let bytes = URL_SAFE_NO_PAD
                .decode(cleaned)
                .map_err(|_| fail("Invalid base64 string"))?;
            Ok((None, bytes))
        }
        _ => Err(fail(
            "Invalid packet, only rand/str/hex/base64 are supported",
        )),
    }
}

fn build_noises(value: &Json) -> Result<Vec<Value>, CliError> {
    let items = value
        .as_array()
        .ok_or_else(|| fail("freedom noises must be an array"))?;
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let object = object(item)?;
        let kind = string_field(object, "type")?.unwrap_or_default();
        let packet = string_field(object, "packet")?.unwrap_or_default();
        let packet = packet.trim();
        let (lengths, bytes) = decode_noise_packet(&kind, packet)?;
        let delay = match object.get("delay") {
            Some(value) => int32_range(value)?
                .map(|(a, b)| (a.max(0) as u64, b.max(0) as u64))
                .unwrap_or((0, 0)),
            None => (0, 0),
        };
        let apply = string_field(object, "applyTo")?.unwrap_or_default();
        let apply_to = match apply.to_ascii_lowercase().as_str() {
            "" | "ip" | "all" => "ip",
            "ipv4" => "ipv4",
            "ipv6" => "ipv6",
            _ => return Err(fail("Invalid applyTo, only ip/ipv4/ipv6 are supported")),
        };
        let mut message = msg("xray.proxy.freedom.Noise", [])?;
        if let Some((min, max)) = lengths {
            message.set_field_by_name("length_min", Value::U64(min));
            message.set_field_by_name("length_max", Value::U64(max));
        }
        if !bytes.is_empty() || lengths.is_none() {
            message.set_field_by_name("packet", Value::Bytes(bytes.into()));
        }
        if delay != (0, 0) {
            message.set_field_by_name("delay_min", Value::U64(delay.0));
            message.set_field_by_name("delay_max", Value::U64(delay.1));
        }
        message.set_field_by_name("apply_to", Value::String(apply_to.into()));
        out.push(Value::Message(message));
    }
    Ok(out)
}

fn parse_network_list(value: &Json) -> Result<Vec<i32>, CliError> {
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
        Json::Null => return Ok(Vec::new()),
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

fn parse_port_list(value: &Json) -> Result<DynamicMessage, CliError> {
    let mut ranges = Vec::new();
    match value {
        Json::Number(_) => {
            let number = value
                .as_u64()
                .and_then(|n| u32::try_from(n).ok())
                .ok_or_else(|| fail("invalid port"))?;
            if number > 65535 {
                return Err(fail("invalid port"));
            }
            if number != 0 {
                ranges.push(range_message(number as u16, number as u16)?);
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
                ranges.push(range_message(from, to)?);
            }
        }
        _ => return Err(fail("invalid port list")),
    }
    msg("xray.common.net.PortList", [("range", Value::List(ranges))])
}

fn range_message(from: u16, to: u16) -> Result<Value, CliError> {
    Ok(Value::Message(msg(
        "xray.common.net.PortRange",
        [
            ("From", Value::U32(from.into())),
            ("To", Value::U32(to.into())),
        ],
    )?))
}

fn string_list(value: &Json) -> Result<Vec<String>, CliError> {
    match value {
        Json::String(text) => Ok(text.split(',').map(str::to_owned).collect()),
        Json::Array(items) => items
            .iter()
            .map(|item| {
                item.as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| fail("string list must contain strings"))
            })
            .collect(),
        Json::Null => Ok(Vec::new()),
        _ => Err(fail("invalid string list")),
    }
}

fn build_reply(value: &Json) -> Result<DynamicMessage, CliError> {
    let object = value
        .as_object()
        .ok_or_else(|| fail("firewall reply must be an object"))?;
    let kind = string_field(object, "type")?
        .unwrap_or_default()
        .to_ascii_lowercase();
    match kind.as_str() {
        "" | "none" => msg(
            "xray.proxy.freedom.Reply",
            [("type", Value::String("none".into()))],
        ),
        "http" => msg(
            "xray.proxy.freedom.Reply",
            [("type", Value::String("http".into()))],
        ),
        "custom" => {
            let encoded = string_field(object, "customResponseData")?.unwrap_or_default();
            let bytes = STANDARD
                .decode(encoded)
                .map_err(|_| fail("failed to decode custom reply data"))?;
            msg(
                "xray.proxy.freedom.Reply",
                [
                    ("type", Value::String("custom".into())),
                    ("custom_response_data", Value::Bytes(bytes.into())),
                ],
            )
        }
        other => Err(fail(&format!("unknown firewall reply: {other}"))),
    }
}

fn build_rule(value: &Json) -> Result<DynamicMessage, CliError> {
    let object = value
        .as_object()
        .ok_or_else(|| fail("firewall rule must be an object"))?;
    let action = string_field(object, "action")?.unwrap_or_default();
    let block = match action.to_ascii_lowercase().as_str() {
        "allow" => false,
        "block" => true,
        other => return Err(fail(&format!("unknown action: {other}"))),
    };
    let mut rule = msg("xray.proxy.freedom.FirewallConfig", [])?;
    if block {
        rule.set_field_by_name("action", Value::EnumNumber(1));
    }
    if let Some(value) = object.get("network").filter(|v| !v.is_null()) {
        let networks = parse_network_list(value)?;
        if !networks.is_empty() {
            rule.set_field_by_name(
                "networks",
                Value::List(networks.into_iter().map(Value::EnumNumber).collect()),
            );
        }
    }
    if let Some(value) = object.get("port").filter(|v| !v.is_null()) {
        rule.set_field_by_name("port_list", Value::Message(parse_port_list(value)?));
    }
    if let Some(value) = object.get("ip").filter(|v| !v.is_null()) {
        let entries = string_list(value)?;
        let mut rules = Vec::with_capacity(entries.len());
        for entry in entries {
            rules.push(routing::cidr(entry)?);
        }
        if !rules.is_empty() {
            rule.set_field_by_name("ip", Value::List(rules));
        }
    }

    let delay = match object.get("blockDelay") {
        Some(value) if !value.is_null() => int32_range(value)?,
        _ => match object.get("delay") {
            Some(value) => int32_range(value)?,
            None => None,
        },
    };
    let log_level_raw = string_field(object, "logLevel")?.unwrap_or_default();
    let reply_value = object.get("reply").filter(|v| !v.is_null());

    if !block {
        if delay.is_some() || !log_level_raw.is_empty() || reply_value.is_some() {
            return Err(fail(
                "delay, logLevel and reply are only supported for firewall action block",
            ));
        }
        return Ok(rule);
    }

    if let Some((min, max)) = delay {
        if min < 0 || max < 0 {
            return Err(fail("firewall delay must be nonnegative"));
        }
        rule.set_field_by_name(
            "delay",
            Value::Message(msg(
                "xray.proxy.freedom.Range",
                [
                    ("min", Value::U64(min as u64)),
                    ("max", Value::U64(max as u64)),
                ],
            )?),
        );
    }
    let level = match log_level_raw.to_ascii_lowercase().as_str() {
        "" | "info" => 3,
        "none" => 0,
        "debug" => 4,
        "warning" => 2,
        "error" => 1,
        _ => return Err(fail("unknown firewall.logLevel")),
    };
    rule.set_field_by_name("log_level", Value::EnumNumber(level));
    if let Some(value) = reply_value {
        rule.set_field_by_name("reply", Value::Message(build_reply(value)?));
    }
    Ok(rule)
}

pub(super) fn build(settings: &Json) -> Result<DynamicMessage, CliError> {
    if !settings.is_null() && !settings.is_object() {
        return Err(fail("freedom settings must be an object"));
    }
    let empty = Map::new();
    let object = if settings.is_null() {
        &empty
    } else {
        object(settings)?
    };
    let mut config = msg("xray.proxy.freedom.Config", [])?;
    let strategy = settings_domain_strategy_number(settings)?;
    if strategy != 0 {
        config.set_field_by_name("domain_strategy", Value::EnumNumber(strategy as i32));
    }

    if let Some(raw) = object.get("redirect").filter(|v| !v.is_null()) {
        let text = raw
            .as_str()
            .ok_or_else(|| fail("redirect must be a string"))?;
        if !text.is_empty() {
            let (host, port) = split_host_port(text)?;
            let port = port
                .parse::<u16>()
                .map_err(|_| fail("invalid redirect port"))?;
            let mut server = msg(
                "xray.common.protocol.ServerEndpoint",
                [("port", Value::U32(port.into()))],
            )?;
            if !host.is_empty() {
                server.set_field_by_name("address", address(&host)?);
            }
            let destination = msg(
                "xray.proxy.freedom.DestinationOverride",
                [("server", Value::Message(server))],
            )?;
            config.set_field_by_name("destination_override", Value::Message(destination));
        }
    }
    if let Some(value) = object.get("userLevel") {
        let level = nonnegative_u32(value)?;
        config.set_field_by_name("user_level", Value::U32(level));
    }
    if let Some(value) = object.get("fragment").filter(|v| !v.is_null()) {
        config.set_field_by_name("fragment", Value::Message(build_fragment(value)?));
    }
    if object.get("noise").is_some_and(|v| !v.is_null()) {
        return Err(fail("freedom noise was removed; use noises"));
    }
    if let Some(value) = object.get("noises").filter(|v| !v.is_null()) {
        let noises = build_noises(value)?;
        if !noises.is_empty() {
            config.set_field_by_name("noises", Value::List(noises));
        }
    }

    let firewall = match object.get("firewall") {
        Some(value) if !value.is_null() => Some(value),
        _ => match object.get("finalRules") {
            Some(value) if !value.is_null() => Some(value),
            _ => None,
        },
    };
    if let Some(value) = firewall {
        let rules = value
            .as_array()
            .ok_or_else(|| fail("firewall must be an array"))?;
        let mut built = Vec::with_capacity(rules.len());
        for rule in rules {
            built.push(Value::Message(build_rule(rule)?));
        }
        if !built.is_empty() {
            config.set_field_by_name("firewall", Value::List(built));
        }
    }
    Ok(config)
}

pub(super) fn proxy_protocol(settings: &Json) -> Result<Option<u32>, CliError> {
    let Json::Object(object) = settings else {
        return Ok(None);
    };
    let Some(value) = object.get("proxyProtocol").filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    let number = nonnegative_u32(value)?;
    Ok((number == 1 || number == 2).then_some(number))
}

pub(super) fn split_host_port_value(value: &str) -> Result<(String, String), CliError> {
    split_host_port(value)
}

fn split_host_port(value: &str) -> Result<(String, String), CliError> {
    if let Some(rest) = value.strip_prefix('[') {
        let Some((host, port)) = rest.split_once("]:") else {
            return Err(fail("invalid redirect address"));
        };
        return Ok((host.to_owned(), port.to_owned()));
    }
    let Some((host, port)) = value.rsplit_once(':') else {
        return Err(fail("invalid redirect address"));
    };
    if host.contains(':') || port.contains(':') {
        return Err(fail("invalid redirect address"));
    }
    Ok((host.to_owned(), port.to_owned()))
}

fn restore_range(value: &Json) -> Result<Json, CliError> {
    let min = value.get("min").and_then(Json::as_u64).unwrap_or(0) as i64;
    let max = value.get("max").and_then(Json::as_u64).unwrap_or(0) as i64;
    Ok(format_range(min, max))
}

fn restore_fragment(value: &Json) -> Result<Json, CliError> {
    let object = value
        .as_object()
        .ok_or_else(|| fail("invalid freedom fragment message"))?;
    let from = object
        .get("packetsFrom")
        .and_then(Json::as_u64)
        .unwrap_or(0);
    let to = object.get("packetsTo").and_then(Json::as_u64).unwrap_or(0);
    let packets = if from == 0 && to == 1 {
        "tlshello".to_owned()
    } else if from == 0 && to == 0 {
        String::new()
    } else {
        format!("{from}-{to}")
    };
    let length_min = object.get("lengthMin").and_then(Json::as_u64).unwrap_or(0) as i64;
    let length_max = object.get("lengthMax").and_then(Json::as_u64).unwrap_or(0) as i64;
    let interval_min = object
        .get("intervalMin")
        .and_then(Json::as_u64)
        .unwrap_or(0) as i64;
    let interval_max = object
        .get("intervalMax")
        .and_then(Json::as_u64)
        .unwrap_or(0) as i64;
    let mut out = json!({
        "packets": packets,
        "length": format_range(length_min, length_max),
        "interval": format_range(interval_min, interval_max),
    });
    if object.contains_key("maxSplitMin") || object.contains_key("maxSplitMax") {
        let min = object
            .get("maxSplitMin")
            .and_then(Json::as_u64)
            .unwrap_or(0) as i64;
        let max = object
            .get("maxSplitMax")
            .and_then(Json::as_u64)
            .unwrap_or(0) as i64;
        out["maxSplit"] = format_range(min, max);
    }
    Ok(out)
}

fn restore_noises(value: &Json) -> Result<Json, CliError> {
    let items = value
        .as_array()
        .ok_or_else(|| fail("invalid freedom noises message"))?;
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let object = item
            .as_object()
            .ok_or_else(|| fail("invalid freedom noise message"))?;
        let bytes: Vec<u8> = match object.get("packet") {
            Some(value) => serde_json::from_value(value.clone())
                .map_err(|_| fail("invalid freedom noise packet"))?,
            None => Vec::new(),
        };
        let has_length = object.contains_key("lengthMin") || object.contains_key("lengthMax");
        let mut noise = if has_length {
            let min = object.get("lengthMin").and_then(Json::as_u64).unwrap_or(0);
            let max = object.get("lengthMax").and_then(Json::as_u64).unwrap_or(0);
            let packet = if min == max {
                min.to_string()
            } else {
                format!("{min}-{max}")
            };
            json!({
                "type": "rand",
                "packet": packet,
            })
        } else {
            let packet = STANDARD.encode(&bytes);
            json!({"type": "base64", "packet": packet})
        };
        if object.contains_key("delayMin") || object.contains_key("delayMax") {
            let min = object.get("delayMin").and_then(Json::as_u64).unwrap_or(0) as i64;
            let max = object.get("delayMax").and_then(Json::as_u64).unwrap_or(0) as i64;
            noise["delay"] = format_range(min, max);
        }
        if let Some(apply) = object.get("applyTo").and_then(Json::as_str) {
            noise["applyTo"] = json!(apply);
        }
        out.push(noise);
    }
    Ok(Json::Array(out))
}

fn restore_reply(value: &Json) -> Result<Json, CliError> {
    let kind = value
        .get("type")
        .and_then(Json::as_str)
        .ok_or_else(|| fail("invalid firewall reply"))?
        .to_ascii_lowercase();
    let mut out = json!({"type": kind});
    if kind == "custom" {
        let bytes: Vec<u8> = match value.get("customResponseData") {
            Some(raw) => serde_json::from_value(raw.clone())
                .map_err(|_| fail("invalid firewall custom reply"))?,
            None => Vec::new(),
        };
        out["customResponseData"] = json!(STANDARD.encode(bytes));
    }
    Ok(out)
}

fn restore_rule(value: &Json) -> Result<Json, CliError> {
    let object = value
        .as_object()
        .ok_or_else(|| fail("invalid firewall rule message"))?;
    let action = match object.get("action").and_then(Json::as_str) {
        Some("Block") => "block",
        None | Some("Allow") => "allow",
        _ => return Err(fail("unknown firewall action")),
    };
    let mut out = json!({"action": action});
    if let Some(items) = object.get("networks").and_then(Json::as_array) {
        let mut names = Vec::with_capacity(items.len());
        for item in items {
            let name = match item.as_str() {
                Some("TCP") => "tcp",
                Some("UDP") => "udp",
                Some("UNIX") => "unix",
                Some("Unknown") | None => "unknown",
                _ => return Err(fail("unknown firewall network")),
            };
            names.push(name);
        }
        if !names.is_empty() {
            out["network"] = json!(names);
        }
    }
    if let Some(value) = object.get("portList") {
        // A lone zero port renders as 0 whether the protobuf holds a 0-0
        // range or an empty PortList. JSON string "0" rebuilds the range,
        // while number 0 rebuilds the empty list.
        out["port"] = if value == &json!(0) {
            json!("0")
        } else {
            value.clone()
        };
    }
    if let Some(items) = object.get("ip").and_then(Json::as_array) {
        let mut rules = Vec::with_capacity(items.len());
        for item in items {
            rules.push(json!(routing::restore_ip(item)?));
        }
        if !rules.is_empty() {
            out["ip"] = json!(rules);
        }
    }
    if let Some(delay) = object.get("delay") {
        out["delay"] = restore_range(delay)?;
    }
    if let Some(level) = object.get("logLevel").and_then(Json::as_str) {
        let name = match level {
            "Unknown" => "none",
            "Error" => "error",
            "Warning" => "warning",
            "Info" => "info",
            "Debug" => "debug",
            _ => return Err(fail("unknown firewall log level")),
        };
        out["logLevel"] = json!(name);
    }
    if let Some(reply) = object.get("reply") {
        out["reply"] = restore_reply(reply)?;
    }
    Ok(out)
}

fn restore_blackhole(proxy: &Map<String, Json>) -> Result<Option<Json>, CliError> {
    let Some(rules) = proxy.get("firewall").and_then(Json::as_array) else {
        return Ok(None);
    };
    if rules.len() != 1 {
        return Ok(None);
    }
    if proxy
        .keys()
        .any(|key| !matches!(key.as_str(), "_TypedMessage_" | "firewall"))
    {
        return Ok(None);
    }
    let Some(rule) = rules[0].as_object() else {
        return Ok(None);
    };
    if rule.get("action").and_then(Json::as_str) != Some("Block")
        || rule.get("logLevel").and_then(Json::as_str) != Some("Unknown")
        || rule.contains_key("networks")
        || rule.contains_key("portList")
        || rule.contains_key("ip")
    {
        return Ok(None);
    }
    let delay_empty = match rule.get("delay") {
        Some(Json::Object(delay)) => delay.is_empty(),
        _ => false,
    };
    if !delay_empty {
        return Ok(None);
    }
    let mut out = json!({"protocol": "blackhole"});
    if let Some(reply) = rule.get("reply") {
        let kind = reply
            .get("type")
            .and_then(Json::as_str)
            .ok_or_else(|| fail("invalid blackhole reply"))?
            .to_ascii_lowercase();
        let mut response = json!({"type": kind});
        if kind == "custom" {
            let bytes: Vec<u8> = match reply.get("customResponseData") {
                Some(raw) => serde_json::from_value(raw.clone())
                    .map_err(|_| fail("invalid blackhole custom reply"))?,
                None => Vec::new(),
            };
            response["customResponseData"] = json!(STANDARD.encode(bytes));
        }
        out["settings"] = json!({"response": response});
    }
    Ok(Some(out))
}

pub(super) fn restore(proxy: &Json) -> Result<Json, CliError> {
    let object = proxy
        .as_object()
        .ok_or_else(|| fail("invalid freedom protobuf message"))?;
    if let Some(blackhole) = restore_blackhole(object)? {
        return Ok(blackhole);
    }
    let mut settings = Map::new();
    if let Some(strategy) = object.get("domainStrategy").and_then(Json::as_str) {
        settings.insert(
            "domainStrategy".into(),
            json!(restore_domain_strategy(strategy)?),
        );
    }
    if let Some(destination) = object.get("destinationOverride") {
        let server = destination
            .get("server")
            .and_then(Json::as_object)
            .ok_or_else(|| fail("invalid freedom redirect message"))?;
        let port = server.get("port").and_then(Json::as_u64).unwrap_or(0);
        let host = server.get("address").and_then(Json::as_str);
        let redirect = match host {
            Some(host) => format!("{host}:{port}"),
            None => format!(":{port}"),
        };
        settings.insert("redirect".into(), json!(redirect));
    }
    if let Some(level) = object.get("userLevel").and_then(Json::as_u64) {
        settings.insert("userLevel".into(), json!(level));
    }
    if let Some(fragment) = object.get("fragment") {
        settings.insert("fragment".into(), restore_fragment(fragment)?);
    }
    if let Some(noises) = object.get("noises") {
        let restored = restore_noises(noises)?;
        if restored.as_array().is_some_and(|a| !a.is_empty()) {
            settings.insert("noises".into(), restored);
        }
    }
    if let Some(rules) = object.get("firewall") {
        let items = rules
            .as_array()
            .ok_or_else(|| fail("invalid freedom firewall message"))?;
        let mut restored = Vec::with_capacity(items.len());
        for item in items {
            restored.push(restore_rule(item)?);
        }
        if !restored.is_empty() {
            settings.insert("firewall".into(), json!(restored));
        }
    }
    let mut out = json!({"protocol": "freedom"});
    if !settings.is_empty() {
        out["settings"] = Json::Object(settings);
    }
    Ok(out)
}

/// Build an `IPOrDomain` without losing an unspecified IPv4/IPv6 address.
pub(super) fn endpoint_address(text: &str) -> Result<Value, CliError> {
    let trimmed = text.trim();
    let stripped = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    let field = match stripped.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => ("ip", Value::Bytes(ip.octets().to_vec().into())),
        Ok(IpAddr::V6(ip)) => ("ip", Value::Bytes(ip.octets().to_vec().into())),
        Err(_) => ("domain", Value::String(stripped.to_owned())),
    };
    Ok(Value::Message(msg("xray.common.net.IPOrDomain", [field])?))
}

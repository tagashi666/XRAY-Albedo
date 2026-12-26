//! `xray.app.proxyman.SniffingConfig` as Xray's `SniffingConfig.Build`
//! translates the JSON form. The message is also shared by inbound receivers
//! and loopback outbounds.
use super::routing;
use super::{fail, msg, CliError, DynamicMessage, Json, Value};
use serde_json::json;

fn string_list(value: &Json) -> Result<Vec<String>, CliError> {
    match value {
        Json::Null => Ok(Vec::new()),
        Json::String(text) => Ok(text.split(',').map(str::to_owned).collect()),
        Json::Array(items) => items
            .iter()
            .map(|item| {
                item.as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| fail("sniffing string list must contain strings"))
            })
            .collect(),
        _ => Err(fail("sniffing string list must be an array or string")),
    }
}

pub(super) fn build(value: &Json) -> Result<DynamicMessage, CliError> {
    let object = value
        .as_object()
        .ok_or_else(|| fail("sniffing must be an object"))?;
    let mut out = msg("xray.app.proxyman.SniffingConfig", [])?;

    for (key, field) in [
        ("enabled", "enabled"),
        ("metadataOnly", "metadata_only"),
        ("routeOnly", "route_only"),
    ] {
        if let Some(raw) = object.get(key).filter(|v| !v.is_null()) {
            let flag = raw
                .as_bool()
                .ok_or_else(|| fail("sniffing boolean field must be a boolean"))?;
            if flag {
                out.set_field_by_name(field, Value::Bool(true));
            }
        }
    }

    if let Some(raw) = object.get("destOverride").filter(|v| !v.is_null()) {
        let rules = string_list(raw)?;
        let mut protocols = Vec::with_capacity(rules.len());
        for entry in rules {
            let mapped = match entry.to_ascii_lowercase().as_str() {
                "http" => "http",
                "tls" | "https" | "ssl" => "tls",
                "quic" => "quic",
                "fakedns" | "fakedns+others" => "fakedns",
                _ => return Err(fail("unknown sniffing destOverride")),
            };
            protocols.push(Value::String(mapped.into()));
        }
        if !protocols.is_empty() {
            out.set_field_by_name("destination_override", Value::List(protocols));
        }
    }

    if let Some(raw) = object.get("domainsExcluded").filter(|v| !v.is_null()) {
        let rules = string_list(raw)?;
        let mut domains = Vec::with_capacity(rules.len());
        for entry in rules {
            domains.push(routing::domain(entry)?);
        }
        if !domains.is_empty() {
            out.set_field_by_name("domains_excluded", Value::List(domains));
        }
    }

    if let Some(raw) = object.get("ipsExcluded").filter(|v| !v.is_null()) {
        let rules = string_list(raw)?;
        let mut ips = Vec::with_capacity(rules.len());
        for entry in rules {
            ips.push(routing::cidr(entry)?);
        }
        if !ips.is_empty() {
            out.set_field_by_name("ips_excluded", Value::List(ips));
        }
    }

    Ok(out)
}

pub(super) fn restore(value: &Json) -> Result<Json, CliError> {
    let object = value
        .as_object()
        .ok_or_else(|| fail("invalid sniffing protobuf message"))?;
    let mut out = serde_json::Map::new();
    if object.get("enabled").and_then(Json::as_bool) == Some(true) {
        out.insert("enabled".into(), json!(true));
    }
    if let Some(items) = object.get("destinationOverride").and_then(Json::as_array) {
        let mut protocols = Vec::new();
        for item in items {
            let name = item
                .as_str()
                .ok_or_else(|| fail("invalid sniffing protocol"))?;
            let mapped = match name {
                "http" | "tls" | "quic" | "fakedns" => name,
                _ => return Err(fail("unsupported sniffing protocol")),
            };
            protocols.push(json!(mapped));
        }
        if !protocols.is_empty() {
            out.insert("destOverride".into(), json!(protocols));
        }
    }
    for (field, key) in [
        ("domainsExcluded", "domainsExcluded"),
        ("ipsExcluded", "ipsExcluded"),
    ] {
        if let Some(items) = object.get(field).and_then(Json::as_array) {
            let mut rules = Vec::new();
            for item in items {
                rules.push(json!(if field == "domainsExcluded" {
                    routing::restore_domain(item)?
                } else {
                    routing::restore_ip(item)?
                }));
            }
            if !rules.is_empty() {
                out.insert(key.into(), json!(rules));
            }
        }
    }
    for (field, key) in [("metadataOnly", "metadataOnly"), ("routeOnly", "routeOnly")] {
        if object.get(field).and_then(Json::as_bool) == Some(true) {
            out.insert(key.into(), json!(true));
        }
    }
    Ok(Json::Object(out))
}

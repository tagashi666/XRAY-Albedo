//! DNS outbound rewrite endpoint and ordered query policy.
use super::{address, fail, msg, routing, CliError, DynamicMessage, Json, Value};
use serde_json::json;

fn policy(s: &Json) -> Result<Vec<Json>, CliError> {
    if s["nonIPQuery"].is_null() && s["blockTypes"].is_null() {
        return Ok(s["rules"].as_array().cloned().unwrap_or_default());
    }
    let (action, code) = match s["nonIPQuery"].as_str() {
        Some("skip") => ("direct", 0),
        Some("drop") => ("drop", 0),
        Some("reject" | "") | None => ("return", 5),
        _ => return Err(fail("invalid nonIPQuery")),
    };
    let mut rules = Vec::new();
    if let Some(types) = s["blockTypes"].as_array().filter(|t| !t.is_empty()) {
        let q = types
            .iter()
            .map(Json::to_string)
            .collect::<Vec<_>>()
            .join(",");
        rules.push(json!({"action":if code==5{"return"}else{"drop"},"qType":q,"rCode":code}));
    }
    rules.push(json!({"action":"hijack","qType":"1,28"}));
    rules.push(json!({"action":action,"rCode":code}));
    Ok(rules)
}

fn query_types(raw: &Json, budget: &mut usize) -> Result<Value, CliError> {
    if raw.is_null() {
        return Ok(Value::List(vec![]));
    }
    let text = match raw {
        Json::Number(n) => n.to_string(),
        Json::String(s) => s.clone(),
        _ => return Err(fail("invalid qType")),
    };
    let mut types = Vec::new();
    for spec in text.split(',') {
        let (lo, hi) = spec.split_once('-').unwrap_or((spec, spec));
        let parse = |s: &str| s.trim().parse::<u16>().map_err(|_| fail("invalid qType"));
        let range = parse(lo)?..=parse(hi)?;
        *budget = budget
            .checked_sub(range.len())
            .ok_or_else(|| fail("DNS qType expansion limit exceeded"))?;
        types.extend(range.map(|q| Value::I32(q.into())));
    }
    Ok(Value::List(types))
}

pub(super) fn build(s: Json) -> Result<DynamicMessage, CliError> {
    let network = s["network"]
        .as_str()
        .filter(|v| !v.is_empty())
        .or_else(|| s["rewriteNetwork"].as_str())
        .unwrap_or_default();
    let network = match network.to_ascii_lowercase().as_str() {
        "" => 0,
        "tcp" => 2,
        "udp" => 3,
        _ => return Err(fail("invalid DNS network")),
    };
    let port = s["port"]
        .as_u64()
        .filter(|p| *p > 0)
        .or_else(|| s["rewritePort"].as_u64())
        .unwrap_or_default();
    let mut endpoint = msg(
        "xray.common.net.Endpoint",
        [
            ("network", Value::EnumNumber(network)),
            ("port", Value::U32(port as u32)),
        ],
    )?;
    if let Some(host) = s["address"]
        .as_str()
        .or_else(|| s["rewriteAddress"].as_str())
    {
        endpoint.set_field_by_name("address", address(host)?);
    }
    // A short string of repeated ranges can expand to millions of values.
    let mut budget = 1 << 20;
    let mut rules = Vec::new();
    for rule in policy(&s)? {
        let action = match rule["action"]
            .as_str()
            .unwrap_or_default()
            .to_ascii_lowercase()
            .as_str()
        {
            "direct" => 0,
            "drop" => 1,
            "return" => 2,
            "hijack" => 3,
            _ => return Err(fail("invalid DNS rule action")),
        };
        let domains = match &rule["domain"] {
            Json::Null => vec![],
            Json::String(v) => v.split(',').map(str::to_owned).collect(),
            v => serde_json::from_value::<Vec<String>>(v.clone())
                .map_err(|_| fail("invalid DNS rule domains"))?,
        };
        let q = if rule["qType"].is_null() {
            &rule["qtype"]
        } else {
            &rule["qType"]
        };
        rules.push(Value::Message(msg(
            "xray.proxy.dns.DNSRuleConfig",
            [
                ("action", Value::EnumNumber(action)),
                ("q_type", query_types(q, &mut budget)?),
                (
                    "domain",
                    Value::List(
                        domains
                            .into_iter()
                            .map(routing::domain)
                            .collect::<Result<_, _>>()?,
                    ),
                ),
                (
                    "r_code",
                    Value::U32(rule["rCode"].as_u64().unwrap_or_default() as u32),
                ),
            ],
        )?));
    }
    msg(
        "xray.proxy.dns.Config",
        [
            ("rewrite_server", Value::Message(endpoint)),
            ("rule", Value::List(rules)),
            (
                "user_level",
                Value::U32(s["userLevel"].as_u64().unwrap_or_default() as u32),
            ),
        ],
    )
}

pub(super) fn restore(proxy: &Json) -> Result<Json, CliError> {
    let mut settings = json!({});
    let server = &proxy["rewriteServer"];
    if let Some(host) = server["address"].as_str() {
        settings["rewriteAddress"] = json!(host.trim_matches(['[', ']']))
    }
    if let Some(network) = server["network"].as_str() {
        settings["rewriteNetwork"] = json!(network.to_ascii_lowercase())
    }
    if let Some(port) = server.get("port") {
        settings["rewritePort"] = port.clone()
    }
    if let Some(level) = proxy.get("userLevel") {
        settings["userLevel"] = level.clone()
    }
    let mut rules = Vec::new();
    for item in proxy["rule"].as_array().into_iter().flatten() {
        let mut rule =
            json!({"action":item["action"].as_str().unwrap_or("direct").to_ascii_lowercase()});
        if let Some(code) = item.get("rCode") {
            rule["rCode"] = code.clone()
        }
        if let Some(types) = item["qType"].as_array() {
            // Preserve order and duplicates while folding contiguous ranges
            // back into the selector syntax accepted by the runtime.
            let mut ranges = Vec::<(u16, u16)>::new();
            for entry in types {
                let q = entry
                    .as_u64()
                    .and_then(|n| u16::try_from(n).ok())
                    .ok_or_else(|| fail("invalid DNS query type"))?;
                match ranges.last_mut() {
                    Some((_, end)) if end.checked_add(1) == Some(q) => *end = q,
                    _ => ranges.push((q, q)),
                }
            }
            rule["qType"] = json!(ranges
                .into_iter()
                .map(|(lo, hi)| if lo == hi {
                    lo.to_string()
                } else {
                    format!("{lo}-{hi}")
                })
                .collect::<Vec<_>>()
                .join(","));
        }
        if let Some(domains) = item["domain"].as_array() {
            rule["domain"] = json!(domains
                .iter()
                .map(routing::restore_domain)
                .collect::<Result<Vec<_>, _>>()?);
        }
        rules.push(rule);
    }
    if !rules.is_empty() {
        settings["rules"] = Json::Array(rules)
    }
    Ok(json!({"protocol":"dns","settings":settings}))
}

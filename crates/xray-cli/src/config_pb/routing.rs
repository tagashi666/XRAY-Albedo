use super::{fail, msg, CliError, DynamicMessage, Json, Value};
use serde::Deserialize;
use serde_json::json;
use std::net::IpAddr;

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub(super) struct Routing {
    domain_strategy: String,
    rules: Vec<Rule>,
    balancers: Vec<Balancer>,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
struct Rule {
    #[serde(rename = "type")]
    kind: String,
    rule_tag: String,
    outbound_tag: String,
    balancer_tag: String,
    inbound_tag: Vec<String>,
    protocol: Vec<String>,
    user: Vec<String>,
    domain: Vec<String>,
    ip: Vec<String>,
    source: Vec<String>,
    network: String,
    port: Option<Json>,
    source_port: Option<Json>,
}

fn geo_parts<'a>(
    input: &'a str,
    default: &'a str,
    aliases: &[&str],
) -> Result<Option<(&'a str, &'a str)>, CliError> {
    let Some((prefix, tail)) = input.split_once(':') else {
        return Ok(None);
    };
    let (file, code) = if prefix == aliases[0] {
        (default, tail)
    } else if aliases.contains(&prefix) {
        tail.split_once(':')
            .ok_or_else(|| fail("missing geodata code"))?
    } else {
        return Ok(None);
    };
    if file.is_empty() || code.is_empty() {
        return Err(fail("invalid geodata reference"));
    }
    Ok(Some((file, code)))
}

pub(super) fn domain(input: String) -> Result<Value, CliError> {
    if let Some((file, selector)) = geo_parts(
        &input,
        "geosite.dat",
        &["geosite", "ext", "ext-domain", "ext-site"],
    )? {
        if selector.split('@').any(str::is_empty) {
            return Err(fail("invalid geosite selector"));
        }
        let (code, attrs) = selector.split_once('@').unwrap_or((selector, ""));
        let site = msg(
            "xray.common.geodata.GeoSiteRule",
            [
                ("file", Value::String(file.into())),
                ("code", Value::String(code.to_uppercase())),
                ("attrs", Value::String(attrs.to_lowercase())),
            ],
        )?;
        return Ok(Value::Message(msg(
            "xray.common.geodata.DomainRule",
            [("geosite", Value::Message(site))],
        )?));
    }
    if let Some(s) = input.strip_prefix("dotless:") {
        if s.contains('.') {
            return Err(fail("invalid dotless domain"));
        }
        return domain(if s.is_empty() {
            "regexp:^[^.]*$".into()
        } else {
            format!("regexp:^[^.]*{s}[^.]*$")
        });
    }
    let (kind, value) = match input.split_once(':') {
        Some(("keyword", s)) => (0, s),
        Some(("regexp", s)) => (1, s),
        Some(("domain", s)) => (2, s),
        Some(("full", s)) => (3, s),
        None => (0, input.as_str()),
        _ => return Err(fail("unsupported domain rule for protobuf conversion")),
    };
    let custom = msg(
        "xray.common.geodata.Domain",
        [
            ("type", Value::EnumNumber(kind)),
            ("value", Value::String(value.to_owned())),
        ],
    )?;
    Ok(Value::Message(msg(
        "xray.common.geodata.DomainRule",
        [("custom", Value::Message(custom))],
    )?))
}

fn reverse(s: &str) -> (&str, bool) {
    let rest = s.trim_start_matches('!');
    (rest, (s.len() - rest.len()) % 2 == 1)
}
pub(super) fn cidr(input: String) -> Result<Value, CliError> {
    let (input, invert) = reverse(&input);
    if let Some((file, code)) = geo_parts(input, "geoip.dat", &["geoip", "ext", "ext-ip"])? {
        let (code, negated) = reverse(code);
        if code.is_empty() {
            return Err(fail("empty geoip code"));
        }
        let geo = msg(
            "xray.common.geodata.GeoIPRule",
            [
                ("file", Value::String(file.into())),
                ("code", Value::String(code.to_uppercase())),
                ("reverse_match", Value::Bool(invert != negated)),
            ],
        )?;
        return Ok(Value::Message(msg(
            "xray.common.geodata.IPRule",
            [("geoip", Value::Message(geo))],
        )?));
    }
    let (host, prefix) = input
        .split_once('/')
        .map_or((input, None), |(h, n)| (h, Some(n)));
    let bytes = match host
        .parse::<IpAddr>()
        .map_err(|_| fail("expected literal IP or CIDR in routing rule"))?
    {
        IpAddr::V4(ip) => ip.octets().to_vec(),
        IpAddr::V6(ip) => ip.octets().to_vec(),
    };
    let bits = bytes.len() as u32 * 8;
    let prefix = prefix
        .map(str::parse::<u32>)
        .transpose()
        .map_err(|_| fail("invalid CIDR prefix"))?
        .unwrap_or(bits);
    if prefix > bits {
        return Err(fail("invalid CIDR prefix"));
    }
    let c = msg(
        "xray.common.geodata.CIDR",
        [
            ("ip", Value::Bytes(bytes.into())),
            ("prefix", Value::U32(prefix)),
        ],
    )?;
    let custom = msg(
        "xray.common.geodata.CIDRRule",
        [
            ("cidr", Value::Message(c)),
            ("reverse_match", Value::Bool(invert)),
        ],
    )?;
    Ok(Value::Message(msg(
        "xray.common.geodata.IPRule",
        [("custom", Value::Message(custom))],
    )?))
}

fn ports(raw: Json) -> Result<Value, CliError> {
    let text = match raw {
        Json::Number(n) => n.to_string(),
        Json::String(s) => s,
        _ => return Err(fail("invalid port list")),
    };
    let mut list = Vec::new();
    for spec in text.split(',') {
        let (a, b) = spec.split_once('-').unwrap_or((spec, spec));
        let number = |s: &str| {
            s.trim()
                .parse::<u16>()
                .map_err(|_| fail("invalid routing port"))
        };
        let (from, to) = (number(a)?, number(b)?);
        if from > to {
            return Err(fail("reversed routing port range"));
        }
        list.push(Value::Message(msg(
            "xray.common.net.PortRange",
            [
                ("From", Value::U32(from.into())),
                ("To", Value::U32(to.into())),
            ],
        )?));
    }
    Ok(Value::Message(msg(
        "xray.common.net.PortList",
        [("range", Value::List(list))],
    )?))
}

fn rule(r: Rule) -> Result<Value, CliError> {
    if !matches!(r.kind.as_str(), "" | "field")
        || r.outbound_tag.is_empty() == r.balancer_tag.is_empty()
    {
        return Err(fail(
            "expected field rule with exactly one outboundTag or balancerTag",
        ));
    }
    let mut networks = Vec::new();
    if !r.network.is_empty() {
        for n in r.network.split(',') {
            networks.push(Value::EnumNumber(
                match n.trim().to_ascii_lowercase().as_str() {
                    "tcp" => 2,
                    "udp" => 3,
                    _ => return Err(fail("invalid rule network")),
                },
            ));
        }
    }
    let strings = |items: Vec<String>| Value::List(items.into_iter().map(Value::String).collect());
    let mut m = msg(
        "xray.app.router.RoutingRule",
        [
            if r.balancer_tag.is_empty() {
                ("tag", Value::String(r.outbound_tag))
            } else {
                ("balancing_tag", Value::String(r.balancer_tag))
            },
            ("rule_tag", Value::String(r.rule_tag)),
            ("inbound_tag", strings(r.inbound_tag)),
            ("protocol", strings(r.protocol)),
            ("user_email", strings(r.user)),
            ("networks", Value::List(networks)),
            (
                "domain",
                Value::List(r.domain.into_iter().map(domain).collect::<Result<_, _>>()?),
            ),
            (
                "ip",
                Value::List(r.ip.into_iter().map(cidr).collect::<Result<_, _>>()?),
            ),
            (
                "source_ip",
                Value::List(r.source.into_iter().map(cidr).collect::<Result<_, _>>()?),
            ),
        ],
    )?;
    for (field, raw) in [("port_list", r.port), ("source_port_list", r.source_port)] {
        if let Some(value) = raw {
            m.set_field_by_name(field, ports(value)?);
        }
    }
    if m.fields()
        .all(|(f, _)| matches!(f.name(), "tag" | "balancing_tag" | "rule_tag"))
    {
        return Err(fail("empty routing condition"));
    }
    Ok(Value::Message(m))
}

pub(super) fn build(r: Routing) -> Result<DynamicMessage, CliError> {
    let strategy = match r.domain_strategy.to_ascii_lowercase().as_str() {
        "" | "asis" => 0,
        "ipifnonmatch" => 2,
        "ipondemand" => 3,
        _ => return Err(fail("unsupported domainStrategy")),
    };
    msg(
        "xray.app.router.Config",
        [
            ("domain_strategy", Value::EnumNumber(strategy)),
            (
                "balancing_rule",
                Value::List(
                    r.balancers
                        .into_iter()
                        .map(balancer)
                        .collect::<Result<_, _>>()?,
                ),
            ),
            (
                "rule",
                Value::List(r.rules.into_iter().map(rule).collect::<Result<_, _>>()?),
            ),
        ],
    )
}

fn reference(geo: &Json, kind: &str) -> Result<String, CliError> {
    let file = geo["file"]
        .as_str()
        .ok_or_else(|| fail("missing geodata file"))?;
    let code = geo["code"]
        .as_str()
        .ok_or_else(|| fail("missing geodata code"))?;
    let prefix = if file == format!("{kind}.dat") {
        kind.to_owned()
    } else {
        format!("ext:{file}")
    };
    let attrs = geo["attrs"]
        .as_str()
        .map(|a| format!("@{a}"))
        .unwrap_or_default();
    let reverse = if geo["reverseMatch"] == true { "!" } else { "" };
    Ok(format!("{prefix}:{reverse}{code}{attrs}"))
}
pub(super) fn restore_domain(item: &Json) -> Result<String, CliError> {
    if let Some(site) = item["Value"].get("Geosite") {
        return reference(site, "geosite");
    }
    let domain = &item["Value"]["Custom"];
    let prefix = match domain["type"].as_str() {
        None => "keyword",
        Some("Full") => "full",
        Some("Domain") => "domain",
        Some("Regex") => "regexp",
        _ => return Err(fail("unsupported domain rule")),
    };
    let value = domain["value"]
        .as_str()
        .ok_or_else(|| fail("missing custom domain"))?;
    Ok(format!("{prefix}:{value}"))
}
pub(super) fn restore_ip(rule: &Json) -> Result<String, CliError> {
    if let Some(geo) = rule["Value"].get("Geoip") {
        return reference(geo, "geoip");
    }
    let reverse = if rule["Value"]["Custom"]["reverseMatch"] == true {
        "!"
    } else {
        ""
    };
    let cidr = &rule["Value"]["Custom"]["cidr"];
    let bytes: Vec<u8> =
        serde_json::from_value(cidr["ip"].clone()).map_err(|_| fail("unsupported IP rule"))?;
    let ip = if let Ok(a) = <[u8; 4]>::try_from(bytes.as_slice()) {
        IpAddr::from(a)
    } else if let Ok(a) = <[u8; 16]>::try_from(bytes.as_slice()) {
        IpAddr::from(a)
    } else {
        return Err(fail("invalid CIDR"));
    };
    Ok(format!(
        "{reverse}{ip}/{}",
        cidr["prefix"].as_u64().unwrap_or_default()
    ))
}

pub(super) fn restore(app: &Json) -> Result<Json, CliError> {
    let mut rules = Vec::new();
    for source in app["rule"].as_array().into_iter().flatten() {
        let mut r = json!({"type":"field"});
        if let Some(tag) = source["TargetTag"].get("balancingTag") {
            r["balancerTag"] = tag.clone()
        } else {
            r["outboundTag"] = source["TargetTag"]["Tag"].clone()
        }
        for (src, dst) in [
            ("ruleTag", "ruleTag"),
            ("inboundTag", "inboundTag"),
            ("userEmail", "user"),
            ("protocol", "protocol"),
            ("portList", "port"),
            ("sourcePortList", "sourcePort"),
        ] {
            if let Some(v) = source.get(src) {
                r[dst] = v.clone();
            }
        }
        if let Some(n) = source["networks"].as_array() {
            r["network"] = json!(n
                .iter()
                .filter_map(Json::as_str)
                .collect::<Vec<_>>()
                .join(",")
                .to_ascii_lowercase());
        }
        if let Some(items) = source["domain"].as_array() {
            let mut list = Vec::new();
            for item in items {
                list.push(restore_domain(item)?);
            }
            r["domain"] = json!(list);
        }
        for (src, dst) in [("ip", "ip"), ("sourceIp", "source")] {
            if let Some(items) = source[src].as_array() {
                r[dst] = json!(items
                    .iter()
                    .map(restore_ip)
                    .collect::<Result<Vec<_>, _>>()?);
            }
        }
        rules.push(r);
    }
    let strategy = match app["domainStrategy"].as_str() {
        Some("IpIfNonMatch") => "IPIfNonMatch",
        Some("IpOnDemand") => "IPOnDemand",
        _ => "AsIs",
    };
    let balancers = app["balancingRule"]
        .as_array()
        .into_iter()
        .flatten()
        .map(restore_balancer)
        .collect::<Result<Vec<_>, _>>()?;
    Ok(json!({"domainStrategy":strategy,"rules":rules,"balancers":balancers}))
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
struct Balancer {
    tag: String,
    selector: Vec<String>,
    fallback_tag: String,
    strategy: Strategy,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Strategy {
    #[serde(rename = "type")]
    kind: String,
    settings: Option<Json>,
}

fn nanos(value: &Json) -> Result<i64, CliError> {
    let s = value
        .as_str()
        .ok_or_else(|| fail("expected duration string"))?;
    if s == "0" {
        return Ok(0);
    }
    crate::tools::parse_go_duration(s)?
        .as_nanos()
        .try_into()
        .map_err(|_| fail("duration overflow"))
}

fn duration(value: &Json) -> Result<Json, CliError> {
    let ns = value.as_i64().ok_or_else(|| fail("invalid duration"))?;
    Ok(json!(format!("{ns}ns")))
}

pub(super) fn observatory(mut v: Json) -> Result<DynamicMessage, CliError> {
    if let Some(url) = v.as_object_mut().and_then(|o| o.remove("probeURL")) {
        v["probeUrl"] = url
    }
    if let Some(interval) = v.get_mut("probeInterval") {
        *interval = json!(nanos(interval)?)
    }
    super::stream::from_json("xray.core.app.observatory.Config", v)
}
pub(super) fn restore_observatory(mut v: Json) -> Result<Json, CliError> {
    let obj = v
        .as_object_mut()
        .ok_or_else(|| fail("invalid observatory"))?;
    obj.remove("_TypedMessage_");
    if let Some(url) = obj.remove("probeUrl") {
        obj.insert("probeURL".into(), url);
    }
    if let Some(interval) = v.get_mut("probeInterval") {
        *interval = duration(interval)?
    }
    Ok(v)
}

pub(super) fn burst(mut v: Json) -> Result<DynamicMessage, CliError> {
    let ping = v
        .get_mut("pingConfig")
        .and_then(Json::as_object_mut)
        .ok_or_else(|| fail("burstObservatory requires pingConfig"))?;
    if let Some(count) = ping.remove("sampling") {
        ping.insert("samplingCount".into(), count);
    }
    for key in ["interval", "timeout"] {
        if let Some(t) = ping.get_mut(key) {
            *t = json!(nanos(t)?)
        }
    }
    let method = match ping.get("httpMethod").and_then(Json::as_str) {
        Some("") | None => "HEAD",
        Some(s) => s.trim(),
    };
    ping.insert("httpMethod".into(), json!(method));
    super::stream::from_json("xray.core.app.observatory.burst.Config", v)
}

pub(super) fn restore_burst(mut v: Json) -> Result<Json, CliError> {
    v.as_object_mut()
        .ok_or_else(|| fail("invalid burstObservatory"))?
        .remove("_TypedMessage_");
    let ping = v
        .get_mut("pingConfig")
        .and_then(Json::as_object_mut)
        .ok_or_else(|| fail("missing pingConfig"))?;
    if let Some(count) = ping.remove("samplingCount") {
        ping.insert("sampling".into(), count);
    }
    for key in ["interval", "timeout"] {
        if let Some(t) = ping.get_mut(key) {
            *t = duration(t)?
        }
    }
    Ok(v)
}

fn balancer(b: Balancer) -> Result<Value, CliError> {
    if b.tag.is_empty() || b.selector.is_empty() {
        return Err(fail("balancer needs tag and selector"));
    }
    let mut kind = b.strategy.kind.to_ascii_lowercase();
    if kind.is_empty() {
        kind = "random".into()
    }
    let mut cfg = msg(
        "xray.app.router.BalancingRule",
        [
            ("tag", Value::String(b.tag)),
            (
                "outbound_selector",
                Value::List(b.selector.into_iter().map(Value::String).collect()),
            ),
            ("fallback_tag", Value::String(b.fallback_tag)),
            ("strategy", Value::String(kind.clone())),
        ],
    )?;
    let mut settings = b.strategy.settings.unwrap_or_else(|| json!({}));
    match kind.as_str() {
        "leastload" => {
            if let Some(t) = settings.get_mut("maxRTT") {
                *t = json!(nanos(t)?)
            }
            if let Some(b) = settings.get_mut("baselines") {
                let list = b.as_array_mut().ok_or_else(|| fail("invalid baselines"))?;
                for t in list.iter_mut() {
                    *t = json!(nanos(t)?)
                }
                list.retain(|v| v != 0);
            }
            if let Some(t) = settings.get_mut("tolerance") {
                *t = json!(t
                    .as_f64()
                    .ok_or_else(|| fail("invalid tolerance"))?
                    .clamp(0., 1.))
            }
            if let Some(e) = settings.get_mut("expected") {
                *e = json!(e.as_i64().ok_or_else(|| fail("invalid expected"))?.max(0))
            }
            cfg.set_field_by_name(
                "strategy_settings",
                super::pack(super::stream::from_json(
                    "xray.app.router.StrategyLeastLoadConfig",
                    settings,
                )?)?,
            );
        }
        "random" | "roundrobin" | "leastping" if settings == json!({}) => {}
        _ => return Err(fail("unsupported balancing strategy or settings")),
    }
    Ok(Value::Message(cfg))
}

fn restore_balancer(v: &Json) -> Result<Json, CliError> {
    let kind = match v["strategy"].as_str() {
        Some("leastload") => "leastLoad",
        Some("leastping") => "leastPing",
        Some("roundrobin") => "roundRobin",
        Some("random") => "random",
        _ => return Err(fail("unsupported balancing strategy")),
    };
    let mut b = json!({"tag":v["tag"],"selector":v["outboundSelector"],"strategy":{"type":kind}});
    if let Some(tag) = v.get("fallbackTag") {
        b["fallbackTag"] = tag.clone()
    }
    if let Some(mut settings) = v.get("strategySettings").cloned() {
        settings
            .as_object_mut()
            .ok_or_else(|| fail("invalid balancing settings"))?
            .remove("_TypedMessage_");
        if let Some(t) = settings.get_mut("maxRTT") {
            *t = duration(t)?
        }
        for t in settings
            .get_mut("baselines")
            .and_then(Json::as_array_mut)
            .into_iter()
            .flatten()
        {
            *t = duration(t)?
        }
        b["strategy"]["settings"] = settings;
    }
    Ok(b)
}

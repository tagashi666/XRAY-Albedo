use super::routing::{cidr, domain, restore_domain, restore_ip};
use super::{address, fail, msg, CliError, DynamicMessage, Json, Value};
use serde::Deserialize;
use serde_json::json;
use std::{
    collections::{BTreeMap, HashMap},
    net::IpAddr,
};

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub(super) struct Dns {
    servers: Vec<Server>,
    script: Option<String>,
    use_system_hosts: Option<bool>,
    client_ip: Option<IpAddr>,
    hosts: BTreeMap<String, Json>,
    tag: String,
    query_strategy: String,
    disable_cache: bool,
    disable_fallback: bool,
    disable_fallback_if_match: bool,
    enable_parallel_query: bool,
    serve_stale: bool,
    #[serde(rename = "serveExpiredTTL")]
    serve_expired_ttl: u32,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Server {
    Simple(String),
    Detailed(Box<Settings>),
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
struct Settings {
    id: Option<String>,
    address: String,
    client_ip: Option<IpAddr>,
    #[serde(deserialize_with = "string_list")]
    domains: Vec<String>,
    #[serde(rename = "expectedIPs")]
    #[serde(deserialize_with = "string_list")]
    expected: Vec<String>,
    #[serde(rename = "expectIPs")]
    #[serde(deserialize_with = "string_list")]
    expect: Vec<String>,
    #[serde(rename = "unexpectedIPs")]
    #[serde(deserialize_with = "string_list")]
    unexpected: Vec<String>,
    port: u16,
    tag: String,
    query_strategy: String,
    skip_fallback: bool,
    timeout_ms: u64,
    final_query: bool,
    disable_cache: Option<bool>,
    serve_stale: Option<bool>,
    #[serde(rename = "serveExpiredTTL")]
    serve_expired_ttl: Option<u32>,
}

fn string_list<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
    match Json::deserialize(d)? {
        Json::Null => Ok(Vec::new()),
        Json::String(s) => Ok(s.split(',').map(str::to_owned).collect()),
        v => serde_json::from_value(v).map_err(serde::de::Error::custom),
    }
}

fn strategy(s: &str) -> Result<Value, CliError> {
    Ok(Value::EnumNumber(
        match s.to_ascii_lowercase().replace(['-', '_'], "").as_str() {
            "" | "useip" => 0,
            "useip4" | "useipv4" => 1,
            "useip6" | "useipv6" => 2,
            "usesys" | "usesystem" => 3,
            _ => return Err(fail("unsupported DNS query strategy")),
        },
    ))
}

fn bytes(ip: IpAddr) -> Value {
    Value::Bytes(
        match ip.to_canonical() {
            IpAddr::V4(a) => a.octets().to_vec(),
            IpAddr::V6(a) => a.octets().to_vec(),
        }
        .into(),
    )
}
fn ip_text(raw: &Json) -> Result<String, CliError> {
    let b: Vec<u8> = serde_json::from_value(raw.clone()).map_err(|_| fail("invalid DNS IP"))?;
    match b.len() {
        4 => Ok(IpAddr::from(<[u8; 4]>::try_from(b).unwrap()).to_string()),
        16 => Ok(IpAddr::from(<[u8; 16]>::try_from(b).unwrap()).to_string()),
        _ => Err(fail("invalid DNS IP length")),
    }
}
fn mapping((name, value): (String, Json)) -> Result<Value, CliError> {
    let key = if name.split_once(':').is_some_and(|(prefix, _)| {
        matches!(
            prefix,
            "full"
                | "domain"
                | "keyword"
                | "regexp"
                | "dotless"
                | "geosite"
                | "ext"
                | "ext-domain"
                | "ext-site"
        )
    }) {
        name
    } else {
        format!("full:{name}")
    };
    let targets = match value {
        Json::Array(v) => v,
        v => vec![v],
    };
    let mut ips = Vec::new();
    let mut alias = String::new();
    for target in targets {
        let text = target
            .as_str()
            .ok_or_else(|| fail("invalid DNS host target"))?;
        match text.parse() {
            Ok(ip) => ips.push(bytes(ip)),
            Err(_) => {
                alias = text.into();
                ips.clear();
                break;
            }
        }
    }
    Ok(Value::Message(msg(
        "xray.app.dns.Config.HostMapping",
        [
            ("domain", domain(key)?),
            ("ip", Value::List(ips)),
            ("proxied_domain", Value::String(alias)),
        ],
    )?))
}

fn normalized(list: &[String]) -> Vec<String> {
    let mut keys: Vec<_> = list.iter().map(|s| s.trim().to_lowercase()).collect();
    keys.sort_unstable();
    keys
}
fn filters(items: Vec<String>) -> Result<Value, CliError> {
    Ok(Value::List(
        items
            .into_iter()
            .filter(|s| s != "*")
            .map(cidr)
            .collect::<Result<_, _>>()?,
    ))
}
pub(super) fn build(dns: Dns) -> Result<DynamicMessage, CliError> {
    let script = dns.script.unwrap_or_default();
    if !script.is_empty()
        && (dns.disable_fallback || dns.disable_fallback_if_match || dns.enable_parallel_query)
    {
        return Err(fail(
            "DNS script conflicts with fallback or parallel query settings",
        ));
    }
    let mut servers = Vec::new();
    let mut ids = HashMap::new();
    for server in dns.servers {
        let mut s = match server {
            Server::Simple(address) => Settings {
                address,
                ..Default::default()
            },
            Server::Detailed(settings) => *settings,
        };
        if !script.is_empty() && (!s.domains.is_empty() || s.skip_fallback || s.final_query) {
            return Err(fail(
                "DNS script conflicts with domains, skipFallback or finalQuery",
            ));
        }
        if s.address.is_empty() {
            return Err(fail("missing DNS server address"));
        }
        // Xray groups upstreams by policy, independently of address and port.
        if s.expected.is_empty() {
            s.expected = s.expect.clone();
        }
        let key = (
            s.client_ip,
            normalized(&s.domains),
            normalized(&s.expected),
            normalized(&s.expect),
            normalized(&s.unexpected),
            s.skip_fallback,
            s.query_strategy.trim().to_ascii_lowercase(),
            s.tag.trim().to_ascii_lowercase(),
        );
        let next = ids.len() as u32 + 1;
        let id = *ids.entry(key).or_insert(next);
        let endpoint = msg(
            "xray.common.net.Endpoint",
            [
                ("network", Value::EnumNumber(3)),
                ("address", address(&s.address)?),
                ("port", Value::U32(s.port.into())),
            ],
        )?;
        let mut ns = msg(
            "xray.app.dns.NameServer",
            [
                ("address", Value::Message(endpoint)),
                ("id", Value::String(s.id.unwrap_or_default())),
                ("policyID", Value::U32(id)),
                (
                    "client_ip",
                    s.client_ip
                        .map(bytes)
                        .unwrap_or_else(|| Value::Bytes(Default::default())),
                ),
                (
                    "domain",
                    Value::List(
                        s.domains
                            .into_iter()
                            .map(domain)
                            .collect::<Result<_, _>>()?,
                    ),
                ),
                ("actPrior", Value::Bool(s.expected.iter().any(|v| v == "*"))),
                (
                    "actUnprior",
                    Value::Bool(s.unexpected.iter().any(|v| v == "*")),
                ),
                ("expected_ip", filters(s.expected)?),
                ("unexpected_ip", filters(s.unexpected)?),
                ("skipFallback", Value::Bool(s.skip_fallback)),
                ("tag", Value::String(s.tag)),
                ("timeoutMs", Value::U64(s.timeout_ms)),
                ("query_strategy", strategy(&s.query_strategy)?),
                ("finalQuery", Value::Bool(s.final_query)),
            ],
        )?;
        for (field, val) in [
            ("disableCache", s.disable_cache.map(Value::Bool)),
            ("serveStale", s.serve_stale.map(Value::Bool)),
            ("serveExpiredTTL", s.serve_expired_ttl.map(Value::U32)),
        ] {
            if let Some(v) = val {
                ns.set_field_by_name(field, v);
            }
        }
        servers.push(Value::Message(ns));
    }
    let mut hosts = dns
        .hosts
        .into_iter()
        .map(mapping)
        .collect::<Result<Vec<_>, _>>()?;
    if dns.use_system_hosts == Some(true) {
        let snapshot = xray_config::read_system_hosts()
            .map_err(|e| CliError::Tool(format!("failed to read system hosts: {e}")))?;
        for (name, ips) in snapshot {
            hosts.push(mapping((name, json!(ips)))?);
        }
    }
    msg(
        "xray.app.dns.Config",
        [
            ("name_server", Value::List(servers)),
            (
                "client_ip",
                dns.client_ip
                    .map(bytes)
                    .unwrap_or_else(|| Value::Bytes(Default::default())),
            ),
            ("static_hosts", Value::List(hosts)),
            ("script", Value::String(script)),
            ("tag", Value::String(dns.tag)),
            ("query_strategy", strategy(&dns.query_strategy)?),
            ("disableCache", Value::Bool(dns.disable_cache)),
            ("disableFallback", Value::Bool(dns.disable_fallback)),
            (
                "disableFallbackIfMatch",
                Value::Bool(dns.disable_fallback_if_match),
            ),
            (
                "enableParallelQuery",
                Value::Bool(dns.enable_parallel_query),
            ),
            ("serveStale", Value::Bool(dns.serve_stale)),
            ("serveExpiredTTL", Value::U32(dns.serve_expired_ttl)),
        ],
    )
}

fn options(src: &Json, fields: &[&str]) -> Json {
    let mut result = json!({});
    for key in
        fields
            .iter()
            .copied()
            .chain(["tag", "disableCache", "serveStale", "serveExpiredTTL"])
    {
        if let Some(v) = src.get(key) {
            result[key] = v.clone();
        }
    }
    if let Some(name) = src["queryStrategy"].as_str() {
        result["queryStrategy"] = json!(match name {
            "USE_IP4" => "UseIPv4",
            "USE_IP6" => "UseIPv6",
            "USE_SYS" => "UseSystem",
            _ => "UseIP",
        });
    }
    result
}

pub(super) fn restore(app: &Json) -> Result<Json, CliError> {
    let mut dns = options(
        app,
        &[
            "script",
            "disableFallback",
            "disableFallbackIfMatch",
            "enableParallelQuery",
        ],
    );
    let mut servers = Vec::new();
    if let Some(ip) = app.get("clientIp") {
        dns["clientIp"] = json!(ip_text(ip)?)
    }
    let mut hosts = serde_json::Map::new();
    for entry in app["staticHosts"].as_array().into_iter().flatten() {
        let key = restore_domain(&entry["domain"])?;
        let value = if let Some(alias) = entry.get("proxiedDomain") {
            alias.clone()
        } else {
            json!(entry["ip"]
                .as_array()
                .into_iter()
                .flatten()
                .map(ip_text)
                .collect::<Result<Vec<_>, _>>()?)
        };
        // An explicit full name can also occur in the appended system
        // snapshot. Use both JSON spellings so rebuilding keeps both records.
        if hosts.contains_key(&key) {
            if let Some(plain) = key
                .strip_prefix("full:")
                .filter(|s| !s.contains(':') && !hosts.contains_key(*s))
            {
                let first = hosts.remove(&key).unwrap();
                hosts.insert(plain.to_owned(), first);
            }
        }
        if hosts.insert(key, value).is_some() {
            return Err(fail("duplicate DNS host mapping"));
        }
    }
    if !hosts.is_empty() {
        dns["hosts"] = Json::Object(hosts)
    }
    for ns in app["nameServer"].as_array().into_iter().flatten() {
        let mut item = options(ns, &["id", "skipFallback", "timeoutMs", "finalQuery"]);
        if let Some(ip) = ns.get("clientIp") {
            item["clientIp"] = json!(ip_text(ip)?)
        }
        if let Some(domains) = ns["domain"].as_array() {
            item["domains"] = json!(domains
                .iter()
                .map(restore_domain)
                .collect::<Result<Vec<_>, _>>()?)
        }
        for (src, dst, flag) in [
            ("expectedIp", "expectedIPs", "actPrior"),
            ("unexpectedIp", "unexpectedIPs", "actUnprior"),
        ] {
            let mut list = ns[src]
                .as_array()
                .into_iter()
                .flatten()
                .map(restore_ip)
                .collect::<Result<Vec<_>, _>>()?;
            if ns[flag] == true {
                list.push("*".into())
            }
            if !list.is_empty() {
                item[dst] = json!(list)
            }
        }
        let endpoint = &ns["address"];
        if let Some(port) = endpoint.get("port") {
            item["port"] = port.clone();
        }
        let host = endpoint["address"]
            .as_str()
            .ok_or_else(|| fail("missing DNS server address"))?;
        let address = json!(host.trim_matches(['[', ']']));
        if item == json!({}) {
            servers.push(address);
        } else {
            item["address"] = address;
            servers.push(item);
        }
    }
    dns["servers"] = Json::Array(servers);
    Ok(dns)
}

// Only conversion and run -test may validate a script without running a
// resolver. Actual startup always uses the unmodified runtime parser.
pub(crate) fn validation_text(value: &Json, test: bool) -> Result<String, CliError> {
    let dns = &value["dns"];
    if !dns.is_object() {
        return crate::merge::config_text(value);
    }
    let mut copy = value.clone();
    let obj = copy["dns"].as_object_mut().unwrap();
    // Conversion reads the system snapshot once in build().
    if !test {
        obj.remove("useSystemHosts");
    }
    let script = match obj.remove("script") {
        None | Some(Json::Null) => String::new(),
        Some(Json::String(s)) => s,
        _ => return Err(fail("dns.script must be a string")),
    };
    if !script.is_empty()
        && [
            "disableFallback",
            "disableFallbackIfMatch",
            "enableParallelQuery",
        ]
        .iter()
        .any(|k| dns[*k] == true)
    {
        return Err(fail(
            "DNS script conflicts with fallback or parallel query settings",
        ));
    }
    let mut cache_override = false;
    for server in obj
        .get_mut("servers")
        .and_then(Json::as_array_mut)
        .into_iter()
        .flatten()
    {
        if !script.is_empty()
            && (server["skipFallback"] == true
                || server["finalQuery"] == true
                || server["domains"].is_string()
                || server["domains"].as_array().is_some_and(|v| !v.is_empty()))
        {
            return Err(fail(
                "DNS script conflicts with domains, skipFallback or finalQuery",
            ));
        }
        if let Some(fields) = server.as_object_mut() {
            for name in ["disableCache", "serveStale", "serveExpiredTTL"] {
                let Some(v) = fields.remove(name).filter(|v| !v.is_null()) else {
                    continue;
                };
                let default = if name == "serveExpiredTTL" {
                    json!(0)
                } else {
                    json!(false)
                };
                cache_override |= &v != dns.get(name).unwrap_or(&default);
                let valid = if name == "serveExpiredTTL" {
                    v.as_u64().is_some_and(|n| u32::try_from(n).is_ok())
                } else {
                    v.is_boolean()
                };
                if !valid {
                    return Err(CliError::Tool(format!("invalid DNS server {name}")));
                }
            }
        }
    }
    if test && !script.is_empty() {
        check_lua(&script)?;
        eprintln!("warning: DNS Lua syntax passed. Live DNS script execution is unsupported.");
    }
    if test && cache_override {
        eprintln!("warning: per-server DNS cache settings passed validation. The live resolver shares a single cache.");
    }
    crate::merge::config_text(&copy)
}

fn check_lua(script: &str) -> Result<(), CliError> {
    use std::{
        env,
        io::Read,
        path::{Path, PathBuf},
    };
    let path = Path::new(script);
    if script.starts_with("base64:")
        || script.starts_with("base64+gzip:")
        || !path
            .extension()
            .is_some_and(|s| s.eq_ignore_ascii_case("lua"))
    {
        return Err(fail("DNS script requires a .lua file"));
    }
    let location = |key: &str, alt: &str| {
        env::var_os(key)
            .or_else(|| env::var_os(alt))
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
    };
    let dirs = [
        location("xray.location.confdir", "XRAY_LOCATION_CONFDIR"),
        location("xray.location.config", "XRAY_LOCATION_CONFIG"),
        Some(PathBuf::from(".")),
        env::current_exe()
            .ok()
            .and_then(|exe| exe.parent().map(Path::to_owned)),
    ];
    let file = dirs
        .into_iter()
        .flatten()
        .map(|dir| dir.join(path))
        .find(|p| p.exists())
        .ok_or_else(|| fail("DNS script file not found"))?;
    const MAX_SOURCE: u64 = 4 * 1024 * 1024;
    if !file.is_file() {
        return Err(fail("DNS script requires a regular file"));
    }
    let mut source = Vec::new();
    std::fs::File::open(file)
        .and_then(|f| f.take(MAX_SOURCE + 1).read_to_end(&mut source))
        .map_err(|e| CliError::Tool(format!("failed to read DNS script: {e}")))?;
    if source.len() as u64 > MAX_SOURCE {
        return Err(fail("DNS script exceeds 4 MiB"));
    }
    let lua = mlua::Lua::new_with(mlua::StdLib::NONE, mlua::LuaOptions::default())
        .map_err(|_| fail("failed to initialize Lua compiler"))?;
    lua.set_memory_limit(32 * 1024 * 1024)
        .map_err(|_| fail("failed to limit Lua compiler"))?;
    lua.load(source)
        .set_name("dns.script")
        .set_mode(mlua::ChunkMode::Text)
        .into_function()
        .map_err(|e| CliError::Tool(format!("invalid DNS script: {e}")))?;
    Ok(())
}

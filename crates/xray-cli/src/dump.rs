//! Go's dump walks infra/conf structs before Build. Keep the display
//! projection independent of the executable configuration and protobuf.
use crate::{convert::fail, merge::merge_document, CliError};
use serde::Deserialize;
use serde_json::{json, value::RawValue, Value};
use std::{collections::BTreeMap, net::IpAddr, sync::LazyLock};

type Schema = BTreeMap<String, BTreeMap<String, String>>;
static FIELDS: LazyLock<Schema> = LazyLock::new(|| {
    serde_json::from_str(include_str!("xray-dump-schema.json")).expect("pinned config schema")
});

fn read<'a, T: Deserialize<'a>>(raw: &'a str) -> Result<T, CliError> {
    serde_json::from_str(raw).map_err(|e| CliError::Tool(format!("invalid dump field: {e}")))
}

pub(super) fn merged(docs: &[(String, String)]) -> Result<String, CliError> {
    let mut base = json!({});
    for (i, (name, input)) in docs.iter().enumerate() {
        let stripped = xray_config::strip_json_comments(input);
        let raw: &RawValue = read(&stripped)?;
        let next = project("Config", raw.get(), 0)?;
        if i == 0 {
            base = next;
        } else {
            merge_document(&mut base, next, name)?;
        }
    }
    let mut compact = String::new();
    write_value(&base, "Config", &mut compact);
    pretty(&compact)
}

// Fold only struct field names, in input order. Keys of maps (including
// headers and environment variables) remain case sensitive.
struct Fields<'a>(BTreeMap<String, &'a RawValue>);
impl<'de> Deserialize<'de> for Fields<'de> {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = Fields<'de>;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a configuration object")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<Self::Value, A::Error> {
                let mut fields = BTreeMap::new();
                while let Some((key, value)) = map.next_entry::<String, &RawValue>()? {
                    fields.insert(key.to_ascii_lowercase(), value);
                }
                Ok(Fields(fields))
            }
        }
        d.deserialize_map(Visitor)
    }
}

fn project(ty: &str, raw: &str, depth: usize) -> Result<Value, CliError> {
    if depth > 64 {
        return Err(fail("nested dump configuration too deep"));
    }
    let ty = ty.trim_start_matches('?');
    let null = raw == "null";
    if let Some(inner) = ty.strip_prefix('*') {
        return if null {
            Ok(Value::Null)
        } else {
            project(inner, raw, depth + 1)
        };
    }
    if ty == "RawMessage" {
        return Ok(Value::String(raw.into()));
    }
    if let Some(inner) = ty.strip_prefix("[]") {
        if null {
            return Ok(Value::Null);
        }
        let list: Vec<&RawValue> = read(raw)?;
        return list
            .into_iter()
            .map(|v| project(inner, v.get(), depth + 1))
            .collect::<Result<Vec<_>, _>>()
            .map(Value::Array);
    }
    if let Some(inner) = ty.strip_prefix("map:") {
        if null {
            return Ok(Value::Null);
        }
        let fields: BTreeMap<String, &RawValue> = read(raw)?;
        let mut out = json!({});
        for (k, v) in fields {
            let value = project(inner, v.get(), depth + 1)?;
            if !value.is_null() {
                out[k] = value;
            }
        }
        return Ok(out);
    }
    match ty {
        "HostsWrapper" => {
            let hosts: BTreeMap<String, &RawValue> = read(raw)?;
            let mut out = json!({"Hosts":{}});
            for (k, v) in hosts {
                if v.get() != "null" {
                    let target: Value = read(v.get())?;
                    if !target.is_string()
                        && !target
                            .as_array()
                            .is_some_and(|a| a.iter().all(|ip| ip.is_string() || ip.is_null()))
                    {
                        return Err(fail("invalid DNS host address"));
                    }
                    out["Hosts"][k] = json!({});
                }
            }
            return Ok(out);
        }
        "FakeDNSConfig" => {
            // The upstream pools are unexported, but decoding still checks their types.
            #[derive(Deserialize)]
            struct Pool {
                #[serde(rename = "ipPool")]
                _ip_pool: Option<String>,
                #[serde(rename = "poolSize")]
                _pool_size: Option<i64>,
            }
            if raw.starts_with('[') {
                read::<Vec<Option<Pool>>>(raw)?;
            } else {
                read::<Pool>(raw)?;
            }
            return Ok(json!({}));
        }
        "Address" => {
            let text: String = read(raw)?;
            let text = match text.strip_prefix("env:") {
                Some(key) => env_value(key).unwrap_or_default(),
                None => text,
            };
            let host = text
                .strip_prefix('[')
                .and_then(|s| s.strip_suffix(']'))
                .unwrap_or(&text)
                .trim();
            return Ok(match host.parse::<IpAddr>().map(|ip| ip.to_canonical()) {
                Ok(IpAddr::V6(v)) => json!(format!("[{v}]")),
                Ok(ip) => json!(ip.to_string()),
                Err(_) => json!(host),
            });
        }
        "StringList" => {
            if null {
                return Ok(Value::Null);
            }
            if raw.starts_with('"') {
                let s: String = read(raw)?;
                return Ok(json!(s.split(',').collect::<Vec<_>>()));
            }
            return project("[]string", raw, depth + 1);
        }
        "PortList" => return ports(read(raw)?),
        "Int32Range" => return range(raw),
        "Duration" => {
            if null {
                return Ok(json!(0));
            }
            let s: String = read(raw)?;
            let positive = s.strip_prefix(['-', '+']).unwrap_or(&s);
            if positive == "0" {
                return Ok(json!(0));
            }
            if positive.is_empty() {
                return Err(fail("empty duration"));
            }
            let ns = crate::tools::parse_go_duration(positive)?.as_nanos() as i128;
            let signed = if s.starts_with('-') { -ns } else { ns };
            return Ok(json!(
                i64::try_from(signed).map_err(|_| fail("duration overflow"))?
            ));
        }
        "string" => return Ok(json!(read::<Option<String>>(raw)?.unwrap_or_default())),
        "bool" => return Ok(json!(read::<Option<bool>>(raw)?.unwrap_or_default())),
        "uint16" => return Ok(json!(read::<Option<u16>>(raw)?.unwrap_or_default())),
        "uint32" => return Ok(json!(read::<Option<u32>>(raw)?.unwrap_or_default())),
        "uint64" => return Ok(json!(read::<Option<u64>>(raw)?.unwrap_or_default())),
        "int32" => return Ok(json!(read::<Option<i32>>(raw)?.unwrap_or_default())),
        "int" | "int64" => return Ok(json!(read::<Option<i64>>(raw)?.unwrap_or_default())),
        "interface" => return read(raw),
        _ => {}
    }
    let fields = FIELDS
        .get(ty)
        .ok_or_else(|| fail("unknown dump schema type"))?;
    let simple = ty == "NameServerConfig" && raw.starts_with('"');
    let Fields(input) = if null || simple {
        Fields(BTreeMap::new())
    } else {
        read(raw)?
    };
    let mut out = json!({});
    for (key, kind) in fields {
        let supplied = input.get(&key.to_ascii_lowercase()).map(|r| r.get());
        let field = match (ty, key.as_str(), supplied) {
            ("NameServerConfig", "address", _) if simple => raw,
            ("HappyEyeballsConfig", "interleave", None | Some("null")) => "1",
            ("HappyEyeballsConfig", "maxConcurrentTry", None | Some("null")) => "4",
            (_, _, Some(v)) => v,
            (_, _, None) if kind.ends_with("RawMessage") => continue,
            _ => "null",
        };
        let v = project(kind, field, depth + 1)?;
        if v.is_null() || (kind == "string" && v == "") {
            continue;
        }
        out[key] = v;
    }
    Ok(out)
}

fn env_value(name: &str) -> Option<String> {
    std::env::var(name)
        .or_else(|_| std::env::var(name.to_uppercase().replace('.', "_")))
        .ok()
}

fn ports(v: Value) -> Result<Value, CliError> {
    // Dump happens before Build, which validates the ordering of ranges.
    if let Some(n) = v.as_u64().and_then(|n| u32::try_from(n).ok()) {
        return Ok(if n == 0 { json!("") } else { json!(n) });
    }
    let text = v.as_str().ok_or_else(|| fail("invalid port list"))?;
    let mut ranges = Vec::new();
    for token in text.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let expanded;
        let token = if let Some(name) = token.strip_prefix("env:") {
            expanded = env_value(name).ok_or_else(|| fail("missing port environment variable"))?;
            expanded.as_str()
        } else {
            token
        };
        let (a, b) = token.split_once('-').unwrap_or((token, token));
        ranges.push((read::<u16>(a)?, read::<u16>(b)?));
    }
    if let [(lo, hi)] = ranges.as_slice() {
        if lo == hi {
            return Ok(json!(lo));
        }
    }
    Ok(json!(ranges
        .into_iter()
        .map(|(a, b)| if a == b {
            a.to_string()
        } else {
            format!("{a}-{b}")
        })
        .collect::<Vec<_>>()
        .join(",")))
}

fn range(raw: &str) -> Result<Value, CliError> {
    if raw == "null" {
        return Ok(json!(0));
    }
    if !raw.starts_with('"') {
        return Ok(json!(read::<i32>(raw)?));
    }
    let s: String = read(raw)?;
    if s.is_empty() {
        return Ok(json!(0));
    }
    let split = s
        .char_indices()
        .skip(1)
        .find(|(_, c)| *c == '-')
        .map(|(i, _)| i);
    let (a, b) = split.map_or((s.as_str(), s.as_str()), |i| (&s[..i], &s[i + 1..]));
    let parse = |n: &str| n.parse::<i32>().map_err(|_| fail("invalid integer range"));
    let (a, b) = (parse(a)?, parse(b)?);
    Ok(if a == b {
        json!(a)
    } else {
        json!(format!("{a}-{b}"))
    })
}

// Only fields marked RawMessage contain prevalidated JSON text. A normal
// JSON value tree would collapse duplicate keys and change the attribute order.
fn write_value(v: &Value, ty: &str, out: &mut String) {
    let ty = ty.trim_start_matches(['?', '*']);
    match v {
        Value::String(s) if ty == "RawMessage" => out.push_str(s),
        Value::Object(map) => {
            out.push('{');
            for (i, (key, val)) in map.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&json!(key).to_string());
                out.push(':');
                let kind = ty
                    .strip_prefix("map:")
                    .or_else(|| FIELDS.get(ty)?.get(key).map(String::as_str))
                    .unwrap_or("");
                write_value(val, kind, out);
            }
            out.push('}');
        }
        Value::Array(values) => {
            out.push('[');
            for (i, val) in values.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_value(val, ty.strip_prefix("[]").unwrap_or(""), out);
            }
            out.push(']');
        }
        _ => out.push_str(&v.to_string()),
    }
}

// Indent raw subtrees too, leaving string escapes and numeric literals intact.
fn pretty(input: &str) -> Result<String, CliError> {
    let mut out = String::new();
    let mut quoted = false;
    let mut escape = false;
    let mut prev = ' ';
    let mut depth = 0usize;
    for c in input.chars() {
        if quoted {
            out.push(c);
            if escape {
                escape = false;
            } else if c == '\\' {
                escape = true;
            } else if c == '"' {
                quoted = false;
            }
            continue;
        }
        if c.is_ascii_whitespace() {
            continue;
        }
        let closing = matches!(c, ']' | '}');
        if closing {
            depth = depth
                .checked_sub(1)
                .ok_or_else(|| fail("invalid nesting"))?;
        }
        let open = matches!(prev, '[' | '{');
        if (closing && !open) || (!closing && (open || prev == ',')) {
            out.push('\n');
            for _ in 0..depth {
                out.push_str("    ");
            }
        }
        out.push(c);
        match c {
            '[' | '{' => {
                depth += 1;
                if depth > 128 {
                    return Err(fail("nested dump configuration too deep"));
                }
            }
            ':' => out.push(' '),
            '"' => quoted = true,
            _ => {}
        }
        prev = c;
    }
    out.push('\n');
    Ok(out)
}

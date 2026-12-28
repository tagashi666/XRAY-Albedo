//! Input resolution and Xray-style JSON merging for `xray-rust run`.

use std::{
    env, fs,
    io::{self, IsTerminal, Read},
    path::{Path, PathBuf},
};

use serde::Serialize;
use serde_json::Value;
use xray_config::{CoreConfig, Diagnostic, ParseOptions};

use crate::{remote::Endpoint, CliError, RunArgs};

pub enum ConfigSource {
    Remote(Endpoint),
    Stdin,
    File(PathBuf),
}

#[derive(Debug, Clone)]
pub struct LoadedRunConfig {
    pub(crate) grpc: crate::grpc::Settings,
    pub config: CoreConfig,
    pub diagnostics: Vec<Diagnostic>,
}

// The parser also accepts partial routing documents for SDK hot reload.
// Check the Go router's app dependency only on complete CLI configurations.
pub(crate) fn validate_observer(
    config: &CoreConfig,
    options: ParseOptions,
) -> Result<(), CliError> {
    if options.legacy_config || config.observatory.is_some() || config.burst_observatory.is_some() {
        return Ok(());
    }
    for (index, balancer) in config.routing.balancers.iter().enumerate() {
        if balancer.fallback_tag.is_some()
            || matches!(
                balancer.strategy,
                xray_config::RoutingBalancerStrategy::LeastPing
                    | xray_config::RoutingBalancerStrategy::LeastLoad(_)
            )
        {
            return Err(CliError::ConfigParse(format!(
                "$.routing.balancers[{index}]: this balancing strategy requires an observatory or burstObservatory"
            )));
        }
    }
    Ok(())
}

pub fn resolve_sources(args: &RunArgs) -> Result<Vec<ConfigSource>, CliError> {
    let mut sources = Vec::new();
    let mut stdin_seen = false;
    for path in &args.config_paths {
        if path == "-" || path == "stdin:" {
            if stdin_seen {
                return Err(CliError::InvalidArguments(
                    "stdin config may only be specified once".to_owned(),
                ));
            }
            stdin_seen = true;
            sources.push(ConfigSource::Stdin);
        } else if let Some(endpoint) = Endpoint::parse(path)? {
            sources.push(ConfigSource::Remote(endpoint));
        } else {
            sources.push(ConfigSource::File(PathBuf::from(path)));
        }
    }

    let env_dir = env::var_os("xray.location.confdir")
        .or_else(|| env::var_os("XRAY_LOCATION_CONFDIR"))
        .map(PathBuf::from);
    if let Some(dir) = args
        .config_dir
        .as_ref()
        .filter(|d| d.is_dir())
        .or_else(|| env_dir.as_ref().filter(|d| d.is_dir()))
    {
        let entries = fs::read_dir(dir).map_err(|source| CliError::ReadConfig {
            path: dir.clone(),
            source,
        })?;
        let mut files = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|source| CliError::ReadConfig {
                path: dir.clone(),
                source,
            })?;
            let path = entry.path();
            if path.is_file() && extension_matches_format(&path, &args.format) {
                files.push(path);
            }
        }
        files.sort();
        sources.extend(files.into_iter().map(ConfigSource::File));
    }

    if sources.is_empty() {
        if let Ok(cwd) = env::current_dir() {
            for name in [
                "config.json",
                "config.jsonc",
                "config.toml",
                "config.yaml",
                "config.yml",
            ] {
                let candidate = cwd.join(name);
                if candidate.is_file() {
                    sources.push(ConfigSource::File(candidate));
                    break;
                }
            }
        }
    }

    if sources.is_empty() {
        let location = env::var_os("xray.location.config")
            .or_else(|| env::var_os("XRAY_LOCATION_CONFIG"))
            .map(PathBuf::from)
            .or_else(|| env::current_exe().ok()?.parent().map(Path::to_path_buf));
        if let Some(candidate) = location
            .map(|p| p.join("config.json"))
            .filter(|p| p.is_file())
        {
            sources.push(ConfigSource::File(candidate));
        }
    }

    if sources.is_empty() {
        if !io::stdin().is_terminal() {
            sources.push(ConfigSource::Stdin);
        } else {
            return Err(CliError::InvalidArguments(
                "no config files specified and no default configuration found".to_owned(),
            ));
        }
    }
    Ok(sources)
}

fn extension_matches_format(path: &Path, format: &str) -> bool {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or_default();
    match format.to_ascii_lowercase().as_str() {
        "json" => matches!(ext, "json" | "jsonc"),
        "toml" => ext == "toml",
        "yaml" | "yml" => matches!(ext, "yaml" | "yml"),
        _ => matches!(ext, "json" | "jsonc" | "toml" | "yaml" | "yml"),
    }
}

async fn documents(
    args: &RunArgs,
    sources: &[ConfigSource],
) -> Result<Vec<(String, String)>, CliError> {
    let format = args.format.to_ascii_lowercase();
    if !args.dump
        && !matches!(
            format.as_str(),
            "auto" | "json" | "jsonc" | "yaml" | "yml" | "toml"
        )
    {
        return Err(CliError::Tool(format!(
            "unsupported config format {format}"
        )));
    }
    let strict = env::var("xray.json.strict")
        .or_else(|_| env::var("XRAY_JSON_STRICT"))
        .as_deref()
        == Ok("true");
    let mut docs = Vec::with_capacity(sources.len());
    for source in sources {
        if args.dump {
            if let ConfigSource::File(path) = source {
                let ext = path
                    .extension()
                    .and_then(|s| s.to_str())
                    .unwrap_or_default()
                    .to_ascii_lowercase();
                if !matches!(ext.as_str(), "json" | "jsonc" | "yaml" | "yml" | "toml") {
                    continue;
                }
            }
        }
        let (name, raw) = read_source(source).await?;
        // GetMergedConfig derives the decoder from each file even when
        // -format was supplied to filter the directory.
        let kind = if format == "auto" || args.dump {
            Path::new(&name)
                .extension()
                .and_then(|e| e.to_str())
                .unwrap_or("json")
                .to_ascii_lowercase()
        } else {
            format.clone()
        };
        let value: Value = match kind.as_str() {
            "yaml" | "yml" => {
                let converted = yaml_scalars(&raw);
                let mut value: serde_yaml_ng::Value =
                    serde_yaml_ng::from_str(&converted).map_err(|e| {
                        CliError::Tool(format!("failed to parse YAML config {name}: {e}"))
                    })?;
                value.apply_merge().map_err(|e| {
                    CliError::Tool(format!("failed to merge YAML config {name}: {e}"))
                })?;
                serde_json::to_value(value)
                    .map_err(|e| CliError::Tool(format!("invalid YAML mapping: {e}")))?
            }
            "toml" => toml_json(toml::from_str(&raw).map_err(|e| {
                CliError::Tool(format!(
                    "failed to parse TOML config {name}: {}",
                    e.message()
                ))
            })?),
            "pb" | "protobuf" => {
                return Err(CliError::Tool(
                    "protobuf configuration is not supported".into(),
                ))
            }
            _ => {
                if strict {
                    serde_json::from_str::<serde::de::IgnoredAny>(&raw).map_err(|e| {
                        CliError::Tool(format!("invalid strict JSON config {name}: {e}"))
                    })?;
                }
                docs.push((name, raw));
                continue;
            }
        };
        if !value.is_object() {
            return Err(CliError::Tool(format!(
                "expected a config object in {name}"
            )));
        }
        docs.push((name, value.to_string()));
    }
    Ok(docs)
}

async fn read_source(source: &ConfigSource) -> Result<(String, String), CliError> {
    match source {
        ConfigSource::Remote(endpoint) => endpoint.read().await,
        ConfigSource::Stdin => {
            let mut raw = String::new();
            io::stdin().read_to_string(&mut raw).map_err(|source| {
                CliError::Tool(format!("failed to read config from stdin: {source}"))
            })?;
            Ok(("stdin:".to_owned(), raw))
        }
        ConfigSource::File(path) => {
            let raw = fs::read_to_string(path).map_err(|source| CliError::ReadConfig {
                path: path.clone(),
                source,
            })?;
            Ok((path.display().to_string(), raw))
        }
    }
}

fn geodata_dirs(sources: &[ConfigSource]) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    for source in sources {
        if let ConfigSource::File(path) = source {
            if let Some(parent) = path
                .parent()
                .filter(|parent| !parent.as_os_str().is_empty())
            {
                if !dirs.iter().any(|dir| dir == parent) {
                    dirs.push(parent.to_path_buf());
                }
            }
        }
    }
    if let Ok(cwd) = env::current_dir() {
        if !dirs.iter().any(|dir| dir == &cwd) {
            dirs.push(cwd);
        }
    }
    dirs
}

pub async fn load(args: &RunArgs, options: ParseOptions) -> Result<LoadedRunConfig, CliError> {
    let sources = resolve_sources(args)?;
    let binary = matches!(args.format.to_ascii_lowercase().as_str(), "pb" | "protobuf")
        || (args.format.eq_ignore_ascii_case("auto")
            && args
                .config_paths
                .iter()
                .any(|p| crate::convert::is_binary(p)));
    let docs = if binary {
        if sources.len() != 1 || args.config_paths.len() != 1 {
            return Err(CliError::Tool(
                "Only one protobuf config file is allowed".into(),
            ));
        }
        let bytes = crate::convert::read(&args.config_paths[0]).await?;
        vec![("protobuf".into(), crate::config_pb::runtime_json(&bytes)?)]
    } else {
        documents(args, &sources).await?
    };
    let dirs = geodata_dirs(&sources);

    let raw = if docs.len() == 1 {
        docs[0].1.clone()
    } else {
        let merged = merge_docs(&docs)?;
        config_text(&merged)?
    };

    let mut grpc = crate::grpc::Settings::parse(
        &parse_json_document("api", &raw)?,
        sources.iter().any(|s| matches!(s, ConfigSource::Remote(_))),
    )?;
    grpc.dirs = dirs.clone();
    grpc.options = options;
    let raw = if args.test {
        let value = parse_json_document("run -test", &raw)?;
        crate::config_pb::dns::validation_text(&value, true)?
    } else {
        raw
    };
    let parsed = if options.legacy_config {
        xray_config::parse_xray_json_with_geodata_dirs_and_options(&raw, &dirs, options)
    } else {
        xray_config::parse_xray_json_with_geodata_dirs(&raw, &dirs)
    }
    .map_err(|error| CliError::ConfigParse(crate::format_diagnostics(&error.diagnostics)))?;

    validate_observer(&parsed.config, options)?;
    let mut diagnostics = parsed.diagnostics;
    diagnostics.retain(|d| !grpc.handles_warning(d.path.as_deref()));
    Ok(LoadedRunConfig {
        grpc,
        config: parsed.config,
        diagnostics,
    })
}

pub async fn dump(args: &RunArgs) -> Result<String, CliError> {
    let sources = resolve_sources(args)?;
    let docs = documents(args, &sources).await?;
    crate::dump::merged(&docs)
}

fn parse_json_document(name: &str, raw: &str) -> Result<Value, CliError> {
    let stripped = xray_config::strip_json_comments(raw);
    xray_config::parse_preserving_h2_params(&stripped)
        .map_err(|error| CliError::Tool(format!("failed to parse config `{name}`: {error}")))
}

pub(super) fn merge_document(
    base: &mut Value,
    next: Value,
    file_name: &str,
) -> Result<(), CliError> {
    let Some(base_object) = base.as_object_mut() else {
        return Err(CliError::Tool(
            "the first configuration document must be a JSON object".to_owned(),
        ));
    };
    let Some(next_object) = next.as_object() else {
        return Err(CliError::Tool(format!(
            "configuration override `{file_name}` must be a JSON object"
        )));
    };
    for (key, value) in next_object {
        if value.is_null() {
            // Go's pointer fields stay nil for an explicit null override, so
            // Xray leaves the earlier value in place.
            continue;
        }
        if matches!(key.as_str(), "inbounds" | "outbounds")
            && value.as_array().is_some_and(Vec::is_empty)
        {
            continue;
        }
        if base_object.get(key).is_some_and(Value::is_null) {
            base_object.remove(key);
        }
        match key.as_str() {
            "env" => {
                if let Some(override_env) = value.as_object() {
                    let base_env = base_object
                        .entry("env".to_owned())
                        .or_insert_with(|| Value::Object(Default::default()));
                    if let Some(base_env) = base_env.as_object_mut() {
                        for (name, value) in override_env {
                            base_env.insert(name.clone(), value.clone());
                        }
                    }
                } else {
                    base_object.insert(key.clone(), value.clone());
                }
            }
            "inbounds" => {
                if let Some(overrides) = value.as_array() {
                    let base_inbounds = base_object
                        .entry("inbounds".to_owned())
                        .or_insert_with(|| Value::Array(Vec::new()));
                    if let Some(base_inbounds) = base_inbounds.as_array_mut() {
                        for inbound in overrides {
                            merge_tagged_array_entry(base_inbounds, inbound, false, false);
                        }
                    }
                } else {
                    base_object.insert(key.clone(), value.clone());
                }
            }
            "outbounds" => {
                if let Some(overrides) = value.as_array() {
                    let base_outbounds = base_object
                        .entry("outbounds".to_owned())
                        .or_insert_with(|| Value::Array(Vec::new()));
                    if let Some(base_outbounds) = base_outbounds.as_array_mut() {
                        let tail = file_name.to_ascii_lowercase().contains("tail");
                        let mut prepend = Vec::new();
                        for outbound in overrides {
                            if !merge_tagged_array_entry(base_outbounds, outbound, true, tail) {
                                prepend.push(outbound.clone());
                            }
                        }
                        if !tail && !prepend.is_empty() {
                            prepend.extend(std::mem::take(base_outbounds));
                            *base_outbounds = prepend;
                        }
                    }
                } else {
                    base_object.insert(key.clone(), value.clone());
                }
            }
            _ => {
                base_object.insert(key.clone(), value.clone());
            }
        }
    }
    Ok(())
}

/// Updates an entry with the same `tag`; otherwise appends it or,
/// for outbounds, returns false so the caller can prepend it as Xray does.
fn merge_tagged_array_entry(
    base: &mut Vec<Value>,
    entry: &Value,
    allow_prepend: bool,
    tail: bool,
) -> bool {
    let tag = entry.get("tag").and_then(Value::as_str).unwrap_or_default();
    if let Some(existing) = base.iter_mut().find(|candidate| {
        candidate
            .get("tag")
            .and_then(Value::as_str)
            .unwrap_or_default()
            == tag
    }) {
        *existing = entry.clone();
        return true;
    }
    if allow_prepend && !tail {
        false
    } else {
        base.push(entry.clone());
        true
    }
}

pub async fn conversion_input(paths: &[String]) -> Result<Value, CliError> {
    // convert consumes only explicit inputs, independently of run discovery.
    let mut sources = Vec::new();
    for path in paths {
        sources.push(if path == "stdin:" || path == "-" {
            ConfigSource::Stdin
        } else if let Some(remote) = Endpoint::parse(path)? {
            ConfigSource::Remote(remote)
        } else {
            ConfigSource::File(path.into())
        });
    }
    merge_docs(&documents(&RunArgs::default(), &sources).await?)
}

fn merge_docs(docs: &[(String, String)]) -> Result<Value, CliError> {
    let mut iter = docs.iter();
    let (name, text) = iter
        .next()
        .ok_or_else(|| CliError::Tool("no configs".into()))?;
    let mut base = parse_json_document(name, text)?;
    for (name, text) in iter {
        merge_document(&mut base, parse_json_document(name, text)?, name)?;
    }
    Ok(base)
}

// Re-emit the raw JSON captured by xray_config at the merge boundary.
// RawValue validates it before writing, including for binary config input.
struct ConfigText<'a>(&'a Value, bool);

impl Serialize for ConfigText<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::{Error, SerializeMap};
        match self.0 {
            Value::Object(obj) => {
                let mut map = serializer.serialize_map(Some(obj.len()))?;
                for (key, value) in obj {
                    if key == "h2Params" || (self.1 && key == "template") {
                        let raw = value
                            .as_str()
                            .ok_or_else(|| S::Error::custom("expected raw JSON setting"))?;
                        let raw: &serde_json::value::RawValue =
                            serde_json::from_str(raw).map_err(S::Error::custom)?;
                        map.serialize_entry(key, raw)?;
                    } else {
                        map.serialize_entry(key, &ConfigText(value, key == "xdriveSettings"))?;
                    }
                }
                map.end()
            }
            Value::Array(values) => {
                serializer.collect_seq(values.iter().map(|value| ConfigText(value, false)))
            }
            other => other.serialize(serializer),
        }
    }
}

pub(super) fn config_text(value: &Value) -> Result<String, CliError> {
    serde_json::to_string(&ConfigText(value, false))
        .map_err(|e| CliError::Tool(format!("invalid config JSON: {e}")))
}

// Xray's YAML loader resolves YAML 1.1 plain booleans and octal integers.
// Use token positions so quotes, comments, block scalars and tags stay intact.
fn yaml_scalars(input: &str) -> String {
    use yaml_rust2::scanner::{Scanner, TScalarStyle, Token, TokenType};
    let mut result = String::new();
    let mut chars = input.char_indices().enumerate().peekable();
    let mut cursor = 0;
    let mut tagged = false;
    for Token(mark, token) in Scanner::new(input.chars()) {
        if matches!(token, TokenType::Tag(..)) {
            tagged = true;
            continue;
        }
        if matches!(token, TokenType::Anchor(..)) {
            continue;
        }
        if std::mem::take(&mut tagged) {
            continue;
        }
        let TokenType::Scalar(TScalarStyle::Plain, s) = token else {
            continue;
        };
        let replacement = match s.as_str() {
            "y" | "Y" | "yes" | "YES" | "Yes" | "on" | "ON" | "On" => "true".to_owned(),
            "n" | "N" | "no" | "NO" | "No" | "off" | "OFF" | "Off" => "false".to_owned(),
            n if n.len() > 1 && n.starts_with('0') && n.bytes().all(|c| c.is_ascii_digit()) => {
                let Ok(v) = u64::from_str_radix(n, 8).or_else(|_| n.parse()) else {
                    continue;
                };
                v.to_string()
            }
            _ => continue,
        };
        while chars.peek().is_some_and(|(i, _)| *i < mark.index()) {
            chars.next();
        }
        let Some(&(_, (offset, _))) = chars.peek() else {
            continue;
        };
        if offset >= cursor && input[offset..].starts_with(&s) {
            result.push_str(&input[cursor..offset]);
            result.push_str(&replacement);
            cursor = offset + s.len();
        }
    }
    result.push_str(&input[cursor..]);
    result
}

fn toml_json(v: toml::Value) -> Value {
    match v {
        toml::Value::Datetime(t) => Value::String(t.to_string()),
        toml::Value::Array(a) => Value::Array(a.into_iter().map(toml_json).collect()),
        toml::Value::Table(t) => {
            Value::Object(t.into_iter().map(|(k, v)| (k, toml_json(v))).collect())
        }
        other => serde_json::json!(other),
    }
}

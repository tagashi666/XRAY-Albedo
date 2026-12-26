//! Input resolution and Xray-style JSON merging for `xray-rust run`.

use std::{
    env, fs,
    io::{self, IsTerminal, Read},
    path::{Path, PathBuf},
};

use serde_json::Value;
use xray_config::{CoreConfig, Diagnostic, ParseOptions};

use crate::{CliError, RunArgs};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigSource {
    Stdin,
    File(PathBuf),
}

#[derive(Debug, Clone)]
pub struct LoadedRunConfig {
    pub config: CoreConfig,
    pub diagnostics: Vec<Diagnostic>,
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
        } else {
            sources.push(ConfigSource::File(PathBuf::from(path)));
        }
    }

    if let Some(dir) = &args.config_dir {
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
            for name in ["config.json", "config.jsonc"] {
                let candidate = cwd.join(name);
                if candidate.is_file() {
                    sources.push(ConfigSource::File(candidate));
                    break;
                }
            }
        }
    }

    if sources.is_empty() {
        if !io::stdin().is_terminal() {
            sources.push(ConfigSource::Stdin);
        } else {
            return Err(CliError::InvalidArguments(
                "no config files specified and no config.json/config.jsonc found in the working directory"
                    .to_owned(),
            ));
        }
    }
    Ok(sources)
}

fn extension_matches_format(path: &Path, format: &str) -> bool {
    let extension = path
        .extension()
        .and_then(|extension| extension.to_str())
        .map(str::to_ascii_lowercase);
    match format.to_ascii_lowercase().as_str() {
        "auto" => matches!(extension.as_deref(), Some("json" | "jsonc")),
        "json" | "jsonc" => matches!(extension.as_deref(), Some("json" | "jsonc")),
        _ => false,
    }
}

fn validate_format(format: &str) -> Result<(), CliError> {
    match format.to_ascii_lowercase().as_str() {
        "auto" | "json" | "jsonc" => Ok(()),
        other => Err(CliError::Tool(format!(
            "unsupported config format `{other}`; xray-rust supports JSON and JSONC configuration input"
        ))),
    }
}

fn read_source(source: &ConfigSource) -> Result<(String, String), CliError> {
    match source {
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

pub fn load(args: &RunArgs, options: ParseOptions) -> Result<LoadedRunConfig, CliError> {
    validate_format(&args.format)?;
    let sources = resolve_sources(args)?;
    let docs = sources
        .iter()
        .map(read_source)
        .collect::<Result<Vec<_>, _>>()?;
    let dirs = geodata_dirs(&sources);

    let raw = if docs.len() == 1 {
        docs[0].1.clone()
    } else {
        let mut merged: Option<Value> = None;
        for (index, (name, text)) in docs.iter().enumerate() {
            let value = parse_json_document(name, text)?;
            if index == 0 {
                merged = Some(value);
            } else if let Some(base) = merged.as_mut() {
                merge_document(base, value, name)?;
            }
        }
        let merged = merged.expect("at least one config document");
        let raw = serde_json::to_string(&merged).map_err(|error| {
            CliError::Tool(format!("failed to serialize merged config: {error}"))
        })?;
        raw
    };

    let parsed = if options.legacy_config {
        xray_config::parse_xray_json_with_geodata_dirs_and_options(&raw, &dirs, options)
    } else {
        xray_config::parse_xray_json_with_geodata_dirs(&raw, &dirs)
    }
    .map_err(|error| CliError::ConfigParse(crate::format_diagnostics(&error.diagnostics)))?;

    Ok(LoadedRunConfig {
        config: parsed.config,
        diagnostics: parsed.diagnostics,
    })
}

pub fn dump(args: &RunArgs) -> Result<String, CliError> {
    validate_format(&args.format)?;
    let sources = resolve_sources(args)?;
    let docs = sources
        .iter()
        .map(read_source)
        .collect::<Result<Vec<_>, _>>()?;
    let mut merged: Option<Value> = None;
    for (index, (name, text)) in docs.iter().enumerate() {
        let value = parse_json_document(name, text)?;
        if index == 0 {
            merged = Some(value);
        } else if let Some(base) = merged.as_mut() {
            merge_document(base, value, name)?;
        }
    }
    let merged = merged.expect("at least one config document");
    serde_json::to_string_pretty(&merged)
        .map(|text| format!("{text}\n"))
        .map_err(|error| CliError::Tool(format!("failed to serialize merged config: {error}")))
}

fn parse_json_document(name: &str, raw: &str) -> Result<Value, CliError> {
    let stripped = xray_config::strip_json_comments(raw);
    serde_json::from_str(&stripped)
        .map_err(|error| CliError::Tool(format!("failed to parse config `{name}`: {error}")))
}

fn merge_document(base: &mut Value, next: Value, file_name: &str) -> Result<(), CliError> {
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

/// Updates an entry with the same non-empty `tag`; otherwise appends it or,
/// for outbounds, returns false so the caller can prepend it as Xray does.
fn merge_tagged_array_entry(
    base: &mut Vec<Value>,
    entry: &Value,
    allow_prepend: bool,
    tail: bool,
) -> bool {
    let tag = entry.get("tag").and_then(Value::as_str);
    if let Some(tag) = tag {
        if let Some(existing) = base
            .iter_mut()
            .find(|candidate| candidate.get("tag").and_then(Value::as_str) == Some(tag))
        {
            *existing = entry.clone();
            return true;
        }
    }
    if allow_prepend && !tail {
        false
    } else {
        base.push(entry.clone());
        true
    }
}

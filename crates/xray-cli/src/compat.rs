//! Command names and usage from Xray-core cb0b20e (MPL-2.0).
//! Refresh with scripts/check-cli-oracle.py. Help describes the reference
//! contract; actual execution is always dispatched to the typed Rust parser.
use super::{split_flag, tools, CliError};
use std::{collections::BTreeMap, sync::LazyLock};

static HELP: LazyLock<BTreeMap<String, String>> = LazyLock::new(|| {
    serde_json::from_str(include_str!("xray-help.json")).expect("validated CLI catalog")
});

fn render(text: &str) -> String {
    text.replace("xray ", "xray-rust ")
}

pub fn help(topic: &[String]) -> Result<String, CliError> {
    let mut path = String::new();
    for word in topic {
        let next = format!("{path} {word}");
        if word.is_empty() || word.contains(' ') || !HELP.contains_key(next.trim_start()) {
            let suffix = if path.is_empty() {
                String::new()
            } else {
                format!(" {path}")
            };
            return Err(CliError::InvalidArguments(format!(
                "xray-rust help {}: unknown help topic. Run 'xray-rust help{suffix}'.",
                topic.join(" ")
            )));
        }
        path = next.trim_start().to_owned();
    }
    Ok(render(&HELP[&path]))
}

fn usage(path: &str, reason: &str) -> CliError {
    let line = HELP[path].lines().next().unwrap();
    CliError::InvalidArguments(format!(
        "{reason}{}\nRun 'xray-rust help {path}' for details.",
        render(line)
    ))
}

// The Go flag package consumes the next token even when it starts with
// a dash, except for booleans. Keep Albedo-only flags separate.
fn flags(path: &str) -> (&'static str, &'static str) {
    match path {
        "run" => (
            "c config confdir format control-socket",
            "test dump legacy-config",
        ),
        "uuid" | "wg" | "mldsa65" | "mlkem768" => ("i", ""),
        "x25519" => ("i", "std-encoding"),
        "base64 encode" | "base64 decode" => ("", "gzip"),
        "tls cert" => ("domain name org file expire", "ca json"),
        "tls hash" => ("cert", ""),
        "tls ping" => ("ip", ""),
        "tls ech" => ("serverName server-name i", "pem"),
        "convert pb" => ("o outpbfile", "d debug t type"),
        "convert json" => ("", "t type"),
        "api stats" => ("name", "reset"),
        "api statsquery" => ("pattern", "reset"),
        "api statsonline" => ("email", ""),
        "api statsonlineiplist" => ("email", "all include-traffic reset"),
        "api bo" => ("b balancer", "r remove clear"),
        "api lsi" => ("isOnlyTags", ""),
        "api inbounduser" => ("tag email", ""),
        "api inboundusercount" | "api rmu" => ("tag", ""),
        "api adrules" => ("", "append"),
        "api sib" => ("inbound outbound ruletag", "reset"),
        _ => ("", ""),
    }
}

pub fn prepare(args: &mut Vec<String>) -> Result<(), CliError> {
    let Some(first) = args.get(1) else {
        return Ok(());
    };
    match first.as_str() {
        "config" | "help" | "--version" | "-version" => return Ok(()),
        "--help" | "-help" | "-h" | "--h" => {
            args.truncate(2);
            args[1] = "help".into();
            return Ok(());
        }
        _ if first.starts_with('-') => args.insert(1, "run".into()),
        _ => {}
    }
    let mut path = args[1].clone();
    let mut offset = 2;
    if matches!(path.as_str(), "api" | "tls" | "base64" | "convert") {
        let Some(sub) = args.get(2) else {
            return Err(CliError::InvalidArguments(
                render(&HELP[&path]).trim_end_matches('\n').to_owned(),
            ));
        };
        if sub == "help" {
            args.swap(1, 2);
            return Ok(());
        }
        if path == "api"
            && matches!(
                sub.as_str(),
                "status"
                    | "connections"
                    | "routing"
                    | "close-connection"
                    | "network-changed"
                    | "probe"
                    | "rebind"
            )
        {
            return Ok(());
        }
        path = format!("{path} {sub}");
        offset += 1;
    }
    if !HELP.contains_key(&path)
        || args[1..offset]
            .iter()
            .any(|a| a.is_empty() || a.contains(' '))
    {
        let suffix = if offset == 3 {
            format!(" {}", args[1])
        } else {
            String::new()
        };
        return Err(CliError::InvalidArguments(format!(
            "xray-rust {path}: unknown command\nRun 'xray-rust help{suffix}' for usage."
        )));
    }
    let (values, switches) = flags(&path);
    let api = path.starts_with("api ");
    let mut i = offset;
    while i < args.len() {
        let raw = &args[i];
        if raw == "--" || raw == "-" || !raw.starts_with('-') {
            if !api
                && !path.starts_with("convert ")
                && !path.starts_with("base64 ")
                && path != "tls ping"
            {
                args.truncate(i);
            }
            break;
        }
        let (name, value) = split_flag(raw);
        if name.starts_with('-') || name.is_empty() {
            return Err(usage(&path, &format!("bad flag syntax: {raw}\n")));
        }
        if matches!(name, "h" | "help") {
            return Err(usage(&path, ""));
        }
        if switches.split_whitespace().any(|s| s == name) || (api && name == "json") {
            if let Some(v) = value {
                if tools::parse_bool_flag(v).is_err() {
                    return Err(usage(
                        &path,
                        &format!("invalid boolean value {v:?} for -{name}: parse error\n"),
                    ));
                }
            }
        } else if values.split_whitespace().any(|s| s == name)
            || (api && matches!(name, "s" | "server" | "control-socket" | "t" | "timeout"))
        {
            if value.is_none() {
                i += 1;
                if i == args.len() {
                    return Err(usage(&path, &format!("flag needs an argument: -{name}\n")));
                }
            }
        } else {
            return Err(usage(
                &path,
                &format!("flag provided but not defined: -{name}\n"),
            ));
        }
        i += 1;
    }
    Ok(())
}

//! Application-level configuration in the pinned Xray schema.
use super::{fail, msg, CliError, DynamicMessage, Json, MapKey, Value};
use serde::Deserialize;
use serde_json::json;
use std::collections::BTreeMap;

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub(super) struct Log {
    access: String,
    error: String,
    #[serde(alias = "loglevel")]
    log_level: String,
    dns_log: bool,
    mask_address: String,
}

pub(super) fn log(input: Option<Log>) -> Result<DynamicMessage, CliError> {
    let l = input.unwrap_or_else(|| Log {
        access: "none".into(),
        ..Log::default()
    });
    let level = match l.log_level.to_ascii_lowercase().as_str() {
        "none" => 0,
        "error" => 1,
        "info" => 3,
        "debug" => 4,
        _ => 2,
    };
    let target = |s: String| {
        let (kind, path) = match s.as_str() {
            "none" => (0, String::new()),
            "" => (1, String::new()),
            _ => (2, s),
        };
        (
            Value::EnumNumber(if level == 0 { 0 } else { kind }),
            Value::String(path),
        )
    };
    let (access, a) = target(l.access);
    let (error, e) = target(l.error);
    msg(
        "xray.app.log.Config",
        [
            ("error_log_type", error),
            ("error_log_level", Value::EnumNumber(level)),
            ("error_log_path", e),
            ("access_log_type", access),
            ("access_log_path", a),
            ("enable_dns_log", Value::Bool(l.dns_log)),
            ("mask_address", Value::String(l.mask_address)),
        ],
    )
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(super) struct Policy {
    levels: BTreeMap<u32, Level>,
    system: Option<System>,
}
#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
struct Level {
    handshake: Option<u32>,
    conn_idle: Option<u32>,
    uplink_only: Option<u32>,
    downlink_only: Option<u32>,
    stats_user_uplink: bool,
    stats_user_downlink: bool,
    stats_user_online: bool,
    buffer_size: Option<i32>,
}
#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
struct System {
    stats_inbound_uplink: bool,
    stats_inbound_downlink: bool,
    stats_outbound_uplink: bool,
    stats_outbound_downlink: bool,
}

fn level(p: Level) -> Result<Value, CliError> {
    let mut time = msg("xray.app.policy.Policy.Timeout", [])?;
    for (field, seconds) in [
        ("handshake", p.handshake),
        ("connection_idle", p.conn_idle),
        ("uplink_only", p.uplink_only),
        ("downlink_only", p.downlink_only),
    ] {
        if let Some(n) = seconds {
            time.set_field_by_name(
                field,
                Value::Message(msg("xray.app.policy.Second", [("value", Value::U32(n))])?),
            );
        }
    }
    let stats = msg(
        "xray.app.policy.Policy.Stats",
        [
            ("user_uplink", Value::Bool(p.stats_user_uplink)),
            ("user_downlink", Value::Bool(p.stats_user_downlink)),
            ("user_online", Value::Bool(p.stats_user_online)),
        ],
    )?;
    let mut policy = msg(
        "xray.app.policy.Policy",
        [
            ("timeout", Value::Message(time)),
            ("stats", Value::Message(stats)),
        ],
    )?;
    if let Some(kib) = p.buffer_size {
        let bytes = if kib < 0 {
            -1
        } else {
            kib.checked_mul(1024)
                .ok_or_else(|| fail("policy bufferSize exceeds int32 byte range"))?
        };
        policy.set_field_by_name(
            "buffer",
            Value::Message(msg(
                "xray.app.policy.Policy.Buffer",
                [("connection", Value::I32(bytes))],
            )?),
        );
    }
    Ok(Value::Message(policy))
}

pub(super) fn policy(p: Policy) -> Result<DynamicMessage, CliError> {
    let mut levels = std::collections::HashMap::new();
    for (n, item) in p.levels {
        levels.insert(MapKey::U32(n), level(item)?);
    }
    let mut policy = msg("xray.app.policy.Config", [("level", Value::Map(levels))])?;
    if let Some(sys) = p.system {
        let stats = msg(
            "xray.app.policy.SystemPolicy.Stats",
            [
                ("inbound_uplink", Value::Bool(sys.stats_inbound_uplink)),
                ("inbound_downlink", Value::Bool(sys.stats_inbound_downlink)),
                ("outbound_uplink", Value::Bool(sys.stats_outbound_uplink)),
                (
                    "outbound_downlink",
                    Value::Bool(sys.stats_outbound_downlink),
                ),
            ],
        )?;
        policy.set_field_by_name(
            "system",
            Value::Message(msg(
                "xray.app.policy.SystemPolicy",
                [("stats", Value::Message(stats))],
            )?),
        );
    }
    Ok(policy)
}

fn restore_stats(stats: &Json, out: &mut Json) {
    if let Some(fields) = stats.as_object() {
        for (key, value) in fields {
            let mut field = key.clone();
            field[..1].make_ascii_uppercase();
            out[format!("stats{field}")] = value.clone();
        }
    }
}

pub(super) fn restore(app: &Json, root: &mut Json) -> Result<(), CliError> {
    match app["_TypedMessage_"].as_str() {
        Some("xray.app.log.Config") => {
            let mut log = json!({});
            for key in ["access", "error"] {
                let path = &app[format!("{key}LogPath")];
                if path.is_string() {
                    log[key] = path.clone();
                } else if app[format!("{key}LogType")].is_null() {
                    log[key] = json!("none");
                }
            }
            log["loglevel"] = json!(app["errorLogLevel"]
                .as_str()
                .unwrap_or("none")
                .to_ascii_lowercase());
            if let Some(dns) = app.get("enableDnsLog") {
                log["dnsLog"] = dns.clone();
            }
            if let Some(mask) = app.get("maskAddress") {
                log["maskAddress"] = mask.clone();
            }
            if log != json!({"access":"none","loglevel":"warning"}) {
                root["log"] = log;
            }
        }
        Some("xray.app.dns.Config") => root["dns"] = super::dns::restore(app)?,
        Some("xray.core.app.observatory.Config") => {
            root["observatory"] = super::routing::restore_observatory(app.clone())?
        }
        Some("xray.core.app.observatory.burst.Config") => {
            root["burstObservatory"] = super::routing::restore_burst(app.clone())?
        }
        Some("xray.app.router.Config") => root["routing"] = super::routing::restore(app)?,
        Some("xray.app.commander.Config") => {
            let mut services = Vec::new();
            for service in app["service"].as_array().into_iter().flatten() {
                let name = SERVICES
                    .iter()
                    .find(|(_, ty)| service["_TypedMessage_"] == *ty)
                    .ok_or_else(|| fail("unsupported API service"))?
                    .0;
                services.push(name);
            }
            root["api"] = json!({"tag":app["tag"],"listen":app["listen"].as_str().unwrap_or_default(),"services":services});
        }
        Some("xray.app.stats.Config") => root["stats"] = json!({}),
        Some("xray.app.policy.Config") => {
            let mut policy = json!({});
            if let Some(levels) = app["level"].as_object() {
                for (id, source) in levels {
                    let mut l = json!({});
                    for key in ["handshake", "connectionIdle", "uplinkOnly", "downlinkOnly"] {
                        if let Some(seconds) = source["timeout"].get(key) {
                            l[if key == "connectionIdle" {
                                "connIdle"
                            } else {
                                key
                            }] = json!(seconds["value"].as_u64().unwrap_or(0));
                        }
                    }
                    if let Some(b) = source.get("buffer") {
                        let bytes = b["connection"].as_i64().unwrap_or(0);
                        l["bufferSize"] = json!(if bytes < 0 { -1 } else { bytes / 1024 });
                    }
                    restore_stats(&source["stats"], &mut l);
                    policy["levels"][id] = l;
                }
            }
            if let Some(sys) = app.get("system") {
                policy["system"] = json!({});
                restore_stats(&sys["stats"], &mut policy["system"]);
            }
            root["policy"] = policy;
        }
        Some(
            "xray.app.dispatcher.Config"
            | "xray.app.proxyman.InboundConfig"
            | "xray.app.proxyman.OutboundConfig",
        ) => {}
        _ => return Err(fail("unsupported protobuf application")),
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Api {
    tag: String,
    #[serde(default)]
    listen: String,
    #[serde(default)]
    services: Vec<String>,
}
const SERVICES: [(&str, &str); 5] = [
    ("HandlerService", "xray.app.proxyman.command.Config"),
    ("RoutingService", "xray.app.router.command.Config"),
    ("StatsService", "xray.app.stats.command.Config"),
    ("LoggerService", "xray.app.log.command.Config"),
    (
        "ObservatoryService",
        "xray.core.app.observatory.command.Config",
    ),
];
pub(super) fn api(config: Api) -> Result<DynamicMessage, CliError> {
    if config.tag.is_empty() {
        return Err(fail("API tag cannot be empty"));
    }
    let mut services = Vec::new();
    for name in config.services {
        let ty = SERVICES
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(&name))
            .ok_or_else(|| fail("unsupported API service"))?
            .1;
        services.push(super::pack(msg(ty, [])?)?);
    }
    msg(
        "xray.app.commander.Config",
        [
            ("tag", Value::String(config.tag)),
            ("listen", Value::String(config.listen)),
            ("service", Value::List(services)),
        ],
    )
}

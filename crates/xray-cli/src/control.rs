//! Local control plane for a running `xray-rust` process.
//!
//! The transport is a line-delimited JSON protocol over a Unix domain socket
//! created by `xray-rust run --control-socket <path>` (or the
//! `XRAY_CONTROL_SOCKET` environment variable). The socket is local-only:
//! it is never a TCP listener and is removed on graceful shutdown. This is a
//! client-control subset of the Xray `api` surface. The optional gRPC
//! monitoring server is independent of this Unix listener.

#[cfg(unix)]
use std::sync::Arc;
use std::{
    path::{Path, PathBuf},
    time::Duration,
};

#[cfg(unix)]
use serde::Deserialize;
use serde_json::{json, Value};
#[cfg(unix)]
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader, BufWriter},
    net::{UnixListener, UnixStream},
    sync::watch,
    task::JoinSet,
    time::timeout,
};
#[cfg(unix)]
use xray_core_rs::{
    ConnectionId, Core, CoreState, OutboundHealthFailure, OutboundHealthState, OutboundNodeKind,
    OutboundProbeError, OutboundProbeOutcome, StartupProbeOptions,
};
#[cfg(unix)]
use xray_routing::{Network, TargetAddr};

use crate::CliError;

#[cfg(unix)]
const MAX_REQUEST_BYTES: usize = 64 * 1024;
#[cfg(unix)]
const CLIENT_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApiCommand {
    Status,
    Stats {
        name: Option<String>,
        reset: bool,
    },
    SystemStats,
    ListInbounds {
        only_tags: bool,
    },
    ListOutbounds,
    BalancerInfo {
        tags: Vec<String>,
    },
    BalancerOverride {
        group: String,
        outbound: Option<String>,
        clear: bool,
    },
    Connections,
    Routing,
    CloseConnection {
        id: u64,
    },
    NetworkChanged,
    Probe {
        url: String,
        outbound: Option<String>,
        timeout_ms: u64,
    },
    Rebind {
        kind: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiInvocation {
    pub socket: Option<PathBuf>,
    pub timeout: Duration,
    pub command: ApiCommand,
}

pub fn default_control_socket() -> Option<PathBuf> {
    std::env::var_os("XRAY_CONTROL_SOCKET").map(PathBuf::from)
}

#[cfg(unix)]
#[derive(Debug, Deserialize)]
#[serde(tag = "command", rename_all = "kebab-case")]
enum ControlRequest {
    Status,
    Stats {
        #[serde(default)]
        name: Option<String>,
        #[serde(default)]
        reset: bool,
    },
    Statssys,
    Lsi {
        #[serde(default)]
        only_tags: bool,
    },
    Lso,
    Bi {
        #[serde(default)]
        tags: Vec<String>,
    },
    Bo {
        group: String,
        #[serde(default)]
        outbound: Option<String>,
        #[serde(default)]
        clear: bool,
    },
    Connections,
    Routing,
    CloseConnection {
        id: u64,
    },
    NetworkChanged,
    Probe {
        url: String,
        #[serde(default)]
        outbound: Option<String>,
        #[serde(default = "default_probe_timeout_ms")]
        timeout_ms: u64,
    },
    Rebind {
        kind: String,
    },
}

#[cfg(unix)]
fn default_probe_timeout_ms() -> u64 {
    5_000
}

fn request_from_command(command: &ApiCommand) -> Value {
    match command {
        ApiCommand::Status => json!({"command": "status"}),
        ApiCommand::Stats { name, reset } => {
            json!({"command": "stats", "name": name, "reset": reset})
        }
        ApiCommand::SystemStats => json!({"command": "statssys"}),
        ApiCommand::ListInbounds { only_tags } => {
            json!({"command": "lsi", "only_tags": only_tags})
        }
        ApiCommand::ListOutbounds => json!({"command": "lso"}),
        ApiCommand::BalancerInfo { tags } => json!({"command": "bi", "tags": tags}),
        ApiCommand::BalancerOverride {
            group,
            outbound,
            clear,
        } => json!({"command": "bo", "group": group, "outbound": outbound, "clear": clear}),
        ApiCommand::Connections => json!({"command": "connections"}),
        ApiCommand::Routing => json!({"command": "routing"}),
        ApiCommand::CloseConnection { id } => {
            json!({"command": "close-connection", "id": id})
        }
        ApiCommand::NetworkChanged => json!({"command": "network-changed"}),
        ApiCommand::Probe {
            url,
            outbound,
            timeout_ms,
        } => {
            json!({"command": "probe", "url": url, "outbound": outbound, "timeout_ms": timeout_ms})
        }
        ApiCommand::Rebind { kind } => json!({"command": "rebind", "kind": kind}),
    }
}

pub async fn execute_api(invocation: &ApiInvocation) -> Result<(), CliError> {
    let request = request_from_command(&invocation.command);
    let response = send_request(invocation.socket.as_deref(), invocation.timeout, &request).await?;
    let value: Value = response;
    let pretty = serde_json::to_string_pretty(&value)
        .map_err(|error| CliError::Tool(format!("failed to format response: {error}")))?;
    println!("{pretty}");
    Ok(())
}

#[cfg(not(unix))]
async fn send_request(
    _socket: Option<&Path>,
    _timeout: Duration,
    _request: &Value,
) -> Result<Value, CliError> {
    Err(CliError::Tool(
        "local control-plane sockets require a Unix host".to_owned(),
    ))
}

#[cfg(unix)]
async fn send_request(
    socket: Option<&Path>,
    timeout_duration: Duration,
    request: &Value,
) -> Result<Value, CliError> {
    let path = socket.ok_or_else(|| {
        CliError::Tool(
            "no local control socket specified; pass --server/--control-socket or set XRAY_CONTROL_SOCKET"
                .to_owned(),
        )
    })?;
    let stream = tokio::time::timeout(timeout_duration, UnixStream::connect(path))
        .await
        .map_err(|_| {
            CliError::Tool(format!(
                "timed out dialing local control socket `{}`",
                path.display()
            ))
        })?
        .map_err(|error| {
            CliError::Tool(format!(
                "failed to dial local control socket `{}`: {error}",
                path.display()
            ))
        })?;
    let (reader, mut writer) = stream.into_split();
    let mut line = serde_json::to_string(request)
        .map_err(|error| CliError::Tool(format!("failed to encode request: {error}")))?;
    line.push('\n');
    writer
        .write_all(line.as_bytes())
        .await
        .map_err(|error| CliError::Tool(format!("failed to send control request: {error}")))?;
    writer
        .flush()
        .await
        .map_err(|error| CliError::Tool(format!("failed to send control request: {error}")))?;
    let mut reader = BufReader::new(reader.take(4 * 1024 * 1024 + 1));
    let mut response_line = String::new();
    tokio::time::timeout(
        timeout_duration.saturating_add(request_timeout_extra(request)),
        reader.read_line(&mut response_line),
    )
    .await
    .map_err(|_| CliError::Tool("timed out waiting for control response".to_owned()))?
    .map_err(|error| CliError::Tool(format!("failed to read control response: {error}")))?;
    if response_line.len() > 4 * 1024 * 1024 {
        return Err(CliError::Tool("control response is too large".to_owned()));
    }
    let response: Value = serde_json::from_str(&response_line)
        .map_err(|error| CliError::Tool(format!("invalid control response: {error}")))?;
    match response.get("ok").and_then(Value::as_bool) {
        Some(true) => Ok(response.get("result").cloned().unwrap_or(Value::Null)),
        Some(false) => Err(CliError::Tool(
            response
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("control request failed")
                .to_owned(),
        )),
        None => Err(CliError::Tool(
            "invalid control response envelope".to_owned(),
        )),
    }
}

#[cfg(unix)]
fn request_timeout_extra(request: &Value) -> Duration {
    if request.get("command").and_then(Value::as_str) == Some("probe") {
        let ms = request
            .get("timeout_ms")
            .and_then(Value::as_u64)
            .unwrap_or(5_000);
        Duration::from_millis(ms.min(60_000))
    } else {
        Duration::ZERO
    }
}

#[cfg(unix)]
#[derive(Debug, Clone)]
pub struct ControlMetadata {
    pub inbounds: Vec<Value>,
    pub pid: u32,
}

#[cfg(unix)]
impl ControlMetadata {
    pub fn new(config: &xray_config::CoreConfig) -> Self {
        let inbounds = config
            .inbounds
            .iter()
            .map(|inbound| {
                json!({
                    "tag": inbound.tag,
                    "protocol": inbound_protocol_name(&inbound.protocol),
                    "listen": inbound.listen,
                    "port": inbound.port,
                })
            })
            .collect();
        Self {
            inbounds,
            pid: std::process::id(),
        }
    }
}

#[cfg(unix)]
fn inbound_protocol_name(protocol: &xray_config::InboundProtocol) -> &'static str {
    match protocol {
        xray_config::InboundProtocol::Tproxy(_) => "tproxy",
        xray_config::InboundProtocol::Forward(_) => "dokodemo-door",
        xray_config::InboundProtocol::Socks(_) => "socks",
        xray_config::InboundProtocol::Http(_) => "http",
        xray_config::InboundProtocol::Tun => "tun",
    }
}

#[cfg(unix)]
struct ControlContext {
    core: Arc<Core>,
    metadata: ControlMetadata,
}

#[cfg(unix)]
pub async fn bind_listener(path: &Path) -> Result<UnixListener, CliError> {
    if let Ok(metadata) = std::fs::symlink_metadata(path) {
        use std::os::unix::fs::FileTypeExt as _;
        if !metadata.file_type().is_socket() {
            return Err(CliError::Tool(format!(
                "control socket path `{}` exists and is not a socket",
                path.display()
            )));
        }
        use std::os::unix::fs::MetadataExt as _;
        // Only a refused connection indicates a stale listener. A full
        // backlog, permission error or timeout must leave the path alone.
        let refused = matches!(
            timeout(Duration::from_secs(1), UnixStream::connect(path)).await,
            Ok(Err(ref error)) if error.kind() == std::io::ErrorKind::ConnectionRefused
        );
        if !refused
            || !std::fs::symlink_metadata(path)
                .is_ok_and(|now| (now.dev(), now.ino()) == (metadata.dev(), metadata.ino()))
        {
            return Err(CliError::Tool(format!(
                "control socket is in use: {}",
                path.display()
            )));
        }
        std::fs::remove_file(path).map_err(|error| {
            CliError::Tool(format!(
                "failed to remove stale control socket `{}`: {error}",
                path.display()
            ))
        })?;
    }
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|error| {
                CliError::Tool(format!(
                    "failed to create control socket directory `{}`: {error}",
                    parent.display()
                ))
            })?;
        }
    }
    let listener = UnixListener::bind(path).map_err(|error| {
        CliError::Tool(format!(
            "failed to bind control socket `{}`: {error}",
            path.display()
        ))
    })?;
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .map_err(|error| CliError::Tool(format!("cannot protect control socket: {error}")))?;
    Ok(listener)
}

#[cfg(unix)]
pub async fn serve(
    listener: UnixListener,
    core: Arc<Core>,
    metadata: ControlMetadata,
    mut cancel: watch::Receiver<bool>,
) {
    let context = Arc::new(ControlContext { core, metadata });
    let mut clients = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            _ = cancel.changed() => break,
            accepted = listener.accept(), if clients.len() < 32 => match accepted {
                Ok((stream, _)) => {
                    let context = Arc::clone(&context);
                    clients.spawn(async move {
                        handle_client(stream, context).await;
                    });
                }
                Err(error) => {
                    eprintln!("warning: local control accept failed: {error}");
                    break;
                }
            },
            Some(_) = clients.join_next(), if !clients.is_empty() => {}
        }
    }
    clients.abort_all();
    while clients.join_next().await.is_some() {}
}

#[cfg(unix)]
async fn handle_client(stream: UnixStream, context: Arc<ControlContext>) {
    let (reader, writer) = stream.into_split();
    let mut reader = BufReader::new(reader);
    let mut writer = BufWriter::new(writer);
    loop {
        let mut line = Vec::new();
        loop {
            let available = match timeout(CLIENT_IDLE_TIMEOUT, reader.fill_buf()).await {
                Ok(Ok(available)) => available,
                _ => return,
            };
            if available.is_empty() {
                if line.is_empty() {
                    return;
                }
                line.push(b'\n');
                break;
            }
            if let Some(position) = available.iter().position(|byte| *byte == b'\n') {
                if line.len() + position > MAX_REQUEST_BYTES {
                    let response = err("control request exceeds 64 KiB");
                    let mut encoded = serde_json::to_string(&response).unwrap_or_default();
                    encoded.push('\n');
                    let _ = writer.write_all(encoded.as_bytes()).await;
                    let _ = writer.flush().await;
                    return;
                }
                line.extend_from_slice(&available[..position]);
                reader.consume(position + 1);
                break;
            }
            let length = available.len();
            if line.len() + length > MAX_REQUEST_BYTES {
                let response = err("control request exceeds 64 KiB");
                let mut encoded = serde_json::to_string(&response).unwrap_or_default();
                encoded.push('\n');
                let _ = writer.write_all(encoded.as_bytes()).await;
                let _ = writer.flush().await;
                return;
            }
            line.extend_from_slice(available);
            reader.consume(length);
        }
        if line.iter().all(|byte| byte.is_ascii_whitespace()) {
            continue;
        }
        let response = match serde_json::from_slice::<ControlRequest>(&line) {
            Ok(request) => process_request(&context, request).await,
            Err(error) => err(format!("invalid control request: {error}")),
        };
        let mut encoded = match serde_json::to_string(&response) {
            Ok(encoded) => encoded,
            Err(error) => {
                eprintln!("warning: failed to encode local control response: {error}");
                break;
            }
        };
        encoded.push('\n');
        if writer.write_all(encoded.as_bytes()).await.is_err() || writer.flush().await.is_err() {
            break;
        }
    }
}

#[cfg(unix)]
fn ok(result: Value) -> Value {
    json!({"ok": true, "result": result})
}

#[cfg(unix)]
fn err(message: impl Into<String>) -> Value {
    json!({"ok": false, "error": message.into()})
}

#[cfg(unix)]
async fn process_request(context: &ControlContext, request: ControlRequest) -> Value {
    let core = &context.core;
    match request {
        ControlRequest::Status => {
            let state = match core.state() {
                CoreState::Created => "created",
                CoreState::Running => "running",
                CoreState::Stopped => "stopped",
            };
            ok(json!({
                "schemaVersion": 1,
                "state": state,
                "pid": context.metadata.pid,
                "version": env!("CARGO_PKG_VERSION"),
                "reference": crate::tools::REFERENCE_XRAY_CORE_VERSION,
            }))
        }
        ControlRequest::Stats { name, reset } => {
            if reset {
                return err("stats reset is not supported by this core");
            }
            match name.as_deref().filter(|name| !name.is_empty()) {
                Some(name) => match named_stat(core, name) {
                    Ok(value) => ok(json!({"schemaVersion": 1, "name": name, "value": value})),
                    Err(error) => err(error),
                },
                None => ok(combined_stats(core).await),
            }
        }
        ControlRequest::Statssys => ok(system_stats(core).await),
        ControlRequest::Lsi { only_tags } => {
            let mut inbounds = ControlMetadata::new(&core.live_config()).inbounds;
            let bound = core.live_bound_inbounds();
            for inbound in &mut inbounds {
                let tag = inbound
                    .get("tag")
                    .and_then(Value::as_str)
                    .filter(|tag| !tag.is_empty());
                if let Some(address) = bound
                    .iter()
                    .find(|b| b.tag.as_deref() == tag)
                    .map(|b| b.addr)
                {
                    inbound["address"] = Value::String(address.to_string());
                }
                if only_tags {
                    if let Some(object) = inbound.as_object_mut() {
                        object.retain(|key, _| key == "tag");
                    }
                }
            }
            ok(json!({"schemaVersion": 1, "inbounds": inbounds}))
        }
        ControlRequest::Lso => {
            let outbounds = core
                .live_outbound_graph()
                .nodes()
                .iter()
                .map(|node| {
                    json!({
                        "tag": node.tag(),
                        "kind": outbound_kind_name(node.kind()),
                    })
                })
                .collect::<Vec<_>>();
            ok(json!({"schemaVersion": 1, "outbounds": outbounds}))
        }
        ControlRequest::Bi { tags } => match balancer_info(core, &tags) {
            Ok(value) => ok(value),
            Err(error) => err(error),
        },
        ControlRequest::Bo {
            group,
            outbound,
            clear,
        } => {
            if clear {
                match core.clear_outbound_selector_override(&group) {
                    Ok(revision) => ok(json!({
                        "schemaVersion": 1,
                        "group": group,
                        "overrideTag": Value::Null,
                        "revision": revision,
                    })),
                    Err(error) => err(error.to_string()),
                }
            } else {
                let Some(outbound) = outbound.filter(|tag| !tag.is_empty()) else {
                    return err("outbound target not specified");
                };
                match core.set_outbound_selector_override(&group, &outbound) {
                    Ok(revision) => ok(json!({
                        "schemaVersion": 1,
                        "group": group,
                        "overrideTag": outbound,
                        "revision": revision,
                    })),
                    Err(error) => err(error.to_string()),
                }
            }
        }
        ControlRequest::Connections => ok(connection_snapshot_json(core)),
        ControlRequest::Routing => ok(routing_snapshot_json(core)),
        ControlRequest::CloseConnection { id } => {
            let Some(connection_id) = ConnectionId::from_raw(id) else {
                return err("connection id must be non-zero");
            };
            match core.close_connection(connection_id) {
                Ok(revision) => ok(json!({"schemaVersion": 1, "id": id, "revision": revision})),
                Err(error) => err(error.to_string()),
            }
        }
        ControlRequest::NetworkChanged => {
            let report = core.network_changed();
            ok(json!({
                "schemaVersion": 1,
                "wireguard": report.wireguard,
                "quic": report.quic,
            }))
        }
        ControlRequest::Rebind { kind } => match kind.as_str() {
            "wireguard" => ok(json!({
                "schemaVersion": 1,
                "kind": "wireguard",
                "requested": core.rebind_wireguard(),
            })),
            "hysteria" => ok(json!({
                "schemaVersion": 1,
                "kind": "hysteria",
                "requested": core.rebind_hysteria(),
            })),
            "quic" => ok(json!({
                "schemaVersion": 1,
                "kind": "quic",
                "requested": core.rebind_quic(),
            })),
            _ => err("rebind kind must be one of wireguard, hysteria, quic"),
        },
        ControlRequest::Probe {
            url,
            outbound,
            timeout_ms,
        } => {
            let options = StartupProbeOptions {
                url,
                timeout: Duration::from_millis(timeout_ms),
                outbound_tag: outbound.filter(|tag| !tag.is_empty()),
            };
            match core.probe_outbound_url(options).await {
                Ok(OutboundProbeOutcome::Reachable { delay }) => ok(json!({
                    "schemaVersion": 1,
                    "outcome": "reachable",
                    "delayMs": delay.as_millis() as u64,
                })),
                Ok(OutboundProbeOutcome::Failed(failure)) => ok(json!({
                    "schemaVersion": 1,
                    "outcome": "failed",
                    "failure": health_failure_json(failure),
                })),
                Err(error) => {
                    let message = match error {
                        OutboundProbeError::NotRunning => "core is not running".to_owned(),
                        OutboundProbeError::Cancelled => {
                            "probe cancelled for core teardown".to_owned()
                        }
                        OutboundProbeError::CancelledInFlight => {
                            "probe cancelled by the host".to_owned()
                        }
                        other => other.to_string(),
                    };
                    err(message)
                }
            }
        }
    }
}

#[cfg(unix)]
async fn combined_stats(core: &Core) -> Value {
    let accounting = accounting_snapshot_json(core);
    let tun = tun_stats_json(&core.tun().stats().await);
    let mut value = json!({
        "schemaVersion": 1,
        "revision": accounting.get("revision").cloned().unwrap_or(Value::Null),
        "outbounds": accounting.get("outbounds").cloned().unwrap_or_else(|| json!([])),
        "tun": tun,
    });
    if let Some(object) = value.as_object_mut() {
        object.insert("schemaVersion".to_owned(), json!(1));
    }
    value
}

#[cfg(unix)]
async fn system_stats(core: &Core) -> Value {
    let tun = tun_stats_json(&core.tun().stats().await);
    json!({
        "schemaVersion": 1,
        "pid": std::process::id(),
        "state": match core.state() {
            CoreState::Created => "created",
            CoreState::Running => "running",
            CoreState::Stopped => "stopped",
        },
        "tun": tun,
    })
}

#[cfg(unix)]
fn named_stat(core: &Core, name: &str) -> Result<u64, String> {
    let parts = name.split(">>>").collect::<Vec<_>>();
    if parts.len() < 4 || parts[0] != "outbound" {
        return Err(format!("unknown statistics counter `{name}`"));
    }
    let tag = parts[1];
    let Some(accounting) = core
        .outbound_accounting_snapshot()
        .outbounds
        .into_iter()
        .find(|item| item.outbound_tag.as_deref() == Some(tag))
    else {
        if core.live_outbound_graph().node_for_tag(tag).is_some() {
            return Ok(0);
        }
        return Err(format!("unknown outbound statistics tag `{tag}`"));
    };
    match (parts[2], parts[3]) {
        ("traffic", "uplink") => Ok(accounting
            .uplink_bytes
            .saturating_add(accounting.active_uplink_bytes)),
        ("traffic", "downlink") => Ok(accounting
            .downlink_bytes
            .saturating_add(accounting.active_downlink_bytes)),
        ("connections", "opened") => Ok(accounting.opened_connections),
        ("connections", "completed") => Ok(accounting.completed_connections),
        ("connections", "hostClosed") => Ok(accounting.host_closed_connections),
        _ => Err(format!("unknown statistics counter `{name}`")),
    }
}

#[cfg(unix)]
fn balancer_info(core: &Core, tags: &[String]) -> Result<Value, String> {
    let selection = core.outbound_selection_snapshot();
    let groups = selection
        .groups
        .iter()
        .map(|group| {
            json!({
                "tag": group.tag,
                "candidates": group.candidates,
                "overrideTag": group.override_tag,
            })
        })
        .collect::<Vec<_>>();
    let selected = if tags.is_empty() {
        groups
    } else {
        tags.iter()
            .map(|tag| {
                groups
                    .iter()
                    .find(|group| group.get("tag").and_then(Value::as_str) == Some(tag.as_str()))
                    .cloned()
                    .ok_or_else(|| format!("balancer `{tag}` was not found"))
            })
            .collect::<Result<Vec<_>, _>>()?
    };
    let health = core
        .outbound_health_snapshot()
        .outbounds
        .into_iter()
        .map(|status| {
            let state = match status.state {
                OutboundHealthState::Unknown => "unknown",
                OutboundHealthState::Healthy => "healthy",
                OutboundHealthState::Unhealthy => "unhealthy",
            };
            json!({
                "tag": status.outbound_tag,
                "state": state,
                "delayMs": status.delay_ms,
                "lastTryUnixMs": status.last_try_unix_ms,
                "lastSeenUnixMs": status.last_seen_unix_ms,
                "consecutiveFailures": status.consecutive_failures,
                "lastFailure": status.last_failure.map(health_failure_json),
            })
        })
        .collect::<Vec<_>>();
    Ok(json!({
        "schemaVersion": 1,
        "revision": selection.revision,
        "groups": selected,
        "health": health,
    }))
}

#[cfg(unix)]
fn health_failure_json(failure: OutboundHealthFailure) -> Value {
    match failure {
        OutboundHealthFailure::Timeout => json!({"kind": "timeout"}),
        OutboundHealthFailure::Transport => json!({"kind": "transport"}),
        OutboundHealthFailure::Tls => json!({"kind": "tls"}),
        OutboundHealthFailure::Io => json!({"kind": "io"}),
        OutboundHealthFailure::MalformedHttpResponse => json!({"kind": "malformedHttpResponse"}),
        OutboundHealthFailure::HttpStatus(status) => {
            json!({"kind": "httpStatus", "status": status})
        }
    }
}

#[cfg(unix)]
pub fn accounting_snapshot_json(core: &Core) -> Value {
    let snapshot = core.outbound_accounting_snapshot();
    let outbounds = snapshot
        .outbounds
        .into_iter()
        .map(|accounting| {
            json!({
                "outboundTag": accounting.outbound_tag,
                "openedConnections": accounting.opened_connections,
                "completedConnections": accounting.completed_connections,
                "hostClosedConnections": accounting.host_closed_connections,
                "uplinkBytes": accounting.uplink_bytes,
                "downlinkBytes": accounting.downlink_bytes,
                "activeUplinkBytes": accounting.active_uplink_bytes,
                "activeDownlinkBytes": accounting.active_downlink_bytes,
            })
        })
        .collect::<Vec<_>>();
    json!({
        "schemaVersion": 1,
        "revision": snapshot.revision,
        "outbounds": outbounds,
    })
}

#[cfg(unix)]
pub fn connection_snapshot_json(core: &Core) -> Value {
    let snapshot = core.connection_snapshot();
    let connections = snapshot
        .connections
        .into_iter()
        .map(|connection| {
            let state = match connection.state {
                xray_core_rs::ConnectionState::Opening => "opening",
                xray_core_rs::ConnectionState::Active => "active",
            };
            let network = match connection.network {
                Network::Tcp => "tcp",
                Network::Udp => "udp",
            };
            let (address_type, address) = match connection.target.addr {
                TargetAddr::Ip(ip) => ("ip", ip.to_string()),
                TargetAddr::Domain(domain) => ("domain", domain),
            };
            json!({
                "id": connection.id.get(),
                "state": state,
                "inboundTag": connection.inbound_tag,
                "outboundTag": connection.outbound_tag,
                "network": network,
                "addressType": address_type,
                "address": address,
                "port": connection.target.port,
                "startedUnixMs": connection.started_unix_ms,
            })
        })
        .collect::<Vec<_>>();
    json!({
        "schemaVersion": 1,
        "revision": snapshot.revision,
        "connections": connections,
    })
}

#[cfg(unix)]
pub fn routing_snapshot_json(core: &Core) -> Value {
    let snapshot = core.routing_policy_snapshot();
    let domain_strategy = match snapshot.domain_strategy {
        xray_config::RoutingDomainStrategy::AsIs => "asIs",
        xray_config::RoutingDomainStrategy::IpIfNonMatch => "ipIfNonMatch",
        xray_config::RoutingDomainStrategy::IpOnDemand => "ipOnDemand",
    };
    json!({
        "schemaVersion": 1,
        "revision": snapshot.revision,
        "ruleCount": snapshot.rule_count,
        "domainStrategy": domain_strategy,
    })
}

#[cfg(unix)]
fn outbound_kind_name(kind: OutboundNodeKind) -> &'static str {
    match kind {
        OutboundNodeKind::Hysteria => "hysteria",
        OutboundNodeKind::Wireguard => "wireguard",
        OutboundNodeKind::Masque => "masque",
        OutboundNodeKind::Freedom => "freedom",
        OutboundNodeKind::Vless => "vless",
        OutboundNodeKind::Trojan => "trojan",
        OutboundNodeKind::Vmess => "vmess",
        OutboundNodeKind::Shadowsocks2022 => "shadowsocks",
        OutboundNodeKind::Dns => "dns",
        OutboundNodeKind::Blackhole => "blackhole",
        OutboundNodeKind::Loopback => "loopback",
        OutboundNodeKind::Socks => "socks",
        OutboundNodeKind::Http => "http",
        OutboundNodeKind::Selector => "balancer",
    }
}

#[cfg(unix)]
pub fn tun_stats_json(stats: &xray_tun::TunStats) -> Value {
    json!({
        "inboundPackets": stats.inbound_packets,
        "outboundPackets": stats.outbound_packets,
        "droppedPackets": stats.dropped_packets,
        "inboundDroppedPackets": stats.inbound_dropped_packets,
        "outboundDroppedPackets": stats.outbound_dropped_packets,
        "tcpStackToRemoteBytes": stats.tcp_stack_to_remote_bytes,
        "tcpRemoteWrittenBytes": stats.tcp_remote_written_bytes,
        "tcpRemoteReadBytes": stats.tcp_remote_read_bytes,
        "tcpBackpressureEvents": stats.tcp_backpressure_events,
        "tcpStackToRemoteBackpressureEvents": stats.tcp_stack_to_remote_backpressure_events,
        "tcpRemoteToStackBackpressureEvents": stats.tcp_remote_to_stack_backpressure_events,
        "tcpRemoteWriteBatches": stats.tcp_remote_write_batches,
        "tcpRemoteWriteBatchMessages": stats.tcp_remote_write_batch_messages,
        "tcpRemoteWriteBatchMaxMessages": stats.tcp_remote_write_batch_max_messages,
        "tcpRemoteWriteBatchMaxBytes": stats.tcp_remote_write_batch_max_bytes,
        "tcpRemoteWriteWaitEvents": stats.tcp_remote_write_wait_events,
        "tcpRemoteWriteWaitMsTotal": stats.tcp_remote_write_wait_ms_total,
        "tcpRemoteWriteWaitMsMax": stats.tcp_remote_write_wait_ms_max,
        "tcpRemoteFlushWaitEvents": stats.tcp_remote_flush_wait_events,
        "tcpRemoteFlushWaitMsTotal": stats.tcp_remote_flush_wait_ms_total,
        "tcpRemoteFlushWaitMsMax": stats.tcp_remote_flush_wait_ms_max,
        "tcpPendingRemoteBytes": stats.tcp_pending_remote_bytes,
        "tcpPendingRemoteFlows": stats.tcp_pending_remote_flows,
        "tcpPendingRemoteMaxBytes": stats.tcp_pending_remote_max_bytes,
        "tcpPendingUploadBytes": stats.tcp_pending_upload_bytes,
        "tcpPendingUploadMaxBytes": stats.tcp_pending_upload_max_bytes,
        "tcpPendingTotalBytes": stats.tcp_pending_total_bytes,
        "tcpRemoteBufferLimitBytes": stats.tcp_remote_buffer_limit_bytes,
        "tcpBufferHardLimitBytes": stats.tcp_buffer_hard_limit_bytes,
        "tcpRemoteBufferPressureActive": stats.tcp_remote_buffer_pressure_active,
        "tcpRemoteWriteErrors": stats.tcp_remote_write_errors,
        "tcpRemoteClosedEvents": stats.tcp_remote_closed_events,
        "tcpRemoteReadErrors": stats.tcp_remote_read_errors,
        "tcpOpenErrors": stats.tcp_open_errors,
        "tcpOpenEvents": stats.tcp_open_events,
        "tcpOpenDurationMsTotal": stats.tcp_open_duration_ms_total,
        "tcpOpenDurationMsMax": stats.tcp_open_duration_ms_max,
        "tcpFirstByteEvents": stats.tcp_first_byte_events,
        "tcpFirstByteDurationMsTotal": stats.tcp_first_byte_duration_ms_total,
        "tcpFirstByteDurationMsMax": stats.tcp_first_byte_duration_ms_max,
        "tcp443OpenEvents": stats.tcp443_open_events,
        "tcp443OpenDurationMsTotal": stats.tcp443_open_duration_ms_total,
        "tcp443OpenDurationMsMax": stats.tcp443_open_duration_ms_max,
        "tcp443FirstByteEvents": stats.tcp443_first_byte_events,
        "tcp443FirstByteDurationMsTotal": stats.tcp443_first_byte_duration_ms_total,
        "tcp443FirstByteDurationMsMax": stats.tcp443_first_byte_duration_ms_max,
        "activeTcpFlows": stats.active_tcp_flows,
        "activeUdpFlows": stats.active_udp_flows,
        "udpFlowLimit": stats.udp_flow_limit,
        "udpBudgetDrops": stats.udp_budget_drops,
        "udpEvictedFlows": stats.udp_evicted_flows,
        "udpChannelDroppedPackets": stats.udp_channel_dropped_packets,
        "udpRemoteOpenEvents": stats.udp_remote_open_events,
        "udpRemoteUdp443OpenEvents": stats.udp_remote_udp443_open_events,
        "udpRemoteWrittenBytes": stats.udp_remote_written_bytes,
        "udpRemoteReadBytes": stats.udp_remote_read_bytes,
        "udpOpenErrors": stats.udp_open_errors,
        "udpVisionUdp443Rejections": stats.udp_vision_udp443_rejections,
        "udpRemoteWriteErrors": stats.udp_remote_write_errors,
        "udpRemoteReadErrors": stats.udp_remote_read_errors,
        "udpRemoteClosedEvents": stats.udp_remote_closed_events,
        "udpQuicBlockedPackets": stats.udp_quic_blocked_packets,
        "inboundQueueDepth": stats.inbound_queue_depth,
        "outboundQueueDepth": stats.outbound_queue_depth,
        "inboundQueueMaxPackets": stats.inbound_queue_max_packets,
        "outboundQueueMaxPackets": stats.outbound_queue_max_packets,
        "tunFdWriteBatches": stats.tun_fd_write_batches,
        "tunFdWriteBatchPackets": stats.tun_fd_write_batch_packets,
        "tunFdWriteBatchMaxPackets": stats.tun_fd_write_batch_max_packets,
        "tunFdReadLoopExits": stats.tun_fd_read_loop_exits,
        "tunFdWriteLoopExits": stats.tun_fd_write_loop_exits,
        "tunFdTransientIoErrors": stats.tun_fd_transient_io_errors,
        "udpOversizeDatagrams": stats.udp_oversize_datagrams,
        "tunLoopTurns": stats.tun_loop_turns,
        "tunStackPolls": stats.tun_stack_polls,
        "tunFdReadCalls": stats.tun_fd_read_calls,
        "tunFdReadWouldBlock": stats.tun_fd_read_would_block,
        "tunFdWriteCalls": stats.tun_fd_write_calls,
    })
}

const API_USAGE: &str = "usage: xray-rust api <command> [arguments]\n\ncommands: status, stats, statssys, lsi, lso, bi, bo, connections, routing, close-connection, network-changed, probe, rebind\nUse --server <unix-socket-path> or XRAY_CONTROL_SOCKET to select the local control socket.";

fn split_flag(raw: &str) -> (&str, Option<&str>) {
    let without = raw
        .strip_prefix("--")
        .or_else(|| raw.strip_prefix('-'))
        .unwrap_or(raw);
    match without.split_once('=') {
        Some((name, value)) => (name, Some(value)),
        None => (without, None),
    }
}

fn flag_value(
    args: &[String],
    index: &mut usize,
    inline: Option<&str>,
    name: &str,
) -> Result<String, CliError> {
    if let Some(value) = inline {
        return Ok(value.to_owned());
    }
    *index += 1;
    args.get(*index)
        .cloned()
        .filter(|value| !value.is_empty())
        .ok_or_else(|| CliError::InvalidArguments(format!("flag needs an argument: -{name}")))
}

fn bool_flag_value(inline: Option<&str>) -> Result<bool, CliError> {
    match inline {
        None => Ok(true),
        Some(value) => crate::tools::parse_bool_flag(value)
            .map_err(|error| CliError::InvalidArguments(error.to_string())),
    }
}

pub fn parse_api_invocation(
    args: &[String],
    default_socket: Option<PathBuf>,
) -> Result<ApiInvocation, CliError> {
    let Some(command_name) = args.first() else {
        return Err(CliError::InvalidArguments(API_USAGE.to_owned()));
    };
    let mut socket = default_socket;
    let mut timeout = Duration::from_secs(3);
    let mut name = None;
    let mut reset = false;
    let mut only_tags = false;
    let mut group = None;
    let mut outbound = None;
    let mut clear = false;
    let mut probe_timeout_ms = None;
    let mut id = None;
    let mut positionals = Vec::new();

    let mut index = 1_usize;
    while index < args.len() {
        let raw = &args[index];
        if raw == "--" {
            positionals.extend_from_slice(&args[index + 1..]);
            break;
        }
        if !raw.starts_with('-') || raw == "-" {
            positionals.push(raw.clone());
            index += 1;
            continue;
        }
        let (flag, inline) = split_flag(raw);
        match flag {
            "s" | "server" | "control-socket" => {
                socket = Some(PathBuf::from(flag_value(args, &mut index, inline, flag)?));
            }
            "t" | "timeout" => {
                let value = flag_value(args, &mut index, inline, flag)?;
                let seconds = value
                    .parse::<u64>()
                    .map_err(|_| CliError::InvalidArguments(format!("invalid timeout: {value}")))?;
                if seconds == 0 {
                    return Err(CliError::InvalidArguments(
                        "timeout must be positive".to_owned(),
                    ));
                }
                timeout = Duration::from_secs(seconds);
            }
            "json" => {
                let _ = bool_flag_value(inline)?;
            }
            "name" if command_name == "stats" => {
                name = Some(flag_value(args, &mut index, inline, flag)?);
            }
            "reset" if command_name == "stats" => {
                reset = bool_flag_value(inline)?;
            }
            "isOnlyTags" if command_name == "lsi" => {
                let value = flag_value(args, &mut index, inline, flag)?;
                only_tags = crate::tools::parse_bool_flag(&value)
                    .map_err(|error| CliError::InvalidArguments(error.to_string()))?;
            }
            "b" | "balancer" if command_name == "bo" => {
                group = Some(flag_value(args, &mut index, inline, flag)?);
            }
            "r" | "remove" | "clear" if command_name == "bo" => {
                clear = bool_flag_value(inline)?;
            }
            "outbound" if command_name == "probe" => {
                outbound = Some(flag_value(args, &mut index, inline, flag)?);
            }
            "timeout-ms" if command_name == "probe" => {
                let value = flag_value(args, &mut index, inline, flag)?;
                let parsed = value.parse::<u64>().map_err(|_| {
                    CliError::InvalidArguments(format!("invalid timeout-ms: {value}"))
                })?;
                probe_timeout_ms = Some(parsed);
            }
            "id" if command_name == "close-connection" => {
                let value = flag_value(args, &mut index, inline, flag)?;
                id = Some(value.parse::<u64>().map_err(|_| {
                    CliError::InvalidArguments(format!("invalid connection id: {value}"))
                })?);
            }
            other => {
                return Err(CliError::InvalidArguments(format!(
                    "unknown flag -{other}\n{API_USAGE}"
                )));
            }
        }
        index += 1;
    }

    let command = match command_name.as_str() {
        "status" => {
            if !positionals.is_empty() {
                return Err(CliError::InvalidArguments(API_USAGE.to_owned()));
            }
            ApiCommand::Status
        }
        "stats" => ApiCommand::Stats { name, reset },
        "statssys" => ApiCommand::SystemStats,
        "lsi" => ApiCommand::ListInbounds { only_tags },
        "lso" => ApiCommand::ListOutbounds,
        "bi" => ApiCommand::BalancerInfo { tags: positionals },
        "bo" => {
            let Some(group) = group else {
                return Err(CliError::InvalidArguments(
                    "balancer tag not specified".to_owned(),
                ));
            };
            if clear {
                if !positionals.is_empty() {
                    return Err(CliError::InvalidArguments(
                        "unexpected argument with -remove".to_owned(),
                    ));
                }
                ApiCommand::BalancerOverride {
                    group,
                    outbound: None,
                    clear: true,
                }
            } else {
                let outbound = positionals
                    .first()
                    .cloned()
                    .or_else(|| outbound.clone())
                    .ok_or_else(|| {
                        CliError::InvalidArguments("balancer target not specified".to_owned())
                    })?;
                if positionals.len() > 1 {
                    return Err(CliError::InvalidArguments(API_USAGE.to_owned()));
                }
                ApiCommand::BalancerOverride {
                    group,
                    outbound: Some(outbound),
                    clear: false,
                }
            }
        }
        "connections" => ApiCommand::Connections,
        "routing" => ApiCommand::Routing,
        "close-connection" => {
            let id = id
                .or_else(|| positionals.first().and_then(|value| value.parse().ok()))
                .ok_or_else(|| {
                    CliError::InvalidArguments("connection id not specified or invalid".to_owned())
                })?;
            if positionals.len() > 1 {
                return Err(CliError::InvalidArguments(API_USAGE.to_owned()));
            }
            ApiCommand::CloseConnection { id }
        }
        "network-changed" => ApiCommand::NetworkChanged,
        "probe" => {
            let Some(url) = positionals.first().cloned() else {
                return Err(CliError::InvalidArguments(
                    "probe URL not specified".to_owned(),
                ));
            };
            if positionals.len() > 1 {
                return Err(CliError::InvalidArguments(API_USAGE.to_owned()));
            }
            ApiCommand::Probe {
                url,
                outbound,
                timeout_ms: probe_timeout_ms.unwrap_or(5_000),
            }
        }
        "rebind" => {
            let Some(kind) = positionals.first().cloned() else {
                return Err(CliError::InvalidArguments(
                    "rebind kind not specified (wireguard, hysteria or quic)".to_owned(),
                ));
            };
            if positionals.len() > 1 {
                return Err(CliError::InvalidArguments(API_USAGE.to_owned()));
            }
            ApiCommand::Rebind { kind }
        }
        _ => return Err(CliError::InvalidArguments(API_USAGE.to_owned())),
    };
    Ok(ApiInvocation {
        socket,
        timeout,
        command,
    })
}

#[cfg(all(test, unix))]
mod socket_tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};

    #[tokio::test]
    async fn only_replaces_stale_sockets() {
        let dir = std::env::temp_dir().join(format!("albedo-bind-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("control");
        let link = dir.join("link");
        std::fs::write(&path, "keep").unwrap();
        symlink(&path, &link).unwrap();
        assert!(bind_listener(&path).await.is_err());
        assert!(bind_listener(&link).await.is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"keep");
        std::fs::remove_file(link).unwrap();
        std::fs::remove_file(&path).unwrap();
        let live = bind_listener(&path).await.unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(bind_listener(&path).await.is_err());
        UnixStream::connect(&path).await.unwrap();
        drop(live);
        drop(bind_listener(&path).await.unwrap());
        std::fs::remove_file(path).unwrap();
        std::fs::remove_dir(dir).unwrap();
    }
}

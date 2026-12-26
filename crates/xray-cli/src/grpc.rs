//! Unary Xray RPCs over HTTP/2 using the same pinned descriptors as convert.
use crate::{
    convert::{fail, render, POOL},
    CliError,
};
use bytes::{BufMut, Bytes, BytesMut};
use prost_reflect::{prost::Message, DynamicMessage, MethodDescriptor};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::{
    net::{TcpListener, TcpStream},
    task::JoinSet,
    time::timeout,
};
use xray_core_rs::{Core, OutboundHealthState, RuntimeLogConfig, RuntimeLogger};

mod live;
mod management;
const STATS: &str = "xray.app.stats.command.StatsService";
const LOGGER: &str = "xray.app.log.command.LoggerService";
const OBS: &str = "xray.core.app.observatory.command.ObservatoryService";
const LIMIT: usize = 4 * 1024 * 1024;
const DEADLINE: Duration = Duration::from_secs(10);
type RpcResult<T> = Result<T, (u16, &'static str)>;

#[derive(Clone, Default)]
pub(crate) struct Settings {
    source: Value,
    pub(crate) dirs: Vec<std::path::PathBuf>,
    pub(crate) options: xray_config::ParseOptions,
    listen: Option<SocketAddr>,
    services: BTreeSet<String>,
    counters: BTreeSet<String>,
    user: BTreeMap<String, [bool; 3]>,
    logs: Option<RuntimeLogConfig>,
}

impl std::fmt::Debug for Settings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Settings")
            .field("listen", &self.listen)
            .field("services", &self.services)
            .finish_non_exhaustive()
    }
}

impl Settings {
    pub fn parse(root: &Value, remote: bool) -> Result<Self, CliError> {
        let api = &root["api"];
        if api.is_null() {
            return Ok(Self::default());
        }
        if api["tag"].as_str().unwrap_or_default().is_empty() {
            return Err(fail("API tag cannot be empty"));
        }
        let Some(listen) = api["listen"].as_str().filter(|s| !s.is_empty()) else {
            return Err(fail("API requires an explicit loopback listen address"));
        };
        let addr: SocketAddr = listen
            .parse()
            .map_err(|_| fail("invalid API listen address"))?;
        if !addr.ip().is_loopback() || remote {
            return Err(fail(
                "unauthenticated API requires a local config and loopback listener",
            ));
        }
        let mut cfg = Self {
            listen: Some(addr),
            ..Self::default()
        };
        for name in api["services"]
            .as_array()
            .ok_or_else(|| fail("missing API services"))?
        {
            let service = match name
                .as_str()
                .unwrap_or_default()
                .to_ascii_lowercase()
                .as_str()
            {
                "handlerservice" => live::HANDLER,
                "routingservice" => live::ROUTER,
                "statsservice" => STATS,
                "loggerservice" => LOGGER,
                "observatoryservice" => OBS,
                _ => return Err(fail("unsupported gRPC service")),
            };
            cfg.services.insert(service.to_owned());
        }
        if cfg.services.contains(live::HANDLER) || cfg.services.contains(live::ROUTER) {
            cfg.source = root.clone();
        }
        let log = &root["log"];
        let path = |key: &str| {
            log[key]
                .as_str()
                .filter(|s| !s.is_empty() && *s != "none")
                .unwrap_or_default()
                .into()
        };
        if cfg.services.contains(LOGGER) && log["loglevel"] != "none" && log["logLevel"] != "none" {
            let config = RuntimeLogConfig::paths(path("access"), path("error"));
            if !config.access_path().as_os_str().is_empty()
                || !config.error_path().as_os_str().is_empty()
            {
                cfg.logs = Some(config);
            }
        }
        if root["stats"].is_object() {
            let sys = &root["policy"]["system"];
            for (kind, label) in [("inbound", "Inbound"), ("outbound", "Outbound")] {
                for item in root[format!("{kind}s")].as_array().into_iter().flatten() {
                    if let Some(tag) = item["tag"].as_str().filter(|s| !s.is_empty()) {
                        for dir in ["Uplink", "Downlink"] {
                            if sys[format!("stats{label}{dir}")] == true {
                                cfg.counters.insert(format!(
                                    "{kind}>>>{tag}>>>traffic>>>{}",
                                    dir.to_ascii_lowercase()
                                ));
                            }
                        }
                    }
                }
            }
            for inbound in root["inbounds"].as_array().into_iter().flatten() {
                let id = inbound["settings"]["userLevel"]
                    .as_u64()
                    .unwrap_or_default()
                    .to_string();
                let level = &root["policy"]["levels"][id];
                cfg.user.insert(
                    inbound["tag"].as_str().unwrap_or_default().to_owned(),
                    [
                        level["statsUserUplink"] == true,
                        level["statsUserDownlink"] == true,
                        level["statsUserOnline"] == true,
                    ],
                );
            }
        }
        Ok(cfg)
    }
    pub fn handles_warning(&self, path: Option<&str>) -> bool {
        matches!(path, Some("$.api")) && self.listen.is_some()
            || matches!(path, Some("$.stats")) && self.services.contains(STATS)
    }
    pub async fn bind(&self) -> Result<Option<TcpListener>, CliError> {
        match self.listen {
            None => Ok(None),
            Some(addr) => TcpListener::bind(addr)
                .await
                .map(Some)
                .map_err(|e| CliError::Tool(format!("API bind failed: {e}"))),
        }
    }
    pub fn configure(&self, core: &mut Core) -> Result<(), CliError> {
        if self.services.contains(STATS) {
            core.enable_api_traffic(self.user.clone());
        }
        if let Some(log) = &self.logs {
            core.set_runtime_logger(
                RuntimeLogger::new(log.clone())
                    .map_err(|e| CliError::Tool(format!("API logs: {e}")))?,
            );
        }
        Ok(())
    }
}

struct State {
    live: tokio::sync::Mutex<Value>,
    counters: Mutex<BTreeSet<String>>,
    core: Arc<Core>,
    settings: Settings,
    start: Instant,
    // Serialize the snapshot and reset together. Other consumers retain lifetime totals.
    baseline: Mutex<BTreeMap<String, u64>>,
    slots: tokio::sync::Semaphore,
}

impl State {
    async fn call(&self, method: &MethodDescriptor, input: Value) -> RpcResult<Value> {
        let rpc = method.name();
        if rpc == "RestartLogger" {
            let logger = self.core.runtime_logger().clone();
            tokio::task::spawn_blocking(move || logger.restart())
                .await
                .map_err(|_| (13, "logger task failed"))?
                .map_err(|_| (13, "cannot reopen log files"))?;
            return Ok(json!({}));
        }
        if rpc == "GetOutboundStatus" {
            let status = self.core.outbound_health_snapshot().outbounds.into_iter().map(|s| {
                json!({
                    "outboundTag":s.outbound_tag,
                    "alive":s.state==OutboundHealthState::Healthy,
                    "delay":s.delay_ms.unwrap_or_default(),
                    "lastSeenTime":s.last_seen_unix_ms.unwrap_or_default()/1000,
                    "lastTryTime":s.last_try_unix_ms.unwrap_or_default()/1000,
                    "lastErrorReason":s.last_failure.map(|f|format!("{f:?}")).unwrap_or_default()
                })
            }).collect::<Vec<_>>();
            return Ok(json!({"status":{"status":status}}));
        }
        if rpc == "GetSysStats" {
            let sys = json!({"Uptime":self.start.elapsed().as_secs().min(u32::MAX as u64)});
            #[cfg(target_os = "linux")]
            let mut sys = sys;
            #[cfg(target_os = "linux")]
            if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
                for (key, field) in [("VmRSS:", "Alloc"), ("VmSize:", "Sys")] {
                    if let Some(kb) = status
                        .lines()
                        .find(|line| line.starts_with(key))
                        .and_then(|l| l.split_whitespace().nth(1))
                        .and_then(|n| n.parse::<u64>().ok())
                    {
                        sys[field] = json!(kb * 1024);
                    }
                }
            }
            return Ok(sys);
        }
        let mut baseline = self.baseline.lock().unwrap_or_else(|e| e.into_inner());
        let mut traffic = self.core.api_traffic();
        let mut totals = BTreeMap::new();
        for name in self
            .counters
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
        {
            totals.insert(
                name.clone(),
                traffic.counters.remove(name).unwrap_or_default(),
            );
        }
        for (name, value) in traffic.counters {
            if name.starts_with("user>>>") {
                totals.insert(name, value);
            }
        }
        let mut get = |key: &str| {
            let current = *totals.get(key)?;
            let n = current.saturating_sub(*baseline.get(key).unwrap_or(&0));
            if input["reset"] == true {
                baseline.insert(key.to_owned(), current);
            }
            Some(n.min(i64::MAX as u64))
        };
        let name = input["name"].as_str().unwrap_or_default();
        let missing = (5, "statistics counter not found");
        match rpc {
            "GetStats" => Ok(json!({"stat":{"name":name,"value":get(name).ok_or(missing)?}})),
            "QueryStats" => {
                let pattern = input["pattern"].as_str().unwrap_or_default();
                let stats = totals
                    .keys()
                    .filter(|k| k.contains(pattern))
                    .map(|k| json!({"name":k,"value":get(k)}))
                    .collect::<Vec<_>>();
                Ok(json!({"stat":stats}))
            }
            "GetStatsOnline" | "GetStatsOnlineIpList" => {
                let email = name
                    .strip_prefix("user>>>")
                    .and_then(|s| s.strip_suffix(">>>online"))
                    .ok_or(missing)?;
                let ips = traffic.online.get(email).ok_or(missing)?;
                if rpc == "GetStatsOnline" {
                    Ok(json!({"stat":{"name":name,"value":ips.len()}}))
                } else {
                    Ok(json!({"name":name,"ips":ips}))
                }
            }
            "GetAllOnlineUsers" => Ok(json!({"users":traffic.online.keys().collect::<Vec<_>>()})),
            "GetUsersStats" => {
                let mut users = Vec::new();
                for (email, addresses) in traffic.online {
                    let ips = addresses
                        .iter()
                        .map(|(ip, t)| json!({"ip":ip,"lastSeen":t}))
                        .collect::<Vec<_>>();
                    let mut entry = json!({"email":email,"ips":ips});
                    if input["includeTraffic"] == true {
                        for dir in ["uplink", "downlink"] {
                            entry["traffic"][dir] =
                                json!(get(&format!("user>>>{email}>>>traffic>>>{dir}"))
                                    .unwrap_or_default());
                        }
                    }
                    users.push(entry);
                }
                Ok(json!({"users":users}))
            }
            _ => Err((12, "unimplemented method")),
        }
    }
}

fn method(path: &str) -> RpcResult<MethodDescriptor> {
    let (service, name) = path
        .trim_start_matches('/')
        .split_once('/')
        .ok_or((12, "invalid method"))?;
    let service = if service == "v2ray.core.app.stats.command.StatsService" {
        STATS
    } else {
        service
    };
    POOL.get_service_by_name(service)
        .and_then(|s| s.methods().find(|m| m.name() == name))
        .ok_or((12, "unknown method"))
}
fn frame(m: DynamicMessage) -> RpcResult<Bytes> {
    let len = m.encoded_len();
    if len > LIMIT {
        return Err((8, "response too large"));
    }
    let mut buf = BytesMut::with_capacity(len + 5);
    buf.put_u8(0);
    buf.put_u32(len as u32);
    m.encode(&mut buf).map_err(|_| (13, "encoding failed"))?;
    Ok(buf.freeze())
}
async fn receive(body: &mut h2::RecvStream) -> RpcResult<Bytes> {
    let mut data = BytesMut::new();
    while let Some(chunk) = body.data().await {
        let chunk = chunk.map_err(|_| (13, "stream failed"))?;
        if data.len() + chunk.len() > LIMIT + 5 {
            return Err((8, "message too large"));
        }
        body.flow_control()
            .release_capacity(chunk.len())
            .map_err(|_| (13, "flow control failed"))?;
        data.extend_from_slice(&chunk);
    }
    if data.len() < 5
        || data[0] != 0
        || u32::from_be_bytes(data[1..5].try_into().unwrap()) as usize != data.len() - 5
    {
        return Err((3, "invalid unary frame"));
    }
    Ok(data.freeze().slice(5..))
}
async fn dispatch(state: &State, mut req: http::Request<h2::RecvStream>) -> RpcResult<Bytes> {
    if req.method() != http::Method::POST
        || !req
            .headers()
            .get("content-type")
            .is_some_and(|v| v.as_bytes().starts_with(b"application/grpc"))
    {
        return Err((3, "expected gRPC POST"));
    }
    let _slot = state
        .slots
        .try_acquire()
        .map_err(|_| (8, "too many requests"))?;
    let m = method(req.uri().path())?;
    if !state
        .settings
        .services
        .contains(m.parent_service().full_name())
    {
        return Err((12, "service not enabled"));
    }
    let request = DynamicMessage::decode(m.input(), receive(req.body_mut()).await?)
        .map_err(|_| (3, "invalid protobuf"))?;
    if matches!(m.parent_service().full_name(), live::HANDLER | live::ROUTER) {
        return state.manage(&m, request).await;
    }
    let result = state
        .call(
            &m,
            render(&request, false, 0).map_err(|_| (3, "invalid request"))?,
        )
        .await?;
    frame(DynamicMessage::deserialize(m.output(), result).map_err(|_| (13, "invalid response"))?)
}

async fn connection(
    state: Arc<State>,
    stream: TcpStream,
    mut quit: tokio::sync::watch::Receiver<bool>,
) {
    let mut builder = h2::server::Builder::new();
    builder
        .max_concurrent_streams(32)
        .max_header_list_size(16384);
    let handshake = tokio::select! {
        _=quit.changed()=>return,
        value=timeout(DEADLINE,builder.handshake::<_,Bytes>(stream))=>value
    };
    let Ok(Ok(mut conn)) = handshake else {
        return;
    };
    let mut jobs = JoinSet::new();
    loop {
        let accepted = tokio::select! {
            _=quit.changed()=>{
                conn.graceful_shutdown();
                let _=timeout(Duration::from_secs(2),async{
                    while let Some(Ok(_))=conn.accept().await{}
                }).await;
                break;
            },
            next=timeout(Duration::from_secs(120),conn.accept())=>next,
        };
        let Ok(Some(Ok((request, mut respond)))) = accepted else {
            break;
        };
        while jobs.try_join_next().is_some() {}
        let state = state.clone();
        jobs.spawn(async move {
            let result = timeout(DEADLINE, dispatch(&state, request))
                .await
                .unwrap_or(Err((4, "deadline exceeded")));
            let headers = http::Response::builder()
                .header("content-type", "application/grpc")
                .body(())
                .unwrap();
            let Ok(mut tx) = respond.send_response(headers, false) else {
                return;
            };
            let mut trailers = http::HeaderMap::new();
            match result {
                Ok(bytes) => {
                    if tx.send_data(bytes, false).is_err() {
                        return;
                    }
                    trailers.insert("grpc-status", http::HeaderValue::from_static("0"));
                }
                Err((code, reason)) => {
                    trailers.insert("grpc-status", code.into());
                    trailers.insert("grpc-message", http::HeaderValue::from_static(reason));
                }
            }
            let _ = tx.send_trailers(trailers);
        });
    }
    jobs.shutdown().await;
}
pub(crate) async fn serve(
    listener: TcpListener,
    core: Arc<Core>,
    settings: Settings,
    mut quit: tokio::sync::watch::Receiver<bool>,
) {
    let mut settings = settings;
    let state = Arc::new(State {
        live: tokio::sync::Mutex::new(settings.source.take()),
        counters: Mutex::new(std::mem::take(&mut settings.counters)),
        core,
        settings,
        start: Instant::now(),
        baseline: Mutex::default(),
        slots: tokio::sync::Semaphore::new(32),
    });
    let mut peers = JoinSet::new();
    loop {
        tokio::select! {
            _=quit.changed()=>break,
            Some(_)=peers.join_next(),if !peers.is_empty()=>{},
            result=listener.accept(),if peers.len()<64=>{
                let Ok((stream,_))=result else{break};
                peers.spawn(connection(state.clone(),stream,quit.clone()));
            }
        }
    }
    drop(listener);
    while peers.join_next().await.is_some() {}
}

pub(crate) fn handles(args: &[String], local: bool) -> bool {
    if management::handles(args, local) {
        return true;
    }
    if !matches!(
        args.first().map(String::as_str),
        Some(
            "stats"
                | "statsquery"
                | "statssys"
                | "statsonline"
                | "statsonlineiplist"
                | "statsgetallonlineusers"
                | "restartlogger"
        )
    ) {
        return false;
    }
    for (i, s) in args.iter().enumerate().skip(1) {
        let (key, value) = crate::split_flag(s);
        if key == "control-socket" {
            return false;
        }
        if matches!(key, "server" | "s") {
            return value
                .or_else(|| args.get(i + 1).map(String::as_str))
                .is_some_and(|s| s.contains(':') && !s.starts_with('/'));
        }
    }
    !local
}

pub(crate) async fn execute(args: &[String]) -> Result<(), CliError> {
    if management::handles(args, false) {
        return management::execute(args).await;
    }
    let mut addr = "127.0.0.1:8080".to_string();
    let mut seconds = 3;
    let mut request = json!({});
    let mut all = false;
    let mut email = String::new();
    let mut i = 1;
    while i < args.len() {
        let (key, inline) = crate::split_flag(&args[i]);
        match key {
            "json" => {
                crate::bool_value(inline)?;
            }
            "reset" => request["reset"] = json!(crate::bool_value(inline)?),
            "include-traffic" => request["includeTraffic"] = json!(crate::bool_value(inline)?),
            "all" => all = crate::bool_value(inline)?,
            _ => {
                let val = crate::take_value(args, &mut i, inline, key, "api")?;
                match key {
                    "server" | "s" => addr = val,
                    "t" | "timeout" => {
                        seconds = val
                            .parse::<u64>()
                            .ok()
                            .filter(|v| (1..=86400).contains(v))
                            .ok_or_else(|| fail("invalid timeout"))?
                    }
                    "name" | "pattern" => request[key] = json!(val),
                    "email" => email = val,
                    _ => return Err(fail("invalid API option")),
                }
            }
        }
        i += 1;
    }
    let (service, rpc) = match args[0].as_str() {
        "stats" => (STATS, "GetStats"),
        "statsquery" => (STATS, "QueryStats"),
        "statssys" => (STATS, "GetSysStats"),
        "statsgetallonlineusers" => (STATS, "GetAllOnlineUsers"),
        "statsonlineiplist" if all && email.is_empty() => (STATS, "GetUsersStats"),
        "statsonline" | "statsonlineiplist" if !all && !email.is_empty() => {
            request = json!({"name":format!("user>>>{email}>>>online")});
            (
                STATS,
                if args[0] == "statsonline" {
                    "GetStatsOnline"
                } else {
                    "GetStatsOnlineIpList"
                },
            )
        }
        "restartlogger" => (LOGGER, "RestartLogger"),
        _ => return Err(fail("specify either -email or -all")),
    };
    let path = format!("/{service}/{rpc}");
    let result = timeout(Duration::from_secs(seconds), client(&addr, &path, request))
        .await
        .map_err(|_| fail("gRPC request timed out"))??;
    println!(
        "{}",
        serde_json::to_string_pretty(&result).map_err(|_| fail("invalid gRPC response"))?
    );
    Ok(())
}

async fn client(addr: &str, path: &str, input: Value) -> Result<Value, CliError> {
    let m = method(path).map_err(|(_, msg)| fail(msg))?;
    let msg = DynamicMessage::deserialize(m.input(), input)
        .map_err(|_| fail("invalid gRPC parameters"))?;
    let result = client_message(addr, path, msg).await?;
    render(&result, true, 0)
}

async fn client_message(
    addr: &str,
    path: &str,
    msg: DynamicMessage,
) -> Result<DynamicMessage, CliError> {
    let m = method(path).map_err(|(_, msg)| fail(msg))?;
    let payload = frame(msg).map_err(|(_, msg)| fail(msg))?;
    let stream = TcpStream::connect(addr)
        .await
        .map_err(|e| CliError::Tool(format!("gRPC connection: {e}")))?;
    let (tx, connection) = h2::client::handshake(stream)
        .await
        .map_err(|_| fail("gRPC handshake failed"))?;
    let mut tasks = JoinSet::new();
    tasks.spawn(connection);
    let mut tx = tx.ready().await.map_err(|_| fail("gRPC unavailable"))?;
    let request = http::Request::post(format!("http://{addr}{path}"))
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .body(())
        .map_err(|_| fail("invalid server"))?;
    let (response, mut stream) = tx
        .send_request(request, false)
        .map_err(|_| fail("gRPC request failed"))?;
    stream
        .send_data(payload, true)
        .map_err(|_| fail("gRPC send failed"))?;
    let response = response.await.map_err(|_| fail("gRPC response failed"))?;
    if !response.status().is_success() {
        return Err(fail("gRPC HTTP error"));
    }
    let (head, mut body) = response.into_parts();
    let bytes = receive(&mut body).await;
    let trailers = body
        .trailers()
        .await
        .map_err(|_| fail("invalid gRPC trailers"))?
        .unwrap_or(head.headers);
    let status = trailers
        .get("grpc-status")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| fail("missing grpc-status"))?;
    if status != "0" {
        return Err(CliError::Tool(format!(
            "gRPC status {status}: {}",
            trailers
                .get("grpc-message")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("request failed")
        )));
    }
    let result = DynamicMessage::decode(m.output(), bytes.map_err(|(_, msg)| fail(msg))?)
        .map_err(|_| fail("invalid response protobuf"))?;
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn observatory_and_status_codes() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/health", probe.local_addr().unwrap());
        let reply = tokio::spawn(async move {
            let (mut peer, _) = probe.accept().await.unwrap();
            let mut request = [0; 1024];
            let n = peer.read(&mut request).await.unwrap();
            assert!(n > 0);
            peer.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
        });
        let raw = json!({
            "observatory":{"subjectSelector":["direct"],"probeURL":url,"probeInterval":"30s"},
            "api":{"tag":"api","listen":"127.0.0.1:0","services":["ObservatoryService","StatsService"]},
            "stats":{},
            "inbounds":[{"protocol":"socks","tag":"in","listen":"127.0.0.1","port":0}],
            "outbounds":[{"protocol":"freedom","tag":"direct"}]
        });
        let cfg = Settings::parse(&raw, false).unwrap();
        assert!(Settings::parse(&raw, true).is_err());
        let mut public = raw.clone();
        public["api"]["listen"] = json!("0.0.0.0:1234");
        assert!(Settings::parse(&public, false).is_err());
        let listener = cfg.bind().await.unwrap().unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let mut core = Core::new(
            xray_config::parse_xray_json(&raw.to_string())
                .unwrap()
                .config,
        )
        .unwrap();
        cfg.configure(&mut core).unwrap();
        core.start().await.unwrap();
        let core = Arc::new(core);
        let (stop, rx) = tokio::sync::watch::channel(false);
        let task = tokio::spawn(serve(listener, core.clone(), cfg, rx));
        timeout(Duration::from_secs(5), reply)
            .await
            .unwrap()
            .unwrap();
        timeout(Duration::from_secs(3), async {
            while !core
                .outbound_health_snapshot()
                .outbounds
                .iter()
                .any(|o| o.state == OutboundHealthState::Healthy)
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        let result = client(&addr, &format!("/{OBS}/GetOutboundStatus"), json!({}))
            .await
            .unwrap();
        let direct = &result["status"]["status"][0];
        assert_eq!(direct["outboundTag"], "direct", "{result}");
        assert_eq!(direct["alive"], true);
        assert!(direct["lastSeenTime"].as_u64().unwrap() > 0);
        for (path, code) in [
            (format!("/{STATS}/GetStats"), 5),
            (format!("/{LOGGER}/RestartLogger"), 12),
        ] {
            let error = client(&addr, &path, json!({})).await.unwrap_err();
            assert!(
                error.to_string().contains(&format!("status {code}:")),
                "{error}"
            );
        }
        let _idle = TcpStream::connect(&addr).await.unwrap();
        stop.send(true).unwrap();
        timeout(Duration::from_secs(4), task)
            .await
            .unwrap()
            .unwrap();
        Arc::into_inner(core).unwrap().stop().await.unwrap();
    }
}

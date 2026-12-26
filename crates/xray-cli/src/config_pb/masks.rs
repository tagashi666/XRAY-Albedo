//! Ordered FinalMask chains and QUIC parameters. The client parser validates
//! placement and ranges. Preserve the source array order when packing messages.
use super::{fail, msg, pack, routing, stream::from_json, CliError, DynamicMessage, Json, Value};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde_json::json;
use xray_config::{
    FragmentPackets, HeaderCustomArg, HeaderCustomExpr, HeaderCustomItem, NoiseSegment,
    StreamSettings,
};

const PREFIX: &str = "xray.transport.internet.finalmask.";
const HEADERS: [&str; 6] = ["dns", "dtls", "srtp", "utp", "wechat", "wireguard"];
const QUIC: [(&str, &str); 3] = [
    ("initConnectionReceiveWindow", "initConnReceiveWindow"),
    ("maxConnectionReceiveWindow", "maxConnReceiveWindow"),
    ("disablePathMTUDiscovery", "disablePathMtuDiscovery"),
];

fn rename(v: &mut Json, a: &str, b: &str) {
    if let Some(x) = v.as_object_mut().and_then(|o| o.remove(a)) {
        v[b] = x;
    }
}
fn list(v: &Json) -> &[Json] {
    v.as_array().map(Vec::as_slice).unwrap_or_default()
}
fn num(v: &Json) -> i64 {
    v.as_i64().unwrap_or_default()
}
fn range(a: &Json, b: &Json) -> Json {
    let (a, b) = (num(a), num(b));
    if a == b {
        json!(a)
    } else {
        json!(format!("{a}-{b}"))
    }
}
pub(super) fn build(
    cfg: &mut DynamicMessage,
    input: Option<Json>,
    model: Option<&StreamSettings>,
    proxy: Option<u32>,
) -> Result<(), CliError> {
    let v = input.unwrap_or(Json::Null);
    for (key, field) in [("tcp", "tcpmasks"), ("udp", "udpmasks")] {
        let mut masks = Vec::new();
        let mut has_proxy = false;
        for entry in list(&v[key]) {
            let kind = entry["type"]
                .as_str()
                .ok_or_else(|| fail("missing mask type"))?
                .to_ascii_lowercase();
            has_proxy |= kind == "proxy-protocol";
            let settings = entry
                .get("settings")
                .filter(|s| !s.is_null())
                .cloned()
                .unwrap_or(json!({}));
            if !settings.is_object() {
                return Err(fail("invalid mask settings"));
            }
            masks.push(pack(encode(
                &kind,
                settings,
                model.ok_or_else(|| fail("missing validated mask settings"))?,
                key == "tcp",
            )?)?);
        }
        if key == "tcp" && !has_proxy {
            if let Some(version) = proxy {
                masks.push(pack(msg(
                    "xray.transport.internet.finalmask.proxyprotocol.Config",
                    [("version", Value::U32(version))],
                )?)?);
            }
        }
        cfg.set_field_by_name(field, Value::List(masks));
    }
    if let Some(q) = v.get("quicParams").filter(|q| !q.is_null()).cloned() {
        let params = model
            .and_then(|m| m.quic_params.as_ref())
            .ok_or_else(|| fail("missing validated QUIC parameters"))?;
        let q = quic(q, params)?;
        cfg.set_field_by_name(
            "quic_params",
            Value::Message(from_json("xray.transport.internet.QuicParams", q)?),
        );
    }
    Ok(())
}

fn encode(
    kind: &str,
    mut s: Json,
    m: &StreamSettings,
    tcp: bool,
) -> Result<DynamicMessage, CliError> {
    let name = match kind {
        "mkcp-legacy" => {
            let header = s["header"]
                .as_str()
                .unwrap_or_default()
                .to_ascii_lowercase();
            let value = s["value"].as_str().unwrap_or_default();
            if header.is_empty() {
                if value.is_empty() {
                    "mkcp.original.Config"
                } else {
                    s = json!({"password":value});
                    "mkcp.aes128gcm.Config"
                }
            } else {
                let id = HEADERS
                    .iter()
                    .position(|h| *h == header)
                    .ok_or_else(|| fail("unknown mKCP header"))?;
                s = if id == 0 {
                    json!({"domain":if value.is_empty(){"www.baidu.com"}else{value}})
                } else {
                    json!({"ID":id})
                };
                "mkcp.header.Config"
            }
        }
        "fragment" => {
            let f = m
                .tcp_fragment
                .as_ref()
                .ok_or_else(|| fail("missing fragment settings"))?;
            let (a, b) = match f.packets {
                FragmentPackets::TlsHello => (0, 1),
                FragmentPackets::AllWrites => (0, 0),
                FragmentPackets::Writes { from, to } => (from, to),
            };
            s = json!({
                "packetsFrom": a,
                "packetsTo": b,
                "maxSplitMin": f.max_split.from,
                "maxSplitMax": f.max_split.to
            });
            for (key, ranges) in [("lengths", &f.lengths), ("delays", &f.delays_ms)] {
                s[format!("{key}Min")] = json!(ranges.iter().map(|r| r.from).collect::<Vec<_>>());
                s[format!("{key}Max")] = json!(ranges.iter().map(|r| r.to).collect::<Vec<_>>());
            }
            "fragment.Config"
        }
        "filter" => {
            let mut config = msg("xray.transport.internet.finalmask.filter.Config", [])?;
            for (key, field) in [
                ("blockedSourceIPs", "blocked_source_ips"),
                ("allowedSourceIPs", "allowed_source_ips"),
            ] {
                let mut rules = Vec::new();
                for (_, entries) in s
                    .as_object()
                    .unwrap()
                    .iter()
                    .filter(|(k, _)| k.eq_ignore_ascii_case(key))
                {
                    for ip in list(entries) {
                        rules.push(routing::cidr(
                            ip.as_str().ok_or_else(|| fail("invalid filter IP"))?.into(),
                        )?);
                    }
                }
                config.set_field_by_name(field, Value::List(rules));
            }
            return Ok(config);
        }
        "salamander" => {
            let size = match &m.transport {
                xray_config::StreamTransport::Hysteria(h) => h.gecko_packet_size.as_ref(),
                _ => m
                    .udp_salamander
                    .as_ref()
                    .and_then(|mask| mask.gecko_packet_size.as_ref()),
            };
            s.as_object_mut().unwrap().remove("packetSize");
            if let Some(r) = size {
                s["MinPacketSize"] = json!(r.from);
                s["MaxPacketSize"] = json!(r.to);
                "salamander.GeckoConfig"
            } else {
                "salamander.Config"
            }
        }
        "proxy-protocol" => {
            if num(&s["version"]) == 0 {
                s["version"] = json!(2);
            }
            "proxyprotocol.Config"
        }
        "sudoku" => {
            for (old, new) in [
                ("custom_table", "customTable"),
                ("custom_tables", "customTables"),
                ("padding_min", "paddingMin"),
                ("padding_max", "paddingMax"),
            ] {
                if s[new].is_null() || s[new] == 0 || s[new] == "" || s[new] == json!([]) {
                    rename(&mut s, old, new);
                } else {
                    s.as_object_mut().unwrap().remove(old);
                }
            }
            "sudoku.Config"
        }
        "udphop" => {
            let hop = &m
                .quic_params
                .as_ref()
                .ok_or_else(|| fail("missing UDP hop settings"))?
                .udp_hop;
            let mut ips = vec![];
            for ip in list(&s["remoteIPs"]) {
                let text = ip.as_str().ok_or_else(|| fail("invalid remote IP"))?;
                let (addr, prefix) = text.split_once('/').unwrap_or((text, ""));
                let addr = addr
                    .parse::<std::net::IpAddr>()
                    .map_err(|_| fail("invalid remote IP"))?;
                let bits = if prefix.is_empty() {
                    if addr.is_ipv4() {
                        "32"
                    } else {
                        "128"
                    }
                } else {
                    prefix
                };
                ips.push(format!("{addr}/{bits}"));
            }
            let (lo, hi) = match (hop.interval.from, hop.interval.to) {
                (0, 0) => (30, 30),
                pair => pair,
            };
            s = json!({
                "local": hop.local,
                "remote": hop.remote,
                "remoteOnce": hop.remote_once,
                "intervalMin": lo,
                "intervalMax": hi,
                "remoteIPs": ips,
                "remotePorts": hop.ports
            });
            "udphop.Config"
        }
        "realm" => {
            let r = m
                .udp_realm
                .as_ref()
                .ok_or_else(|| fail("missing realm settings"))?;
            let scheme = match r.scheme {
                xray_config::RealmScheme::Https => "https",
                xray_config::RealmScheme::Http => "http",
            };
            let mut v = json!({
                "scheme": scheme,
                "host": r.host,
                "port": r.port_text,
                "token": r.token.as_str(),
                "ID": r.id,
                "stunServers": s["stunServers"],
                "IPMode": s["ipMode"].as_str().unwrap_or_default().to_ascii_lowercase(),
                "portMapping": s["portMapping"]
            });
            if !s["tlsConfig"].is_null() {
                v["tlsConfig"] = embedded_tls(&s["tlsConfig"])?;
            }
            s = v;
            "realm.Config"
        }
        "xdns" => {
            let x = m
                .udp_xdns
                .as_ref()
                .ok_or_else(|| fail("missing XDNS settings"))?;
            let mut domains = vec![];
            for group in list(&s["domains"]) {
                for name in list(&group["names"]) {
                    let mut v = group.clone();
                    v.as_object_mut().unwrap().remove("names");
                    v["name"] = name.clone();
                    for (key, n) in [("lenLimit", 255), ("labelLimit", 63)] {
                        if num(&v[key]) == 0 {
                            v[key] = json!(n);
                        }
                    }
                    domains.push(v);
                }
            }
            let mut resolvers = vec![];
            for group in list(&s["resolvers"]) {
                for _ in list(&group["addrs"]) {
                    let r = x
                        .resolvers
                        .get(resolvers.len())
                        .ok_or_else(|| fail("missing XDNS resolver"))?;
                    let protocol = match r.protocol {
                        xray_config::XdnsProtocol::Https => "https",
                        xray_config::XdnsProtocol::Tcp => "tcp",
                        xray_config::XdnsProtocol::Udp => "udp",
                    };
                    let mut v = json!({"type":protocol,"addr":r.address,"worker":r.worker});
                    if !group["tlsConfig"].is_null() {
                        v["tlsConfig"] = embedded_tls(&group["tlsConfig"])?;
                    }
                    if let Some(params) = &r.quic {
                        v["quicConfig"] = quic(group["quicConfig"].clone(), params)?;
                    }
                    resolvers.push(v);
                }
            }
            s = json!({"domains":domains,"resolvers":resolvers,"extraPoll":x.extra_poll});
            "xdns.Config"
        }
        "xmc" => {
            let x = m
                .tcp_xmc
                .as_ref()
                .ok_or_else(|| fail("missing XMC settings"))?;
            if x.yggdrasil.is_some() {
                return Err(fail(
                    "XMC Yggdrasil uses per-process keys and cannot be rebuilt",
                ));
            }
            let (private, public) = xray_transport::xmc::legacy_config_keys(&x.password)
                .map_err(|_| fail("invalid XMC configuration key"))?;
            let profiles = x
                .profiles
                .iter()
                .map(|p| {
                    json!({
                        "username": p.username,
                        "uuid": STANDARD.encode(p.uuid),
                        "texturesValue": p.textures_value,
                        "texturesSignature": p.textures_signature
                    })
                })
                .collect::<Vec<_>>();
            let paddings = x
                .paddings
                .iter()
                .map(|p| {
                    json!({
                        "lengthMin": p.length_min,
                        "lengthMax": p.length_max,
                        "direction": p.direction,
                        "delayMin": p.delay_min,
                        "delayMax": p.delay_max
                    })
                })
                .collect::<Vec<_>>();
            s = json!({
                "hostname": x.hostname,
                "password": x.password.as_str(),
                "profiles": profiles,
                "paddings": paddings,
                "noPadding": x.no_padding,
                "dataChannel": x.data_channel,
                "paddingChannel": x.padding_channel,
                "protocolVersion": x.protocol_version,
                "rsaPrivateKey": STANDARD.encode(private.as_slice()),
                "rsaPublicKey": STANDARD.encode(public)
            });
            "xmc.Config"
        }
        "xicmp" => {
            rename(&mut s, "ips", "IPs");
            rename(&mut s, "dgram", "DGRAM");
            "xicmp.Config"
        }
        "turn" => {
            rename(&mut s, "noChannelBind", "disableChannelBind");
            "turn.Config"
        }
        "noise" => {
            let n = m
                .udp_noise
                .as_ref()
                .ok_or_else(|| fail("missing noise settings"))?;
            let items = n
                .items
                .iter()
                .map(|i| {
                    let mut v = json!({"delayMin":i.delay_ms.from,"delayMax":i.delay_ms.to});
                    if i.segments.is_empty() {
                        v["packet"] = json!(STANDARD.encode(&i.packet));
                        v["randMin"] = json!(i.random_length.from);
                        v["randMax"] = json!(i.random_length.to);
                        v["randRangeMin"] = json!(i.random_bytes.from);
                        v["randRangeMax"] = json!(i.random_bytes.to);
                    } else {
                        v["segments"] = json!(i.segments.iter().map(segment).collect::<Vec<_>>());
                    }
                    v
                })
                .collect::<Vec<_>>();
            s = json!({"resetMin":n.reset_secs.from,"resetMax":n.reset_secs.to,"items":items});
            "noise.Config"
        }
        "header-custom" if tcp => {
            let h = m
                .tcp_header_custom
                .as_ref()
                .ok_or_else(|| fail("missing TCP header"))?;
            for (k, seqs) in [
                ("clients", &h.clients),
                ("servers", &h.servers),
                ("errors", &h.errors),
            ] {
                s[k] = json!(seqs
                    .iter()
                    .map(|seq| json!({"sequence":header(seq,true)}))
                    .collect::<Vec<_>>());
            }
            "header.custom.TCPConfig"
        }
        "header-custom" => {
            let h = m
                .udp_header_custom
                .as_ref()
                .ok_or_else(|| fail("missing UDP header"))?;
            s = json!({"client":header(&h.client,false),"server":header(&h.server,false)});
            if h.standalone {
                "header.custom.UDPStandaloneConfig"
            } else {
                "header.custom.UDPConfig"
            }
        }
        _ => return Err(CliError::Tool(format!("unsupported protobuf mask: {kind}"))),
    };
    from_json(&format!("{PREFIX}{name}"), s)
}

fn segment(seg: &NoiseSegment) -> Json {
    let (kind, r) = match seg {
        NoiseSegment::Bytes(b) => return json!({"bytes":STANDARD.encode(b)}),
        NoiseSegment::Random(r) => ("RANDOM", r),
        NoiseSegment::RandomLetters(r) => ("RANDOM_ASCII", r),
        NoiseSegment::RandomDigits(r) => ("RANDOM_DIGIT", r),
        NoiseSegment::Timestamp => return json!({"kind":"TIMESTAMP"}),
        NoiseSegment::Counter => return json!({"kind":"COUNTER"}),
        NoiseSegment::Nonce => return json!({"kind":"NONCE"}),
    };
    json!({"kind":kind,"minSize":r.from,"maxSize":r.to})
}
fn expr(e: &HeaderCustomExpr) -> Json {
    let args = e
        .args
        .iter()
        .map(|a| match a {
            HeaderCustomArg::Bytes(b) => json!({"bytes":STANDARD.encode(b)}),
            HeaderCustomArg::U64(n) => json!({"u64":n}),
            HeaderCustomArg::Reuse(v) => json!({"var":v}),
            HeaderCustomArg::Metadata(v) => json!({"metadata":v}),
            HeaderCustomArg::Transform(t) => json!({"expr":expr(t)}),
        })
        .collect::<Vec<_>>();
    json!({"op":e.op,"args":args})
}
fn header(items: &[HeaderCustomItem], tcp: bool) -> Vec<Json> {
    items
        .iter()
        .map(|i| {
            let mut v = json!({
                "rand": i.rand,
                "randMin": i.rand_range.0,
                "randMax": i.rand_range.1,
                "packet": STANDARD.encode(&i.packet),
                "save": i.capture,
                "var": i.reuse
            });
            if tcp {
                v["delayMin"] = json!(i.delay.0);
                v["delayMax"] = json!(i.delay.1);
            }
            if let Some(t) = &i.transform {
                v["expr"] = expr(t);
            }
            v
        })
        .collect()
}

pub(super) fn restore(src: &Json, out: &mut Json) -> Result<(), CliError> {
    for (field, key) in [("tcpmasks", "tcp"), ("udpmasks", "udp")] {
        if let Some(items) = src[field].as_array() {
            out["finalmask"][key] =
                Json::Array(items.iter().map(decode).collect::<Result<_, _>>()?);
        }
    }
    if let Some(mut q) = src.get("quicParams").cloned() {
        restore_quic(&mut q);
        out["finalmask"]["quicParams"] = q;
    }
    Ok(())
}

fn decode(mask: &Json) -> Result<Json, CliError> {
    let mut s = mask.clone();
    let name = mask["_TypedMessage_"]
        .as_str()
        .and_then(|t| t.strip_prefix(PREFIX))
        .ok_or_else(|| fail("invalid mask message"))?;
    s.as_object_mut().unwrap().remove("_TypedMessage_");
    let kind = match name {
        "mkcp.original.Config" => "mkcp-legacy",
        "mkcp.aes128gcm.Config" => {
            rename(&mut s, "password", "value");
            "mkcp-legacy"
        }
        "mkcp.header.Config" => {
            let id = mask["ID"].as_u64().unwrap_or_default();
            let h = HEADERS
                .get(id as usize)
                .ok_or_else(|| fail("invalid mKCP header id"))?;
            s = json!({"header":h});
            if id == 0 {
                s["value"] = mask["domain"].clone();
            }
            "mkcp-legacy"
        }
        "fragment.Config" => {
            s = json!({"maxSplit":range(&mask["maxSplitMin"],&mask["maxSplitMax"])});
            match (num(&mask["packetsFrom"]), num(&mask["packetsTo"])) {
                (0, 1) => s["packets"] = json!("tlshello"),
                (0, 0) => {}
                (a, b) => s["packets"] = json!(format!("{a}-{b}")),
            }
            for key in ["lengths", "delays"] {
                let lo = list(&mask[format!("{key}Min")]);
                let hi = list(&mask[format!("{key}Max")]);
                if lo.len() != hi.len() || lo.is_empty() {
                    return Err(fail("invalid fragment ranges"));
                }
                s[key] = Json::Array(lo.iter().zip(hi).map(|(a, b)| range(a, b)).collect());
            }
            "fragment"
        }
        "filter.Config" => {
            s = json!({});
            for (a, b) in [
                ("blockedSourceIps", "blockedSourceIPs"),
                ("allowedSourceIps", "allowedSourceIPs"),
            ] {
                s[b] = json!(list(&mask[a])
                    .iter()
                    .map(routing::restore_ip)
                    .collect::<Result<Vec<_>, _>>()?);
            }
            "filter"
        }
        "salamander.GeckoConfig" => {
            s = json!({
                "password": mask["password"],
                "packetSize": range(&mask["MinPacketSize"],&mask["MaxPacketSize"])
            });
            "salamander"
        }
        "salamander.Config" => "salamander",
        "proxyprotocol.Config" => "proxy-protocol",
        "sudoku.Config" => "sudoku",
        "udphop.Config" => {
            let modes = [
                ("local", "intervalLocal"),
                ("remote", "intervalRemote"),
                ("remoteOnce", "perConnRemote"),
            ]
            .into_iter()
            .filter_map(|(k, v)| (mask[k] == true).then_some(v))
            .collect::<Vec<_>>();
            s = json!({"mode":modes.join(","),"interval":range(&mask["intervalMin"],&mask["intervalMax"])});
            if let Some(ips) = mask.get("remoteIPs") {
                s["remoteIPs"] = ips.clone();
            }
            if let Some(ports) = mask["remotePorts"].as_array() {
                s["remotePorts"] = json!(ports
                    .iter()
                    .map(Json::to_string)
                    .collect::<Vec<_>>()
                    .join(","));
            }
            "udphop"
        }
        "realm.Config" => {
            let scheme = match mask["scheme"].as_str() {
                Some("https") => "realm",
                Some("http") => "realm+http",
                _ => return Err(fail("invalid realm scheme")),
            };
            let get = |k: &str| mask[k].as_str().unwrap_or_default();
            let host = get("host");
            let host = if host.contains(':') {
                format!("[{host}]")
            } else {
                host.to_string()
            };
            s = json!({
                "url": format!("{scheme}://{}@{host}:{}/{}",escape(get("token")),get("port"),escape(get("ID"))),
                "stunServers": mask["stunServers"]
            });
            for (a, b) in [
                ("IPMode", "ipMode"),
                ("portMapping", "portMapping"),
                ("tlsConfig", "tlsConfig"),
            ] {
                if let Some(v) = mask.get(a) {
                    s[b] = v.clone();
                }
            }
            restore_tls(&mut s)?;
            "realm"
        }
        "xdns.Config" => {
            if let Some(domains) = s["domains"].as_array_mut() {
                for v in domains {
                    let name = v
                        .as_object_mut()
                        .unwrap()
                        .remove("name")
                        .ok_or_else(|| fail("missing XDNS name"))?;
                    v["names"] = json!([name]);
                }
            }
            if let Some(resolvers) = s["resolvers"].as_array_mut() {
                for v in resolvers {
                    let t = v
                        .as_object_mut()
                        .unwrap()
                        .remove("type")
                        .unwrap_or_default();
                    let addr = v
                        .as_object_mut()
                        .unwrap()
                        .remove("addr")
                        .unwrap_or_default();
                    v["addrs"] = if t == "https" {
                        json!([addr])
                    } else {
                        json!([format!(
                            "{}://{}",
                            t.as_str().unwrap_or_default(),
                            addr.as_str().unwrap_or_default()
                        )])
                    };
                    restore_tls(v)?;
                    if let Some(q) = v.get_mut("quicConfig") {
                        restore_quic(q);
                    }
                }
            }
            "xdns"
        }
        "xmc.Config" => {
            let obj = s.as_object_mut().unwrap();
            obj.remove("rsaPrivateKey");
            obj.remove("rsaPublicKey");
            if let Some(profiles) = obj.get_mut("profiles").and_then(Json::as_array_mut) {
                for profile in profiles {
                    let bytes: Vec<u8> = serde_json::from_value(profile["uuid"].clone())
                        .map_err(|_| fail("invalid XMC UUID"))?;
                    profile["uuid"] = json!(uuid::Uuid::from_slice(&bytes)
                        .map_err(|_| fail("invalid XMC UUID"))?
                        .to_string());
                }
            }
            if let Some(turns) = obj.get_mut("paddings").and_then(Json::as_array_mut) {
                for p in turns {
                    let direction = match num(&p["direction"]) {
                        1 => "c2s",
                        2 => "s2c",
                        _ => return Err(fail("invalid XMC direction")),
                    };
                    let length = range(&p["lengthMin"], &p["lengthMax"]).to_string();
                    let delay = range(&p["delayMin"], &p["delayMax"]).to_string();
                    *p = json!({
                        "direction": direction,
                        "length": length.trim_matches('"'),
                        "delay": delay.trim_matches('"')
                    });
                }
            }
            "xmc"
        }
        "xicmp.Config" => {
            rename(&mut s, "IPs", "ips");
            rename(&mut s, "DGRAM", "dgram");
            "xicmp"
        }
        "turn.Config" => {
            rename(&mut s, "disableChannelBind", "noChannelBind");
            "turn"
        }
        "noise.Config" => {
            if mask.get("script").is_some() {
                return Err(fail("unsupported noise script"));
            }
            let mut items = vec![];
            for item in list(&mask["items"]) {
                let mut v = json!({"delay":range(&item["delayMin"],&item["delayMax"])});
                if let Some(segments) = item["segments"].as_array() {
                    let mut exp = String::new();
                    for seg in segments {
                        let size = range(&seg["minSize"], &seg["maxSize"]).to_string();
                        let size = size.trim_matches('"');
                        exp.push_str(&match seg["kind"].as_str().unwrap_or("BYTES") {
                            "BYTES" => format!("<b {}>", super::stream::hex(&seg["bytes"])?),
                            "RANDOM" => format!("<r {size}>"),
                            "RANDOM_ASCII" => format!("<rc {size}>"),
                            "RANDOM_DIGIT" => format!("<rd {size}>"),
                            "COUNTER" => "<c>".into(),
                            "TIMESTAMP" => "<t>".into(),
                            "NONCE" => "<n>".into(),
                            _ => return Err(fail("invalid noise segment")),
                        });
                    }
                    v["type"] = json!("exp");
                    v["packet"] = json!(exp);
                } else {
                    v["rand"] = range(&item["randMin"], &item["randMax"]);
                    v["randRange"] = range(&item["randRangeMin"], &item["randRangeMax"]);
                    if let Some(packet) = item.get("packet") {
                        v["packet"] = packet.clone();
                    }
                }
                items.push(v);
            }
            s = json!({"reset":range(&mask["resetMin"],&mask["resetMax"]),"noise":items});
            "noise"
        }
        "header.custom.TCPConfig" => {
            for k in ["clients", "servers", "errors"] {
                s[k] = Json::Array(
                    list(&mask[k])
                        .iter()
                        .map(|seq| restore_header(&seq["sequence"], true))
                        .collect(),
                );
            }
            "header-custom"
        }
        "header.custom.UDPConfig" | "header.custom.UDPStandaloneConfig" => {
            if name.ends_with("StandaloneConfig") {
                s["mode"] = json!("standalone");
            }
            for k in ["client", "server"] {
                s[k] = restore_header(&mask[k], false);
            }
            "header-custom"
        }
        _ => return Err(fail("unsupported protobuf mask")),
    };
    Ok(json!({"type":kind,"settings":s}))
}

fn restore_header(items: &Json, tcp: bool) -> Json {
    Json::Array(
        list(items)
            .iter()
            .map(|item| {
                let mut v = json!({"randRange":range(&item["randMin"],&item["randMax"])});
                if tcp {
                    v["delay"] = range(&item["delayMin"], &item["delayMax"]);
                }
                for (a, b) in [
                    ("rand", "rand"),
                    ("packet", "packet"),
                    ("save", "capture"),
                    ("var", "reuse"),
                ] {
                    if let Some(value) = item.get(a) {
                        v[b] = value.clone();
                    }
                }
                if let Some(e) = item.get("expr") {
                    v["transform"] = restore_expr(e);
                }
                v
            })
            .collect(),
    )
}
fn restore_expr(e: &Json) -> Json {
    let args = list(&e["args"])
        .iter()
        .map(|arg| {
            let a = &arg["Value"];
            if let Some(inner) = a.get("Expr") {
                return json!({"transform":restore_expr(inner)});
            }
            for (k, key) in [
                ("Bytes", "bytes"),
                ("Var", "reuse"),
                ("U64", "u64"),
                ("Metadata", "metadata"),
            ] {
                if let Some(v) = a.get(k) {
                    return json!({(key):v});
                }
            }
            Json::Null
        })
        .collect::<Vec<_>>();
    json!({"op":e["op"],"args":args})
}

fn quic(mut q: Json, params: &xray_config::QuicParamsSettings) -> Result<Json, CliError> {
    for (a, b) in QUIC {
        rename(&mut q, a, b);
    }
    q["brutalUp"] = json!(params.brutal_up_bytes_per_sec);
    q["brutalDown"] = json!(params.brutal_down_bytes_per_sec);
    for (key, default) in [("bbrProfile", "standard"), ("congestion", "")] {
        q[key] = json!(q[key]
            .as_str()
            .filter(|s| !s.is_empty())
            .unwrap_or(default)
            .to_ascii_lowercase());
    }
    let object = q
        .as_object_mut()
        .ok_or_else(|| fail("invalid QUIC parameters"))?;
    object.remove("debug");
    object.remove("udpHop");

    Ok(q)
}
fn restore_quic(q: &mut Json) {
    for (a, b) in QUIC {
        rename(q, b, a);
    }
    for key in ["brutalUp", "brutalDown"] {
        if let Some(n) = q[key].as_u64() {
            q[key] = json!(format!("{}bps", u128::from(n) * 8));
        }
    }
}
fn embedded_tls(v: &Json) -> Result<Json, CliError> {
    serde_json::to_value(super::stream::tls(v.clone())?)
        .map_err(|_| fail("invalid nested TLS settings"))
}
fn restore_tls(v: &mut Json) -> Result<(), CliError> {
    if let Some(tls) = v.get_mut("tlsConfig") {
        let name = "xray.transport.internet.tls.Config";
        tls["_TypedMessage_"] = json!(name);
        *tls = super::stream::restore_security(name, tls.take())?;
    }
    Ok(())
}
fn escape(value: &str) -> String {
    value
        .bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
                char::from(b).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

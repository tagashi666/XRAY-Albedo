//! Xray HandlerService and RoutingService command-line client.
use super::{client, client_message};
use crate::{
    config_pb::{msg, pack, validate_local_auth_keys, vmess_account},
    convert::{fail, POOL},
    CliError,
};
use prost_reflect::{DynamicMessage, Value};
use serde_json::{json, Value as Json};
use std::{path::Path, time::Duration};

const HANDLER: &str = "xray.app.proxyman.command.HandlerService";
const ROUTER: &str = "xray.app.router.command.RoutingService";

pub(super) fn handles(args: &[String], local: bool) -> bool {
    if !matches!(
        args.first().map(String::as_str),
        Some(
            "adi"
                | "rmi"
                | "ado"
                | "rmo"
                | "lsi"
                | "lso"
                | "adu"
                | "rmu"
                | "inbounduser"
                | "inboundusercount"
                | "adrules"
                | "rmrules"
                | "lsrules"
                | "sib"
                | "bi"
                | "bo"
        )
    ) {
        return false;
    }
    let mut grpc = !local;
    let mut i = 1;
    // The local API accepts --server after positional tags too. Never
    // redirect a Unix request to the default TCP management endpoint.
    while i < args.len() && args[i] != "--" {
        if !args[i].starts_with('-') {
            i += 1;
            continue;
        }
        let (key, inline) = crate::split_flag(&args[i]);
        if key == "control-socket" {
            return false;
        }
        if !matches!(key, "r" | "remove" | "clear" | "json" | "reset" | "append") {
            if inline.is_none() {
                i += 1;
            }
            if matches!(key, "server" | "s") {
                grpc = inline
                    .or_else(|| args.get(i).map(String::as_str))
                    .is_some_and(|s| s.contains(':') && !s.starts_with('/'));
            }
        }
        i += 1;
    }
    grpc
}

#[derive(Default)]
struct Options {
    server: String,
    seconds: u64,
    json: bool,
    only_tags: bool,
    append: bool,
    remove: bool,
    reset: bool,
    tag: String,
    email: String,
    inbound: String,
    outbound: String,
    rule_tag: String,
    items: Vec<String>,
}

impl Options {
    fn parse(args: &[String]) -> Result<Self, CliError> {
        let mut opts = Self {
            server: "127.0.0.1:8080".into(),
            seconds: 3,
            rule_tag: "sourceIpBlock".into(),
            ..Self::default()
        };
        let mut i = 1;
        while i < args.len() {
            if !args[i].starts_with('-') || args[i] == "-" {
                opts.items.push(args[i].clone());
                i += 1;
                continue;
            }
            if args[i] == "--" {
                i += 1;
                break;
            }
            let (key, inline) = crate::split_flag(&args[i]);
            match key {
                "json" => opts.json = crate::bool_value(inline)?,
                "append" => opts.append = crate::bool_value(inline)?,
                "reset" => opts.reset = crate::bool_value(inline)?,
                "r" | "remove" | "clear" => opts.remove = crate::bool_value(inline)?,
                _ => {
                    let value = crate::take_value(args, &mut i, inline, key, "api")?;
                    match key {
                        "s" | "server" => opts.server = value,
                        "t" | "timeout" => {
                            opts.seconds = value
                                .parse::<u64>()
                                .ok()
                                .filter(|n| (1..=86400).contains(n))
                                .ok_or_else(|| fail("invalid timeout"))?
                        }
                        "isOnlyTags" => opts.only_tags = value == "true",
                        "tag" | "b" | "balancer" => opts.tag = value,
                        "email" => opts.email = value,
                        "inbound" => opts.inbound = value,
                        "outbound" => opts.outbound = value,
                        "ruletag" => opts.rule_tag = value,
                        _ => return Err(fail("invalid API option")),
                    }
                }
            }
            i += 1;
        }
        opts.items.extend_from_slice(&args[i..]);
        Ok(opts)
    }
}

struct Request {
    path: String,
    body: DynamicMessage,
    notice: Option<String>,
}
impl Request {
    fn new<const N: usize>(
        rpc: &'static str,
        fields: [(&str, Value); N],
    ) -> Result<Self, CliError> {
        let path = format!(
            "/{}/{rpc}",
            if rpc == "AddRule" || rpc == "RemoveRule" {
                ROUTER
            } else {
                HANDLER
            }
        );
        let method = super::method(&path).map_err(|(_, msg)| fail(msg))?;
        let body = msg(method.input().full_name(), fields)?;
        Ok(Self {
            path,
            body,
            notice: None,
        })
    }
    fn announce(mut self, line: String) -> Self {
        self.notice = Some(line);
        self
    }
    fn alter(tag: &str, operation: DynamicMessage) -> Result<Self, CliError> {
        Self::new(
            "AlterInbound",
            [
                ("tag", Value::String(tag.into())),
                ("operation", pack(operation)?),
            ],
        )
    }
    fn add_rule(routing: Json, append: bool) -> Result<Self, CliError> {
        let config = crate::config_pb::encode_routing(routing)?;
        Self::new(
            "AddRule",
            [
                ("config", pack(config)?),
                ("shouldAppend", Value::Bool(append)),
            ],
        )
    }
}

fn string(item: &Json, key: &str) -> Result<String, CliError> {
    item[key]
        .as_str()
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| fail(&format!("missing or invalid {key}")))
}

// AlterInbound takes a protocol.User, independent of the handler's listener,
// transport or TLS files. Only the account must be packed as a TypedMessage.
fn account(protocol: &str, settings: &Json, user: &Json) -> Result<Value, CliError> {
    let (kind, fields) = match protocol {
        "socks" | "http" | "mixed" => (
            if protocol == "mixed" {
                "socks"
            } else {
                protocol
            },
            json!({"username":string(user,"user")?,"password":string(user,"pass")?}),
        ),
        "trojan" => (protocol, json!({"password":string(user,"password")?})),
        "masque" => (protocol, json!({"password":string(user,"pass")?})),
        "hysteria" => ("hysteria.account", json!({"auth":string(user,"auth")?})),
        "shadowsocks"
            if settings["method"]
                .as_str()
                .is_some_and(|s| s.starts_with("2022-")) =>
        {
            ("shadowsocks_2022", json!({"key":string(user,"password")?}))
        }
        "shadowsocks" => {
            let cipher = match string(user, "method")?.to_ascii_lowercase().as_str() {
                "aes-128-gcm" | "aead_aes_128_gcm" => 5,
                "aes-256-gcm" | "aead_aes_256_gcm" => 6,
                "chacha20-poly1305" | "chacha20-ietf-poly1305" | "aead_chacha20_poly1305" => 7,
                "xchacha20-poly1305" | "xchacha20-ietf-poly1305" | "aead_xchacha20_poly1305" => 8,
                _ => return Err(fail("unsupported Shadowsocks method")),
            };
            (
                protocol,
                json!({"password":string(user,"password")?,"cipherType":cipher}),
            )
        }
        "vmess" | "vless" => {
            let id = string(user, "id")?;
            let id = if id.len() <= 30 {
                crate::tools::uuid_v5(&id)
            } else {
                uuid::Uuid::parse_str(&id)
                    .map_err(|_| fail("invalid UUID"))?
                    .to_string()
            };
            if protocol == "vmess" {
                return pack(vmess_account(
                    id,
                    user.get("security"),
                    user.get("experiments"),
                )?);
            }
            let flow = user["flow"]
                .as_str()
                .filter(|s| !s.is_empty())
                .or_else(|| settings["flow"].as_str())
                .unwrap_or_default();
            if !matches!(flow, "" | "xtls-rprx-vision")
                || !user["reverse"].is_null()
                || !user["encryption"].as_str().unwrap_or_default().is_empty()
            {
                return Err(fail("unsupported VLESS inbound user settings"));
            }
            (protocol, json!({"id":id,"flow":flow}))
        }
        _ => return Err(fail("unsupported inbound account protocol")),
    };
    let desc = POOL
        .get_message_by_name(&format!("xray.proxy.{kind}.Account"))
        .ok_or_else(|| fail("missing account descriptor"))?;
    pack(DynamicMessage::deserialize(desc, fields).map_err(|_| fail("invalid account fields"))?)
}

fn add_users(inbound: &Json, requests: &mut Vec<Request>) -> Result<(), CliError> {
    let tag = string(inbound, "tag")?;
    let protocol = string(inbound, "protocol")?.to_ascii_lowercase();
    let settings = &inbound["settings"];
    let local = matches!(protocol.as_str(), "http" | "socks" | "mixed");
    if local {
        validate_local_auth_keys(settings)?;
    }
    let users = if local && !settings["accounts"].is_null() {
        &settings["accounts"]
    } else if !local && !settings["clients"].is_null() {
        &settings["clients"]
    } else {
        &settings["users"]
    };
    let users = match users {
        Json::Array(list) => list.as_slice(),
        Json::Null if protocol == "shadowsocks" => std::slice::from_ref(settings),
        Json::Null => return Ok(()),
        _ => return Err(fail("invalid inbound users")),
    };
    for user in users {
        let Some(email) = user[if local { "user" } else { "email" }]
            .as_str()
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let level = if local {
            &settings["userLevel"]
        } else {
            &user["level"]
        };
        let level = if level.is_null() {
            0
        } else {
            serde_json::from_value(level.clone()).map_err(|_| fail("invalid user level"))?
        };
        let body = msg(
            "xray.common.protocol.User",
            [
                ("email", Value::String(email.into())),
                ("level", Value::U32(level)),
                ("account", account(&protocol, settings, user)?),
            ],
        )?;
        let op = msg(
            "xray.app.proxyman.command.AddUserOperation",
            [("user", Value::Message(body))],
        )?;
        requests.push(Request::alter(&tag, op)?.announce(format!("add user: {email}")));
    }
    Ok(())
}

async fn changes(command: &str, opts: &Options) -> Result<Vec<Request>, CliError> {
    let mut requests = Vec::new();
    let mut items = opts.items.clone();
    if items.is_empty() {
        match command {
            "rmrules" | "sib" => {
                let raw = crate::convert::read("stdin:").await?;
                items = std::str::from_utf8(&raw)
                    .map_err(|_| fail("invalid stdin"))?
                    .split_whitespace()
                    .map(str::to_owned)
                    .collect();
                if items.is_empty() {
                    return Err(fail("missing rule arguments"));
                }
            }
            "rmu" => return Err(fail("missing user email")),
            _ => items.push("stdin:".into()),
        }
    }
    if command == "sib" {
        let inbound: Vec<_> = (!opts.inbound.is_empty())
            .then_some(&opts.inbound)
            .into_iter()
            .collect();
        let rule = json!({"ruleTag":opts.rule_tag,"source":items,"inboundTag":inbound,"outboundTag":opts.outbound});
        if opts.reset {
            requests.push(Request::new(
                "RemoveRule",
                [("ruleTag", Value::String(opts.rule_tag.clone()))],
            )?);
        }
        requests.push(Request::add_rule(json!({"rules":[rule]}), true)?);
        return Ok(requests);
    }
    for item in items {
        match command {
            "rmrules" => requests.push(Request::new(
                "RemoveRule",
                [("ruleTag", Value::String(item))],
            )?),
            "rmu" => {
                if opts.tag.is_empty() {
                    return Err(fail("inbound tag not specified"));
                }
                let op = msg(
                    "xray.app.proxyman.command.RemoveUserOperation",
                    [("email", Value::String(item.clone()))],
                )?;
                requests
                    .push(Request::alter(&opts.tag, op)?.announce(format!("remove user: {item}")));
            }
            "rmi" | "rmo" => {
                let (section, rpc) = if command == "rmi" {
                    ("inbounds", "RemoveInbound")
                } else {
                    ("outbounds", "RemoveOutbound")
                };
                let tags = if matches!(item.as_str(), "stdin:" | "-")
                    || item.starts_with("https://")
                    || item.starts_with("http://")
                    || Path::new(&item).is_file()
                {
                    let root = crate::merge::conversion_input(&[item]).await?;
                    root[section]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .map(|handler| string(handler, "tag"))
                        .collect::<Result<Vec<_>, _>>()?
                } else {
                    vec![item]
                };
                for tag in tags {
                    let line = format!("removing: {tag}");
                    requests.push(Request::new(rpc, [("tag", Value::String(tag))])?.announce(line));
                }
            }
            _ => {
                let mut root = crate::merge::conversion_input(&[item]).await?;
                match command {
                    "adrules" => {
                        if !root["routing"].is_object() {
                            return Err(fail("missing routing field"));
                        }
                        requests.push(Request::add_rule(
                            root["routing"].take(),
                            opts.append || !requests.is_empty(),
                        )?);
                    }
                    "adu" => {
                        for inbound in root["inbounds"].as_array().into_iter().flatten() {
                            add_users(inbound, &mut requests)?;
                        }
                    }
                    "adi" | "ado" => {
                        let (section, field, rpc) = if command == "adi" {
                            ("inbounds", "inbound", "AddInbound")
                        } else {
                            ("outbounds", "outbound", "AddOutbound")
                        };
                        if !root[section].is_array() {
                            return Err(fail("missing handler list"));
                        }
                        let config =
                            crate::config_pb::encode(json!({(section):root[section].take()}))?;
                        let Some(Value::List(list)) =
                            config.get_field_by_name(field).map(|v| v.into_owned())
                        else {
                            return Err(fail("missing handlers"));
                        };
                        for handler in list {
                            let tag = handler
                                .as_message()
                                .and_then(|m| m.get_field_by_name("tag"))
                                .and_then(|s| s.as_str().map(str::to_owned))
                                .unwrap_or_default();
                            requests.push(
                                Request::new(rpc, [(field, handler)])?
                                    .announce(format!("adding: {tag}")),
                            );
                        }
                    }
                    _ => return Err(fail("unknown management command")),
                }
            }
        }
    }
    if requests.is_empty() {
        return Err(fail("no valid API operation found"));
    }
    Ok(requests)
}

fn show(value: &Json) -> Result<(), CliError> {
    println!(
        "{}",
        serde_json::to_string_pretty(value).map_err(|_| fail("invalid gRPC response"))?
    );
    Ok(())
}

fn balancer(value: &Json) {
    let info = &value["balancer"];
    if let Some(target) = info["override"]["target"].as_str() {
        println!("  - Selecting Override:\n    1   {target:<14}");
    }
    println!("  - Selects:");
    for (i, tag) in info["principleTarget"]["tag"]
        .as_array()
        .into_iter()
        .flatten()
        .enumerate()
    {
        println!("    {:<4}{:<14}", i + 1, tag.as_str().unwrap_or_default());
    }
}

async fn run(command: &str, opts: Options) -> Result<(), CliError> {
    let (service, rpc, body) = match command {
        "lsi" => (
            HANDLER,
            "ListInbounds",
            json!({"isOnlyTags":opts.only_tags}),
        ),
        "lso" => (HANDLER, "ListOutbounds", json!({})),
        "inbounduser" => (
            HANDLER,
            "GetInboundUsers",
            json!({"tag":opts.tag,"email":opts.email}),
        ),
        "inboundusercount" => (HANDLER, "GetInboundUsersCount", json!({"tag":opts.tag})),
        "lsrules" => (ROUTER, "ListRule", json!({})),
        "bo" => {
            if opts.tag.is_empty() {
                return Err(fail("balancer tag not specified"));
            }
            let target = if opts.remove {
                ""
            } else {
                opts.items
                    .first()
                    .ok_or_else(|| fail("missing target"))?
                    .as_str()
            };
            (
                ROUTER,
                "OverrideBalancerTarget",
                json!({"balancerTag":opts.tag,"target":target}),
            )
        }
        "bi" => {
            let mut tags = opts.items;
            if tags.is_empty() {
                tags.push(String::new());
            }
            for tag in tags {
                let result = client(
                    &opts.server,
                    &format!("/{ROUTER}/GetBalancerInfo"),
                    json!({"tag":tag}),
                )
                .await?;
                if opts.json {
                    show(&result)?;
                } else {
                    balancer(&result);
                }
            }
            return Ok(());
        }
        _ => {
            let requests = changes(command, &opts).await?;
            let count = requests.len();
            for request in requests {
                if let Some(line) = request.notice {
                    println!("{line}");
                }
                let result = client_message(&opts.server, &request.path, request.body).await?;
                match command {
                    "adu" => println!("result: ok"),
                    "rmu" => (),
                    _ => show(&crate::convert::render(&result, true, 0)?)?,
                }
            }
            if matches!(command, "adu" | "rmu") {
                println!(
                    "{} {count} user(s) in total.",
                    if command == "adu" { "Added" } else { "Removed" }
                );
            }
            return Ok(());
        }
    };
    let result = client(&opts.server, &format!("/{service}/{rpc}"), body).await?;
    if command != "bo" {
        show(&result)?;
    }
    Ok(())
}

pub(super) async fn execute(args: &[String]) -> Result<(), CliError> {
    let opts = Options::parse(args)?;
    tokio::time::timeout(Duration::from_secs(opts.seconds), run(&args[0], opts))
        .await
        .map_err(|_| fail("gRPC request timed out"))?
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::convert::render;

    #[test]
    fn management_transport_respects_local_selection() {
        for (args, local, expected) in [
            ("lsi", false, true),
            ("bo -b pool direct --server /tmp/control.sock", false, false),
            ("lsi", true, false),
            ("lso -s /tmp/xray.sock", false, false),
            (
                "bi --server=127.0.0.1:8080 --control-socket=/tmp/xray.sock",
                false,
                false,
            ),
            ("bo -b pool -s [::1]:8080 direct", true, true),
            ("inbounduser -tag foo -email alice", false, true),
            ("routing", false, false),
        ] {
            let args = args
                .split_whitespace()
                .map(str::to_owned)
                .collect::<Vec<_>>();
            assert_eq!(handles(&args, local), expected, "{args:?}");
        }
    }

    #[test]
    fn vmess_add_user_rejects_non_string_options_before_sending() {
        for (field, invalid) in [("security", json!(false)), ("experiments", json!(["x"]))] {
            let mut user = json!({"email":"alice","id":"example"});
            user[field] = invalid;
            let inbound = json!({"tag":"test","protocol":"vmess","settings":{"clients":[user]}});
            let mut requests = Vec::new();
            assert!(add_users(&inbound, &mut requests).is_err(), "{field}");
            assert!(requests.is_empty());
        }
    }

    #[test]
    fn mixed_case_protocols_preserve_accounts_for_conversion_and_user_updates() {
        for (protocol, canonical) in [("SOCKS", "socks"), ("Mixed", "socks"), ("HTTP", "http")] {
            let mut inbound = json!({"tag":"local", "protocol":protocol, "port":1080,
                "settings":{"accounts":[{"user":"alice","pass":"demo"}]}});
            if canonical == "socks" {
                inbound["settings"]["auth"] = json!("password");
            }
            let mut requests = Vec::new();
            add_users(&inbound, &mut requests).unwrap();
            let body = render(&requests[0].body, true, 0).unwrap();
            let account = &body["operation"]["user"]["account"];
            assert_eq!(
                account["_TypedMessage_"],
                format!("xray.proxy.{canonical}.Account")
            );
            assert_eq!(account["username"], "alice");
            assert_eq!(account["password"], "demo");
            let handler = crate::config_pb::handler(inbound.clone(), None).unwrap();
            inbound["protocol"] = json!(canonical);
            assert_eq!(handler, crate::config_pb::handler(inbound, None).unwrap());
        }
    }

    #[test]
    fn conversion_and_user_updates_reject_ambiguous_account_keys() {
        for settings in [
            json!({"Auth":"password","accounts":[{"user":"alice","pass":"pw"}]}),
            json!({"auth":"password","Accounts":[{"user":"alice","pass":"pw"}]}),
            json!({"auth":"password","users":[{"user":"alice","Pass":"pw"}]}),
            json!({"accounts":[{"user":"alice","pass":"pw"}],"Accounts":[]}),
        ] {
            let inbound = json!({"tag":"local","protocol":"SOCKS","port":1080,"settings":settings});
            let mut requests = Vec::new();
            assert!(add_users(&inbound, &mut requests).is_err());
            assert!(requests.is_empty());
            assert!(crate::config_pb::encode(json!({"inbounds":[inbound]})).is_err());
        }
    }

    #[test]
    fn accounts_use_pinned_user_and_operation_descriptors() {
        let user = json!({"email":"alice","user":"alice","level":2,"id":"example","password":"demo","auth":"demo","pass":"demo","method":"aes-128-gcm"});
        for (protocol, kind) in [
            ("http", "http"),
            ("mixed", "socks"),
            ("socks", "socks"),
            ("vless", "vless"),
            ("vmess", "vmess"),
            ("VMess", "vmess"),
            ("trojan", "trojan"),
            ("hysteria", "hysteria.account"),
            ("masque", "masque"),
            ("shadowsocks", "shadowsocks"),
            ("shadowsocks", "shadowsocks_2022"),
        ] {
            let method = if kind == "shadowsocks_2022" {
                "2022-blake3-aes-128-gcm"
            } else {
                ""
            };
            let inbound = json!({"tag":"test","protocol":protocol,"settings":{"method":method,"accounts":[user],"clients":[user]}});
            let mut requests = Vec::new();
            add_users(&inbound, &mut requests).unwrap();
            let body = render(&requests[0].body, true, 0).unwrap();
            assert_eq!(body["operation"]["user"]["email"], "alice");
            assert_eq!(
                body["operation"]["user"]["account"]["_TypedMessage_"],
                format!("xray.proxy.{kind}.Account")
            );
        }
    }
}

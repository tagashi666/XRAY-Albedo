//! Serialise management calls so each edit is checked against one generation.
//! No request can publish the text configuration before the core accepts it.
use super::{frame, RpcResult, Settings, State};
use crate::{
    config_pb as pb,
    convert::{decode, render},
    merge::config_text,
};
use prost_reflect::{DynamicMessage, MethodDescriptor, Value as Wire};
use serde_json::{json, Value};
use std::collections::BTreeSet;

pub(super) const HANDLER: &str = "xray.app.proxyman.command.HandlerService";
pub(super) const ROUTER: &str = "xray.app.router.command.RoutingService";
const INVALID: (u16, &str) = (3, "invalid or unsupported configuration");
const MISSING: (u16, &str) = (5, "tag not found");
const DUPLICATE: (u16, &str) = (6, "duplicate tag");
const FAILED: (u16, &str) = (9, "handler dependency or listener conflict");

fn tag(v: &Value) -> RpcResult<&str> {
    v["tag"]
        .as_str()
        .filter(|s| !s.trim().is_empty())
        .ok_or(INVALID)
}
fn items(v: &Value) -> &[Value] {
    v.as_array().map(Vec::as_slice).unwrap_or_default()
}
fn list(v: &mut Value) -> RpcResult<&mut Vec<Value>> {
    if v.is_null() {
        *v = json!([]);
    }
    v.as_array_mut().ok_or(INVALID)
}
fn inbound_mut<'a>(config: &'a mut Value, request: &Value) -> RpcResult<&'a mut Value> {
    let key = tag(request)?;
    list(&mut config["inbounds"])?
        .iter_mut()
        .find(|i| i["tag"] == key)
        .ok_or(MISSING)
}
fn account_protocol(inbound: &Value) -> RpcResult<&'static str> {
    // The live document retains the spelling supplied in the startup JSON.
    let protocol = inbound["protocol"].as_str().unwrap_or_default();
    if protocol.eq_ignore_ascii_case("http") {
        Ok("http")
    } else if protocol.eq_ignore_ascii_case("socks") || protocol.eq_ignore_ascii_case("mixed") {
        Ok("socks")
    } else {
        Err((12, "inbound has no account manager"))
    }
}
fn credentials(inbound: &mut Value) -> RpcResult<&mut Vec<Value>> {
    let settings = &mut inbound["settings"];
    if settings.is_null() {
        *settings = json!({});
    }
    if !settings.is_object() {
        return Err(INVALID);
    }
    let key = if settings["accounts"].is_null() && !settings["users"].is_null() {
        "users"
    } else {
        "accounts"
    };
    list(&mut settings[key])
}
fn alter(config: &mut Value, request: &Value) -> RpcResult<()> {
    let inbound = inbound_mut(config, request)?;
    let protocol = account_protocol(inbound)?;
    let op = &request["operation"];
    match op["_TypedMessage_"].as_str() {
        Some("xray.app.proxyman.command.AddUserOperation") => {
            let user = &op["user"];
            let account = &user["account"];
            let http = protocol == "http";
            let expected = if http {
                "xray.proxy.http.Account"
            } else {
                "xray.proxy.socks.Account"
            };
            if account["_TypedMessage_"] != expected {
                return Err(INVALID);
            }
            let name = account["username"]
                .as_str()
                .filter(|s| !s.is_empty())
                .ok_or(INVALID)?;
            let pass = account["password"].as_str().unwrap_or_default();
            if user["email"].as_str().is_some_and(|email| email != name)
                || user["level"].as_u64().unwrap_or_default()
                    != inbound["settings"]["userLevel"]
                        .as_u64()
                        .unwrap_or_default()
            {
                return Err(INVALID);
            }
            let accounts = credentials(inbound)?;
            if accounts.iter().any(|a| a["user"] == name) {
                return Err((6, "duplicate user"));
            }
            accounts.push(json!({"user":name,"pass":pass}));
            if !http {
                inbound["settings"]["auth"] = json!("password");
            }
        }
        Some("xray.app.proxyman.command.RemoveUserOperation") => {
            let email = op["email"]
                .as_str()
                .filter(|s| !s.is_empty())
                .ok_or(INVALID)?;
            let accounts = credentials(inbound)?;
            if !accounts.iter().any(|a| a["user"] == email) {
                return Err((5, "user not found"));
            }
            if accounts.iter().all(|a| a["user"] == email) {
                return Err((
                    9,
                    "refusing to disable authentication by removing the last account",
                ));
            }
            // Match the parser's last-write-wins map. Removing only one occurrence
            // would leave an earlier password valid.
            accounts.retain(|a| a["user"] != email);
        }
        _ => return Err((12, "unsupported inbound operation")),
    }
    Ok(())
}

fn read_users(root: &Value, req: &Value, count: bool) -> RpcResult<Value> {
    let key = tag(req)?;
    let inbound = items(&root["inbounds"])
        .iter()
        .find(|i| i["tag"] == key)
        .ok_or(MISSING)?;
    account_protocol(inbound)?;
    let s = &inbound["settings"];
    let accounts = items(if s["accounts"].is_null() {
        &s["users"]
    } else {
        &s["accounts"]
    });
    let names = accounts
        .iter()
        .map(|a| a["user"].as_str().unwrap_or_default())
        .collect::<BTreeSet<_>>();
    if count {
        return Ok(json!({"count":names.len()}));
    }
    let email = req["email"].as_str().unwrap_or_default();
    let users = names
        .into_iter()
        .filter(|name| email.is_empty() || *name == email)
        .map(|name| json!({"email":name,"level":s["userLevel"].as_u64().unwrap_or_default()}))
        .collect::<Vec<_>>();
    if !email.is_empty() && users.is_empty() {
        return Err((5, "user not found"));
    }
    Ok(json!({"users":users}))
}

fn change_rules(config: &mut Value, req: &Value, original: &DynamicMessage) -> RpcResult<()> {
    let incoming = &req["config"];
    if incoming["_TypedMessage_"] != "xray.app.router.Config" {
        return Err(INVALID);
    }
    let routing = pb::restore_routing(incoming).map_err(|_| INVALID)?;
    // Reject selectors that the JSON adapter would silently discard.
    let packed = original.get_field_by_name("config").ok_or(INVALID)?;
    let bytes = packed
        .as_message()
        .ok_or(INVALID)?
        .get_field_by_name("value")
        .ok_or(INVALID)?;
    let src =
        decode("xray.app.router.Config", bytes.as_bytes().ok_or(INVALID)?).map_err(|_| INVALID)?;
    let rebuilt = pb::encode_routing(routing.clone()).map_err(|_| INVALID)?;
    if pb::unpack(src).map_err(|_| INVALID)? != pb::unpack(rebuilt).map_err(|_| INVALID)? {
        return Err(INVALID);
    }
    for key in ["rules", "balancers"] {
        let dest = list(&mut config["routing"][key])?;
        if req["shouldAppend"] != true {
            dest.clear();
        }
        dest.extend_from_slice(items(&routing[key]));
        let field = if key == "rules" { "ruleTag" } else { "tag" };
        let mut tags = BTreeSet::new();
        for entry in dest.iter() {
            if let Some(name) = entry[field].as_str().filter(|s| !s.is_empty()) {
                if !tags.insert(name) {
                    return Err(DUPLICATE);
                }
            }
        }
    }
    Ok(())
}

fn dependency_check(config: &Value) -> RpcResult<()> {
    let out = items(&config["outbounds"]);
    let groups = items(&config["routing"]["balancers"]);
    for rule in items(&config["routing"]["rules"]) {
        if rule["outboundTag"]
            .as_str()
            .is_some_and(|s| !out.iter().any(|o| o["tag"] == s))
            || rule["balancerTag"]
                .as_str()
                .is_some_and(|s| !groups.iter().any(|o| o["tag"] == s))
        {
            return Err(FAILED);
        }
    }
    for o in out {
        for v in [
            &o["proxySettings"]["tag"],
            &o["streamSettings"]["sockopt"]["dialerProxy"],
        ] {
            if v.as_str()
                .is_some_and(|s| !s.is_empty() && !out.iter().any(|x| x["tag"] == s))
            {
                return Err(FAILED);
            }
        }
    }
    Ok(())
}

fn respond(method: &MethodDescriptor, value: Value) -> RpcResult<bytes::Bytes> {
    frame(
        DynamicMessage::deserialize(method.output(), value)
            .map_err(|_| (13, "invalid management response"))?,
    )
}

impl State {
    pub(super) async fn manage(
        &self,
        m: &MethodDescriptor,
        raw: DynamicMessage,
    ) -> RpcResult<bytes::Bytes> {
        let rpc = m.name();
        let req = render(&raw, true, 0).map_err(|_| INVALID)?;
        let mut root = self.live.lock().await;
        match rpc {
            "ListInbounds" | "ListOutbounds" => {
                let inbound = rpc == "ListInbounds";
                let key = if inbound { "inbounds" } else { "outbounds" };
                let mut result = DynamicMessage::new(m.output());
                let mut handlers = Vec::new();
                let model = self.core.live_config();
                let mut size = 0;
                for (i, item) in items(&root[key]).iter().enumerate() {
                    let handler = if inbound && req["isOnlyTags"] == true {
                        pb::msg(
                            "xray.core.InboundHandlerConfig",
                            [(
                                "tag",
                                Wire::String(item["tag"].as_str().unwrap_or_default().into()),
                            )],
                        )
                    } else {
                        let outbound = if inbound {
                            None
                        } else {
                            Some(model.outbounds.get(i).ok_or(FAILED)?)
                        };
                        pb::handler(item.clone(), outbound)
                    }
                    .map_err(|_| INVALID)?;
                    size += prost_reflect::prost::Message::encoded_len(&handler);
                    if size > super::LIMIT {
                        return Err((8, "handler list exceeds limit"));
                    }
                    handlers.push(Wire::Message(handler));
                }
                result
                    .try_set_field_by_name(key, Wire::List(handlers))
                    .map_err(|_| INVALID)?;
                return frame(result);
            }
            "GetInboundUsers" | "GetInboundUsersCount" => {
                return respond(m, read_users(&root, &req, rpc == "GetInboundUsersCount")?)
            }
            "ListRule" => {
                let rules=items(&root["routing"]["rules"]).iter().map(|r|json!({"tag":r["outboundTag"].as_str().unwrap_or_default(),"ruleTag":r["ruleTag"].as_str().unwrap_or_default()})).collect::<Vec<_>>();
                return respond(m, json!({"rules":rules}));
            }
            "GetBalancerInfo" => {
                let name = tag(&req)?;
                let group = self
                    .core
                    .outbound_selection_snapshot()
                    .groups
                    .into_iter()
                    .find(|g| g.tag == name)
                    .ok_or(MISSING)?;
                return respond(
                    m,
                    json!({"balancer":{"override":{"target":group.override_tag.unwrap_or_default()},"principleTarget":{"tag":group.candidates}}}),
                );
            }
            "OverrideBalancerTarget" => {
                let group = req["balancerTag"].as_str().ok_or(INVALID)?;
                match req["target"].as_str().filter(|s| !s.is_empty()) {
                    Some(t) => self.core.set_outbound_selector_override(group, t),
                    None => self.core.clear_outbound_selector_override(group),
                }
                .map_err(|_| FAILED)?;
                return respond(m, json!({}));
            }
            _ => {}
        }
        let mut next = root.clone();
        let mut added = None;
        match rpc {
            "AddInbound" | "AddOutbound" => {
                let inbound = rpc == "AddInbound";
                let field = if inbound { "inbound" } else { "outbound" };
                let h = &req[field];
                let name = tag(h)?;
                let entry = if inbound {
                    pb::restore_inbound(h)
                } else {
                    pb::restore_outbound(h)
                }
                .map_err(|_| INVALID)?;
                let dest = list(&mut next[format!("{field}s")])?;
                if dest.iter().any(|v| v["tag"] == name) {
                    return Err(DUPLICATE);
                }
                if dest.len() >= 1024 {
                    return Err((8, "too many handlers"));
                }
                dest.push(entry);
                added = Some((field, dest.len() - 1));
            }
            "RemoveInbound" | "RemoveOutbound" => {
                let name = tag(&req)?;
                let inbound = rpc == "RemoveInbound";
                let dest = list(&mut next[if inbound { "inbounds" } else { "outbounds" }])?;
                let i = dest.iter().position(|v| v["tag"] == name).ok_or(MISSING)?;
                if !inbound && dest.len() == 1 {
                    return Err(FAILED);
                }
                dest.remove(i);
                if inbound
                    && items(&next["routing"]["rules"])
                        .iter()
                        .any(|r| items(&r["inboundTag"]).iter().any(|v| v == name))
                {
                    return Err(FAILED);
                }
            }
            "AlterInbound" => alter(&mut next, &req)?,
            "AddRule" => change_rules(&mut next, &req, &raw)?,
            "RemoveRule" => {
                let name = req["ruleTag"]
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .ok_or(INVALID)?;
                list(&mut next["routing"]["rules"])?.retain(|v| v["ruleTag"] != name);
            }
            _ => return Err((12, "unsupported management method")),
        }
        dependency_check(&next)?;
        let text = config_text(&next).map_err(|_| INVALID)?;
        if text.len() > super::LIMIT * 4 {
            return Err((8, "configuration exceeds limit"));
        }
        let dirs = self.settings.dirs.clone();
        let options = self.settings.options;
        let parsed = tokio::task::spawn_blocking(move || {
            xray_config::parse_xray_json_with_geodata_dirs_and_options(&text, &dirs, options)
        })
        .await
        .map_err(|_| FAILED)?
        .map_err(|_| INVALID)?
        .config;
        crate::merge::validate_observer(&parsed, options).map_err(|_| INVALID)?;
        if let Some((field, index)) = added {
            let model = if field == "outbound" {
                Some(parsed.outbounds.get(index).ok_or(INVALID)?)
            } else {
                None
            };
            let rebuilt = pb::handler(next[format!("{field}s")][index].clone(), model)
                .map_err(|_| INVALID)?;
            let original = raw
                .get_field_by_name(field)
                .ok_or(INVALID)?
                .as_message()
                .ok_or(INVALID)?
                .clone();
            if pb::unpack(original).map_err(|_| INVALID)?
                != pb::unpack(rebuilt).map_err(|_| INVALID)?
            {
                return Err(INVALID);
            }
        }
        let old = self.core.live_config();
        if matches!(rpc, "AddRule" | "RemoveRule")
            && old.routing.balancers == parsed.routing.balancers
        {
            self.core
                .replace_routing_policy(parsed.routing)
                .map_err(|_| FAILED)?;
        } else {
            let mut candidate = (*old).clone();
            candidate.inbounds = parsed.inbounds;
            candidate.outbounds = parsed.outbounds;
            candidate.default_outbound_tag = parsed.default_outbound_tag;
            candidate.routing = parsed.routing;
            let cfg = Settings::parse(&next, false).map_err(|_| INVALID)?;
            self.core
                .replace_handlers(candidate)
                .await
                .map_err(|_| FAILED)?;
            if cfg.services.contains(super::STATS) {
                self.core.enable_api_traffic(cfg.user);
                *self.counters.lock().unwrap_or_else(|e| e.into_inner()) = cfg.counters;
            }
        }
        *root = next;
        respond(m, json!({}))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn mixed_case_listener_accounts_can_be_read_added_and_removed() {
        for (protocol, kind) in [("SOCKS", "socks"), ("Mixed", "socks"), ("HTTP", "http")] {
            let mut cfg = json!({"inbounds":[{"tag":"proxy","protocol":protocol,
                "settings":{"accounts":[{"user":"alice","pass":"old"}]}}]});
            let mut req = json!({"tag":"proxy","operation":{
                "_TypedMessage_":"xray.app.proxyman.command.AddUserOperation",
                "user":{"email":"bob","account":{"_TypedMessage_":format!("xray.proxy.{kind}.Account"),
                    "username":"bob","password":"demo"}}
            }});
            alter(&mut cfg, &req).unwrap();
            assert_eq!(read_users(&cfg, &req, true).unwrap()["count"], 2);
            assert_eq!(
                cfg["inbounds"][0]["settings"]["auth"] == "password",
                kind == "socks"
            );
            req["operation"] = json!({"_TypedMessage_":"xray.app.proxyman.command.RemoveUserOperation","email":"bob"});
            alter(&mut cfg, &req).unwrap();
            assert_eq!(read_users(&cfg, &req, true).unwrap()["count"], 1);
        }
    }
    #[test]
    fn duplicate_accounts_revoke_all_prior_passwords() {
        let mut cfg = json!({"inbounds":[{"tag":"proxy","protocol":"socks","settings":{"accounts":[{"user":"a","pass":"old"},{"user":"a","pass":"new"},{"user":"b","pass":"other"}]}}]});
        let mut req = json!({"tag":"proxy","operation":{"_TypedMessage_":"xray.app.proxyman.command.RemoveUserOperation","email":"a"}});
        assert_eq!(read_users(&cfg, &req, true).unwrap()["count"], 2);
        alter(&mut cfg, &req).unwrap();
        assert_eq!(
            cfg["inbounds"][0]["settings"]["accounts"],
            json!([{"user":"b","pass":"other"}])
        );
        req["operation"]["email"] = json!("b");
        assert_eq!(alter(&mut cfg, &req).unwrap_err().0, 9);
        assert_eq!(read_users(&cfg, &req, true).unwrap()["count"], 1);
    }
}

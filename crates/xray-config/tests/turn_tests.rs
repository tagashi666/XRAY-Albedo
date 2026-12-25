//! The `turn` mask's parser against Xray-core v26.12.22's ParseServer and
//! Turn.Build vectors, plus placement and carrier rules.
use serde_json::{json, Value};
use xray_config::{parse_xray_json_legacy, TurnMask};

fn vectors() -> Value {
    serde_json::from_str(include_str!("../../../tests/fixtures/turn/vectors.json")).unwrap()
}

fn config(stream: Value) -> String {
    json!({"outbounds":[{"tag":"proxy","protocol":"vless",
        "settings":{"vnext":[{"address":"10.0.0.9","port":443,
            "users":[{"id":"00010203-0405-0607-0809-0a0b0c0d0e0f","encryption":"none"}]}]},
        "streamSettings":stream}]})
    .to_string()
}

fn kcp(masks: Value) -> String {
    config(json!({"network":"kcp","finalmask":{"udp":masks}}))
}

fn turn_settings(settings: Value) -> String {
    kcp(json!([{"type":"turn","settings":settings}]))
}

fn parse_config(text: &str) -> Result<(), Vec<String>> {
    match parse_xray_json_legacy(text) {
        Ok(_) => Ok(()),
        Err(error) => Err(error.diagnostics.into_iter().map(|d| d.message).collect()),
    }
}

#[test]
fn config_verdicts_match_xray_core() {
    let fixture: Value = serde_json::from_str(include_str!(
        "../../../tests/fixtures/turn/config-verdicts.json"
    ))
    .unwrap();
    for case in fixture["cases"].as_array().unwrap() {
        let config = json!({"outbounds": [case["outbound"]]}).to_string();
        let parsed = parse_config(&config);
        let expected_ok = match case.get("ours").and_then(Value::as_str) {
            Some(verdict) => verdict == "ok",
            None => case.get("xray").and_then(Value::as_str) == Some("ok"),
        };
        assert_eq!(
            parsed.is_ok(),
            expected_ok,
            "{}: xray={:?} ours={:?} errors={:?}",
            case["name"],
            case.get("xray"),
            case.get("ours"),
            parsed.err()
        );
    }
}

fn parse_turn(settings: Value) -> Result<TurnMask, Vec<String>> {
    match parse_xray_json_legacy(&turn_settings(settings)) {
        Ok(parsed) => Ok(parsed.config.outbounds[0].stream.udp_turn.clone().unwrap()),
        Err(error) => Err(error.diagnostics.into_iter().map(|d| d.message).collect()),
    }
}

fn refused(text: &str, expected: &str) {
    let errors: Vec<String> = parse_xray_json_legacy(text)
        .unwrap_err()
        .diagnostics
        .into_iter()
        .map(|d| d.message)
        .collect();
    assert!(
        errors.iter().any(|error| error.contains(expected)),
        "{expected:?} not in {errors:?}"
    );
}

#[test]
fn parse_server_matches_xray() {
    for case in vectors()["parseServer"].as_array().unwrap() {
        let input = case["input"].as_str().unwrap();
        let parsed = parse_turn(json!({"servers":[{
            "server": input, "username": "u", "password": "p"}]}));
        if let Some(normalized) = case.get("normalized").and_then(Value::as_str) {
            let mask = parsed.unwrap_or_else(|errors| panic!("{input:?}: {errors:?}"));
            assert_eq!(mask.servers[0].server, normalized, "{input:?}");
        } else {
            assert!(parsed.is_err(), "{input:?} should be refused");
        }
    }
}

#[test]
fn settings_read_as_turn_build_reads_them() {
    for case in vectors()["build"].as_array().unwrap() {
        let settings = case["settings"].clone();
        let parsed = parse_turn(settings.clone());
        if case.get("error").is_some() {
            assert!(parsed.is_err(), "{settings} should be refused");
            continue;
        }
        let mask = parsed.unwrap_or_else(|errors| panic!("{settings}: {errors:?}"));
        let expected = &case["normalized"];
        assert_eq!(mask.timeout_ms, expected["timeout"].as_i64().unwrap());
        assert_eq!(mask.lifetime_secs, expected["lifetime"].as_i64().unwrap());
        assert_eq!(mask.idle_secs, expected["idle"].as_i64().unwrap());
        assert_eq!(
            mask.no_channel_bind,
            expected["disableChannelBind"].as_bool().unwrap()
        );
        let servers = expected["servers"].as_array().unwrap();
        assert_eq!(mask.servers.len(), servers.len());
        for (got, want) in mask.servers.iter().zip(servers) {
            assert_eq!(got.server, want["server"].as_str().unwrap());
            assert_eq!(got.username, want["username"].as_str().unwrap());
            assert_eq!(got.password.as_str(), want["password"].as_str().unwrap());
        }
    }
}

#[test]
fn turn_is_the_last_mask_and_needs_a_udp_carrier() {
    let turn = json!({"type":"turn","settings":{"servers":[
        {"server":"turn.example.com","username":"u","password":"p"}]}});
    let noise = json!({"type":"noise","settings":{"noise":[{"rand":"10-20"}]}});
    parse_xray_json_legacy(&kcp(json!([noise.clone(), turn.clone()]))).unwrap();
    refused(
        &kcp(json!([turn.clone(), noise])),
        "turn must be the last UDP mask",
    );
    refused(
        &kcp(json!([turn.clone(), {"type":"filter","settings":{}}])),
        "turn must be the last UDP mask",
    );
    refused(
        &kcp(json!([turn.clone(), turn])),
        "only one udphop, one noise",
    );
    // A UDP carrier that cannot carry TURN is refused.
    refused(
        &config(json!({"network":"raw","finalmask":{"udp":[
            {"type":"turn","settings":{"servers":[
                {"server":"turn.example.com","username":"u","password":"p"}]}}]}})),
        "a turn UDP mask requires",
    );
}

#[test]
fn turn_carries_on_every_udp_carrier_and_control_plane_combines_with_outer_masks() {
    let turn = json!({"type":"turn","settings":{"servers":[
        {"server":"turn.example.com","username":"u","password":"p"}]}});
    // mKCP and direct freedom/WireGuard flows.
    parse_xray_json_legacy(&kcp(json!([turn.clone()]))).unwrap();
    let freedom = json!({"outbounds":[{"tag":"direct","protocol":"freedom",
        "streamSettings":{"finalmask":{"udp":[turn.clone()]}}}]})
    .to_string();
    parse_xray_json_legacy(&freedom).unwrap();
    // Hysteria, MASQUE H3 and XHTTP H3.
    for config in [
        json!({"outbounds":[{"tag":"proxy","protocol":"hysteria",
            "settings":{"version":2,"address":"127.0.0.1","port":443},
            "streamSettings":{"network":"hysteria","security":"tls",
                "tlsSettings":{"serverName":"example.com"},
                "hysteriaSettings":{"version":2,"auth":"x"},
                "finalmask":{"udp":[turn.clone()]}}}]})
        .to_string(),
        json!({"outbounds":[{"tag":"proxy","protocol":"masque",
            "settings":{"address":"masque.example","port":443},
            "streamSettings":{"network":"masque","security":"tls",
                "tlsSettings":{"serverName":"masque.example","alpn":["h3"]},
                "masqueSettings":{"host":"masque.example"},
                "finalmask":{"udp":[turn.clone()]}}}]})
        .to_string(),
        config(json!({"network":"xhttp","security":"tls",
            "tlsSettings":{"serverName":"example.com","alpn":["h3"]},
            "xhttpSettings":{"path":"/"},
            "finalmask":{"udp":[turn.clone()]}})),
    ] {
        parse_xray_json_legacy(&config).unwrap_or_else(|error| panic!("{config}: {error:?}"));
    }
}

#[test]
fn turn_settings_refuse_missing_servers_credentials_and_bad_fields() {
    refused(&turn_settings(json!({})), "servers");
    refused(&turn_settings(json!({"servers":[]})), "servers");
    refused(
        &turn_settings(json!({"servers":[null]})),
        "empty entry in \"servers\"",
    );
    refused(
        &turn_settings(json!({"servers":[{"server":"turn.example.com","username":"u"}]})),
        "\"username\" and \"password\" are required",
    );
    refused(
        &turn_settings(json!({"servers":[{"server":"turn.example.com","password":"p"}]})),
        "\"username\" and \"password\" are required",
    );
    refused(
        &turn_settings(
            json!({"servers":[{"server":"turns:turn.example.com","username":"u","password":"p"}]}),
        ),
        "invalid \"servers\" entry",
    );
    refused(
        &turn_settings(
            json!({"servers":[{"server":"turn.example.com","username":"u","password":"p"}],"timeout":"5"}),
        ),
        "64-bit integer",
    );
    refused(
        &turn_settings(
            json!({"servers":[{"server":"turn.example.com","username":"u","password":"p"}],"noChannelBind":"yes"}),
        ),
        "boolean",
    );
    // All raw timing fields reach the model unchanged; clamping is runtime.
    let mask = parse_turn(json!({"servers":[
        {"server":"turn.example.com","username":"u","password":"p"}],
        "timeout":-5,"lifetime":7200,"idle":-1,"noChannelBind":true}))
    .unwrap();
    assert_eq!(mask.timeout_ms, -5);
    assert_eq!(mask.lifetime_secs, 7200);
    assert_eq!(mask.idle_secs, -1);
    assert!(mask.no_channel_bind);
}

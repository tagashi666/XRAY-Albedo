//! Dropping a recognized condition can turn a narrow direct route into a catch-all.

use serde_json::{json, Value};
use xray_config::{parse_xray_json, DiagnosticSeverity, Network};

fn documents(routing: &Value) -> [Value; 2] {
    [
        json!({
            "outbounds": [
                {"tag": "block", "protocol": "blackhole"},
                {"tag": "direct", "protocol": "freedom"}
            ],
            "routing": routing
        }),
        // The FFI passes this scoped document to the same parser before replacement.
        json!({"routing": routing}),
    ]
}

fn reject(routing: &Value, path: &str) {
    for doc in documents(routing) {
        let err = parse_xray_json(&doc.to_string()).expect_err("unsafe route was accepted");
        assert!(
            err.diagnostics.iter().any(|d| {
                d.severity == DiagnosticSeverity::Error && d.path.as_deref() == Some(path)
            }),
            "expected {path} for {doc}, got {:?}",
            err.diagnostics
        );
    }
}

#[test]
fn unsupported_fields_cannot_silently_broaden_a_tcp_route() {
    for (field, value) in [
        ("process", json!(["no-such-process"])),
        ("vlessRoute", json!(1)),
        ("VLESSROUTE", json!("1-2")),
        ("Process", json!("no-such-process")),
        ("webhook", json!({"url": "http://127.0.0.1:8080/"})),
        ("LocalOS", json!("no-such-os")),
        ("inboundTAG", json!("other")),
        ("Domain", json!(["example.invalid"])),
    ] {
        let mut rule = json!({"network": "tcp", "outboundTag": "direct"});
        rule[field] = value;
        reject(
            &json!({"rules": [rule]}),
            &format!("$.routing.rules[0].{field}"),
        );
    }
}

#[test]
fn routing_scripts_and_misspelled_rule_collections_are_rejected() {
    reject(&json!({"script": "route.lua"}), "$.routing.script");
    reject(&json!({"Script": "route.lua"}), "$.routing.Script");
    reject(
        &json!({"Rules": [{"network": "tcp", "outboundTag": "block"}]}),
        "$.routing.Rules",
    );
}

#[test]
fn strict_fake_dns_never_silently_falls_through_to_an_upstream() {
    for mut doc in [
        json!({"dns":{"queryStrategy":"UseIPv6"}}),
        json!({"dns":{}, "fakeDns":{"ipPool":"fc00::/18","poolSize":256}}),
    ] {
        doc["dns"]["servers"] = json!(["fakedns", "192.0.2.53"]);
        let err = parse_xray_json(&doc.to_string()).unwrap_err();
        assert!(err.diagnostics.iter().any(|d| {
            d.severity == DiagnosticSeverity::Error && d.path.as_deref() == Some("$.dns.servers[0]")
        }));
    }
}

#[test]
fn policy_nulls_use_defaults_but_wrong_flag_types_are_rejected() {
    for policy in [
        json!(null),
        json!({"levels":null,"system":null}),
        json!({"levels":{"1":null},"system":{"statsOutboundUplink":null}}),
    ] {
        let parsed = parse_xray_json(&json!({"policy": policy}).to_string()).unwrap();
        assert!(parsed.config.policy.levels.is_empty());
        assert!(!parsed.config.policy.system.stats_outbound_uplink);
    }
    let mut doc =
        json!({"policy":{"levels":{"0":{"connIdle":null, "handshake":0, "statsUserOnline":null}}}});
    let parsed = parse_xray_json(&doc.to_string()).unwrap();
    assert_eq!(parsed.config.policy.levels[&0].conn_idle, None);
    assert_eq!(parsed.config.policy.levels[&0].handshake, Some(0));
    doc["policy"]["levels"]["0"]["statsUserOnline"] = json!("enabled");
    let err = parse_xray_json(&doc.to_string()).unwrap_err();
    assert!(err
        .diagnostics
        .iter()
        .any(|d| d.path.as_deref() == Some("$.policy.levels.0.statsUserOnline")));
}

#[test]
fn miscapitalized_settings_cannot_disable_authentication_or_fake_dns() {
    for (doc, path) in [
        (
            json!({"inbounds":[{"port":1080, "protocol":"SOCKS", "settings":{"Auth":"password"}}]}),
            "$.inbounds[0].settings.Auth",
        ),
        (
            json!({"inbounds":[{"port":1080, "protocol":"HTTP", "settings":{"Accounts":[{"user":"a","pass":"b"}]}}]}),
            "$.inbounds[0].settings.Accounts",
        ),
        (
            json!({"inbounds":[{"port":1080, "protocol":"SOCKS", "Settings":{"auth":"password"}}]}),
            "$.inbounds[0].Settings",
        ),
        (
            json!({"dns":{"Servers":["fakedns"],"queryStrategy":"UseIPv6"}}),
            "$.dns.Servers",
        ),
        (
            json!({"dns":{"servers":["fakedns"],"QueryStrategy":"UseIPv6"}}),
            "$.dns.QueryStrategy",
        ),
        (
            json!({"dns":{"servers":[{"address":"fakedns","Domains":["test"]},"192.0.2.53"]}}),
            "$.dns.servers[0].Domains",
        ),
        (json!({"dns":{"Script":"resolver.lua"}}), "$.dns.Script"),
    ] {
        let err = parse_xray_json(&doc.to_string()).unwrap_err();
        assert!(
            err.diagnostics
                .iter()
                .any(|d| d.path.as_deref() == Some(path)),
            "{err:?}"
        );
    }
}

#[test]
fn inbound_protocol_names_are_case_insensitive() {
    for name in ["SOCKS", "Mixed", "HTTP", "Dokodemo-Door", "Tunnel", "Tun"] {
        let mut inbound = json!({"protocol": name, "port": 1080});
        if matches!(name, "Tunnel" | "Dokodemo-Door") {
            inbound["settings"] = json!({"address":"127.0.0.1", "port":8080, "network":"tcp"});
        }
        parse_xray_json(&json!({"inbounds":[inbound]}).to_string()).unwrap();
    }
}

#[test]
fn unrelated_metadata_does_not_change_known_selectors() {
    let routing = json!({
        "vendorNotes": "ignored",
        "rules": [{
            "network": "tcp", "inboundTag": ["local"], "outboundTag": "direct",
            "processNotes": ["ignored"]
        }]
    });
    for doc in documents(&routing) {
        let parsed = parse_xray_json(&doc.to_string()).unwrap();
        let [rule] = parsed.config.routing.rules.as_slice() else {
            panic!("expected one rule for {doc}");
        };
        assert!(rule.matches_network(Some(Network::Tcp)));
        assert!(!rule.matches_network(Some(Network::Udp)));
        assert!(rule.matches_inbound(Some("local")));
        assert!(!rule.matches_inbound(Some("other")));
    }
}

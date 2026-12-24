use serde_json::Value;
use xray_config::{
    parse_xray_json, parse_xray_json_with_options, DiagnosticSeverity, ParseOptions,
};

/// The frozen reference fixture records what `xray run -test` from pinned
/// Xray-core v26.12.22 says of each strict configuration. The default parser
/// must agree; removed legacy forms may be accepted only when the caller
/// explicitly asks for them.
#[test]
fn strict_default_matches_pinned_xray_and_legacy_requires_opt_in() {
    let fixture: Value = serde_json::from_str(include_str!(
        "../../../tests/fixtures/strict-contract/config-verdicts.json"
    ))
    .unwrap();
    let cases = fixture["cases"].as_array().unwrap();
    assert!(!cases.is_empty());
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let raw = case["config"].to_string();
        let xray = case["xray"].as_str().unwrap();
        let strict = parse_xray_json(&raw);
        if xray == "ok" {
            let parsed = strict.unwrap_or_else(|error| panic!("{name}: {error:?}"));
            assert!(
                parsed.diagnostics.is_empty(),
                "{name}: {}",
                serde_json::to_string(&parsed.diagnostics).unwrap()
            );
        } else {
            let error = strict.expect_err(name);
            let expected = xray.strip_prefix("common/errors: ").unwrap_or(xray);
            let diagnostic = error
                .diagnostics
                .iter()
                .find(|d| d.severity == DiagnosticSeverity::Error)
                .unwrap_or_else(|| panic!("{name}: no error diagnostic: {error:?}"));
            assert!(
                diagnostic.message.contains(expected),
                "{name}: expected {expected:?} in {:?}",
                diagnostic.message
            );
        }

        let legacy = parse_xray_json_with_options(&raw, ParseOptions::legacy());
        let legacy_ok = case["oursLegacy"].as_str().unwrap() == "ok";
        assert_eq!(
            legacy.is_ok(),
            legacy_ok,
            "{name}: legacy opt-in result {:?}",
            legacy.err().map(|e| e.diagnostics)
        );
    }
}

#[test]
fn strict_is_the_default_and_legacy_is_explicit() {
    assert_eq!(ParseOptions::default(), ParseOptions::strict());
    assert!(!ParseOptions::strict().legacy_config);
    assert!(ParseOptions::legacy().legacy_config);
    assert_ne!(ParseOptions::default(), ParseOptions::legacy());

    let raw = serde_json::json!({
        "outbounds": [{
            "protocol": "vless",
            "settings": {"vnext": [{
                "address": "example.test", "port": 443,
                "users": [{"id": "00010203-0405-0607-0809-0a0b0c0d0e0f", "encryption": "none"}]
            }]}
        }]
    })
    .to_string();
    assert!(parse_xray_json(&raw).is_err());
    assert!(parse_xray_json_with_options(&raw, ParseOptions::strict()).is_err());
    assert!(parse_xray_json_with_options(&raw, ParseOptions::legacy()).is_ok());
}

#[test]
fn removed_fields_reject_null_presence_but_null_proxy_settings_is_absent() {
    let vless_null_vnext = serde_json::json!({
        "outbounds": [{
            "protocol": "vless",
            "settings": {
                "address": "example.test", "port": 443,
                "id": "00010203-0405-0607-0809-0a0b0c0d0e0f",
                "encryption": "none", "vnext": null
            }
        }]
    })
    .to_string();
    let error = parse_xray_json(&vless_null_vnext).unwrap_err();
    assert!(error.diagnostics.iter().any(|d| d
        .message
        .contains("VLESS outbound \"settings.vnext\" has been removed")));

    let trojan_null_servers = serde_json::json!({
        "outbounds": [{
            "protocol": "trojan",
            "settings": {
                "address": "example.test", "port": 443,
                "password": "synthetic-password", "servers": null
            },
            "streamSettings": {
                "network": "raw", "security": "tls",
                "tlsSettings": {"serverName": "example.test"}
            }
        }]
    })
    .to_string();
    let error = parse_xray_json(&trojan_null_servers).unwrap_err();
    assert!(error.diagnostics.iter().any(|d| d
        .message
        .contains("Trojan outbound \"settings.servers\" has been removed")));

    // Go decodes `proxySettings: null` into a nil *json.RawMessage, i.e. absent.
    let null_proxy = serde_json::json!({
        "outbounds": [{"protocol": "freedom", "proxySettings": null}]
    })
    .to_string();
    assert!(parse_xray_json(&null_proxy).is_ok());
}

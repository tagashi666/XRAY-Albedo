use serde_json::{json, Value};
use xray_config::{parse_xray_json_legacy, StreamTransport, XhttpSettings};

fn config(stream: Value) -> String {
    json!({"outbounds":[{"protocol":"vless","settings":{"vnext":[{
        "address":"127.0.0.1","port":443,"users":[{
            "id":"00010203-0405-0607-0809-0a0b0c0d0e0f","encryption":"none"
        }]}]},"streamSettings":stream}]})
    .to_string()
}

fn settings(stream: Value) -> Box<XhttpSettings> {
    let parsed = parse_xray_json_legacy(&config(stream)).unwrap();
    let StreamTransport::Xhttp(settings) = parsed.config.outbounds[0].stream.transport.clone()
    else {
        panic!("XHTTP")
    };
    settings
}

#[test]
fn config_check_preserves_any_h2_params_json_without_interpreting_it() {
    for value in [
        json!(null),
        json!({}),
        json!({"MaxConcurrentStreams": 100}),
        json!({"MaxReadFrameSize": "not an int", "Unknown": [1, 2, 3]}),
        json!("a string"),
        json!([1, 2]),
        json!(5),
        json!(true),
    ] {
        let parsed = settings(json!({
            "network": "xhttp",
            "xhttpSettings": {"h2Params": value}
        }));
        assert_eq!(
            parsed.h2_params,
            Some(serde_json::to_string(&value).unwrap()),
            "{value}"
        );
    }
    assert_eq!(
        settings(json!({"network": "xhttp", "xhttpSettings": {}})).h2_params,
        None
    );
}

#[test]
fn h2_params_follow_alias_priority_extra_replacement_and_download_ownership() {
    let up = settings(json!({
        "network": "xhttp",
        "splithttpSettings": {"h2Params": {"MaxReadFrameSize": 16384}},
        "xhttpSettings": {
            "h2Params": {"MaxReadFrameSize": 32768},
            "extra": {
                "h2Params": {"MaxReadFrameSize": 65536},
                "downloadSettings": {
                    "address": "127.0.0.1",
                    "port": 8443,
                    "network": "xhttp",
                    "xhttpSettings": {"h2Params": null}
                }
            }
        }
    }));
    assert_eq!(
        up.h2_params.as_deref(),
        Some(r#"{"MaxReadFrameSize":65536}"#)
    );
    let StreamTransport::Xhttp(down) = &up.download.unwrap().stream.transport else {
        panic!("XHTTP")
    };
    assert_eq!(down.h2_params.as_deref(), Some("null"));

    for extra in [json!({}), json!(null)] {
        assert_eq!(
            settings(json!({
                "network": "xhttp",
                "xhttpSettings": {
                    "h2Params": {"MaxReadFrameSize": 16384},
                    "extra": extra
                }
            }))
            .h2_params,
            None
        );
    }
}

#[test]
fn h2_params_raw_text_preserves_duplicate_keys_for_the_dial_decoder() {
    let raw = r#"{"outbounds":[{"protocol":"vless","settings":{"vnext":[{
        "address":"127.0.0.1","port":443,"users":[{
            "id":"00010203-0405-0607-0809-0a0b0c0d0e0f","encryption":"none"
        }]}]},"streamSettings":{"network":"xhttp","xhttpSettings":{
            "h2Params":{"CountError":false,"CountError":null,"MaxReadFrameSize":32768,"MaxReadFrameSize":65536}
        }}}]}"#;
    let parsed = parse_xray_json_legacy(raw).unwrap();
    let StreamTransport::Xhttp(settings) = &parsed.config.outbounds[0].stream.transport else {
        panic!("XHTTP")
    };
    assert_eq!(
        settings.h2_params.as_deref(),
        Some(
            r#"{"CountError":false,"CountError":null,"MaxReadFrameSize":32768,"MaxReadFrameSize":65536}"#
        )
    );
}

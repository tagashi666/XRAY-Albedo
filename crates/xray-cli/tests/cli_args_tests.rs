use std::{
    fs,
    net::SocketAddr,
    path::{Path, PathBuf},
};

use tokio::sync::oneshot;
use xray_cli::{
    format_bound_inbounds, format_config_warnings, load_config, load_config_with_diagnostics,
    load_config_with_options, parse_cli_args, parse_tun_fd_env_from_pairs,
    parse_tun_runtime_options_env_from_pairs, run_cli_with_shutdown, run_with_shutdown, CliArgs,
    CliError, RunArgs,
};
use xray_config::Diagnostic;
use xray_core_rs::{TunFdClosePolicy, TunFdPacketFormat, TunRuntimeOptions, TunRuntimeProfile};

#[test]
fn parses_run_dash_config() {
    let args = parse_cli_args(["xray-rust", "run", "-config", "client.json"]).unwrap();

    assert_eq!(
        args,
        CliArgs::Run(RunArgs::single(Path::new("client.json"), false))
    );
}

#[test]
fn parses_run_double_dash_config() {
    let args = parse_cli_args(["xray-rust", "run", "--config", "client.json"]).unwrap();

    assert_eq!(
        args,
        CliArgs::Run(RunArgs::single(Path::new("client.json"), false))
    );
}

#[test]
fn parses_run_with_explicit_legacy_config_option() {
    let args = parse_cli_args([
        "xray-rust",
        "run",
        "--legacy-config",
        "--config",
        "client.json",
    ])
    .unwrap();
    assert_eq!(
        args,
        CliArgs::Run(RunArgs::single(Path::new("client.json"), true))
    );
    let error = parse_cli_args([
        "xray-rust",
        "run",
        "-config",
        "client.json",
        "--legacy-config",
        "--legacy-config",
    ])
    .unwrap_err();
    assert!(matches!(
        error,
        CliError::InvalidArguments(message) if message.contains("usage:")
    ));
}

#[test]
fn rejects_unknown_command() {
    let error = parse_cli_args(["xray-rust", "definitely-not-a-command"]).unwrap_err();

    assert!(matches!(
        error,
        CliError::InvalidArguments(message) if message.contains("unknown command")
    ));
}

#[test]
fn rejects_missing_config_path() {
    let error = parse_cli_args(["xray-rust", "run", "-config"]).unwrap_err();

    assert!(matches!(
        error,
        CliError::InvalidArguments(message) if message.contains("flag needs an argument: -config")
    ));
}

#[test]
fn load_config_reports_json_parse_diagnostics() {
    let temp_dir =
        std::env::temp_dir().join(format!("xray-cli-invalid-config-{}", std::process::id()));
    fs::create_dir_all(&temp_dir).unwrap();
    let config_path = temp_dir.join("bad.json");
    fs::write(&config_path, "{").unwrap();

    let error = load_config(&config_path).unwrap_err().to_string();

    assert!(error.contains("config parse failed"));
    let _ = fs::remove_dir_all(temp_dir);
}

#[test]
fn quick_start_freedom_example_loads() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../examples/freedom.json");

    let result = load_config(&path);

    assert!(
        result.is_ok(),
        "Quick Start example should remain loadable: {result:?}"
    );
}

#[test]
fn load_config_preserves_and_formats_warnings() {
    let temp_dir =
        std::env::temp_dir().join(format!("xray-cli-warning-config-{}", std::process::id()));
    fs::create_dir_all(&temp_dir).unwrap();
    let config_path = temp_dir.join("warning.json");
    fs::write(&config_path, config_with_wildcard_listen_warning()).unwrap();

    let (_config, diagnostics) = load_config_with_diagnostics(&config_path).unwrap();
    let rendered = format_config_warnings(&diagnostics);

    assert!(rendered.contains("warning:"));
    assert!(rendered.contains("$.inbounds[0].listen"));
    assert!(rendered.contains("wildcard listen address"));
    let _ = fs::remove_dir_all(temp_dir);
}

#[test]
fn warning_formatter_preserves_semicolons_inside_one_diagnostic() {
    let rendered = format_config_warnings(&[Diagnostic::warning(
        "$.outbounds[0]",
        "first clause; second clause",
    )]);

    assert_eq!(
        rendered,
        "warning: $.outbounds[0]: first clause; second clause"
    );
}

#[test]
fn format_bound_inbounds_includes_tag_and_address() {
    let rendered = format_bound_inbounds(&[(
        Some("socks-in".to_owned()),
        "127.0.0.1:1080".parse::<SocketAddr>().unwrap(),
    )]);

    assert_eq!(rendered, "bound inbound socks-in at 127.0.0.1:1080");
}

fn config_with_wildcard_listen_warning() -> &'static str {
    r#"{
      "inbounds": [{
        "tag": "socks-in",
        "protocol": "socks",
        "listen": "0.0.0.0",
        "port": 0,
        "settings": { "udp": false, "allowUnauthenticatedLan": true }
      }],
      "outbounds": [{
        "tag": "proxy",
        "protocol": "vless",
        "settings": {
          "address": "example.com", "port": 443,
          "id": "00010203-0405-0607-0809-0a0b0c0d0e0f"
        },
        "streamSettings": {
          "network": "tcp",
          "security": "tls",
          "tlsSettings": {
            "serverName": "example.com"
          }
        }
      }]
    }"#
}

#[test]
fn tun_fd_env_is_absent_without_fd() {
    let config = parse_tun_fd_env_from_pairs([] as [(&str, &str); 0]).unwrap();

    assert!(config.is_none());
}

#[test]
fn tun_fd_env_parses_darwin_utun_fd() {
    let config = parse_tun_fd_env_from_pairs([
        ("XRAY_TUN_FD", "7"),
        ("XRAY_TUN_FD_PACKET_FORMAT", "darwin-utun"),
    ])
    .unwrap()
    .expect("tun fd config");

    assert_eq!(config.fd(), 7);
    assert_eq!(config.packet_format(), TunFdPacketFormat::DarwinUtun);
    assert_eq!(config.close_policy(), TunFdClosePolicy::Borrowed);
}

#[test]
fn tun_fd_env_rejects_unknown_packet_format() {
    let error = parse_tun_fd_env_from_pairs([
        ("XRAY_TUN_FD", "7"),
        ("XRAY_TUN_FD_PACKET_FORMAT", "tun-pi"),
    ])
    .unwrap_err();

    assert!(error
        .to_string()
        .contains("unsupported TUN fd packet format"));
}

#[test]
fn tun_runtime_options_env_parses_profile_and_tcp_timing_collection() {
    let options = parse_tun_runtime_options_env_from_pairs([
        ("XRAY_TUN_PROFILE", "low-memory"),
        ("XRAY_TUN_COLLECT_TCP_TIMINGS", "true"),
    ])
    .unwrap();

    assert_eq!(options.profile, TunRuntimeProfile::LowMemory);
    assert!(options.collect_tcp_timings);
}

#[test]
fn tun_runtime_options_env_ignores_legacy_quic_blocking() {
    let options =
        parse_tun_runtime_options_env_from_pairs([("XRAY_TUN_BLOCK_QUIC", "true")]).unwrap();

    assert_eq!(options, TunRuntimeOptions::default());
}

#[test]
fn tun_runtime_options_env_parses_mobile_plus_profile_aliases() {
    for raw in ["mobile-plus", "mobile_plus", "mobileplus"] {
        let options =
            parse_tun_runtime_options_env_from_pairs([("XRAY_TUN_PROFILE", raw)]).unwrap();

        assert_eq!(options.profile, TunRuntimeProfile::MobilePlus);
    }
}

#[test]
fn tun_runtime_options_env_rejects_unknown_profile() {
    let error =
        parse_tun_runtime_options_env_from_pairs([("XRAY_TUN_PROFILE", "tiny")]).unwrap_err();

    assert!(error
        .to_string()
        .contains("unsupported TUN runtime profile"));
}

#[tokio::test]
async fn run_with_shutdown_starts_and_stops_core() {
    let temp_dir =
        std::env::temp_dir().join(format!("xray-cli-runtime-config-{}", std::process::id()));
    fs::create_dir_all(&temp_dir).unwrap();
    let config_path = temp_dir.join("client.json");
    fs::write(
        &config_path,
        r#"{
          "inbounds": [
            { "tag": "socks-in", "protocol": "socks", "listen": "127.0.0.1", "port": 0 }
          ],
          "outbounds": [
            {
              "tag": "proxy",
              "protocol": "vless",
              "settings": {
                "address": "127.0.0.1", "port": 443,
                "id": "00010203-0405-0607-0809-0a0b0c0d0e0f",
                "encryption": "none"
              },
              "streamSettings": { "network": "tcp" }
            }
          ]
        }"#,
    )
    .unwrap();
    let config = load_config(&config_path).unwrap();
    let (shutdown_tx, shutdown_rx) = oneshot::channel();

    let result = run_with_shutdown(config, async move {
        shutdown_tx.send(()).unwrap();
        shutdown_rx.await.unwrap();
    })
    .await;

    assert!(result.is_ok(), "{result:?}");
    let _ = fs::remove_dir_all(temp_dir);
}

#[test]
fn strict_cli_requires_observation_for_health_dependent_balancers() {
    let path = std::env::temp_dir().join(format!("albedo-balancer-{}.json", std::process::id()));
    for (kind, fallback, needs_observer) in [
        ("leastLoad", "", true),
        ("leastPing", "", true),
        ("random", "direct", true),
        ("roundRobin", "direct", true),
        ("random", "", false),
        ("roundRobin", "", false),
    ] {
        let doc = serde_json::json!({
            "outbounds":[{"protocol":"freedom", "tag":"direct"}],
            "routing":{"balancers":[{"tag":"auto", "selector":["direct"],
                "fallbackTag":fallback, "strategy":{"type":kind}}]}
        });
        fs::write(&path, doc.to_string()).unwrap();
        let strict = load_config(&path);
        if needs_observer {
            assert!(strict
                .unwrap_err()
                .to_string()
                .contains("$.routing.balancers[0]"));
        } else {
            strict.unwrap();
        }
        load_config_with_options(&path, xray_config::ParseOptions::legacy()).unwrap();
    }
    fs::remove_file(path).unwrap();
}

#[test]
fn load_config_is_strict_unless_legacy_is_explicitly_requested() {
    let temp_dir =
        std::env::temp_dir().join(format!("xray-cli-strict-config-{}", std::process::id()));
    fs::create_dir_all(&temp_dir).unwrap();
    let config_path = temp_dir.join("legacy.json");
    fs::write(
        &config_path,
        r#"{
          "outbounds": [{
            "protocol": "vless",
            "settings": {"vnext": [{
              "address": "127.0.0.1", "port": 443,
              "users": [{"id": "00010203-0405-0607-0809-0a0b0c0d0e0f", "encryption": "none"}]
            }]}
          }]
        }"#,
    )
    .unwrap();
    let strict = load_config(&config_path).unwrap_err().to_string();
    assert!(strict.contains("settings.vnext"), "{strict}");
    assert!(strict.contains("has been removed"), "{strict}");
    let legacy = load_config_with_options(&config_path, xray_config::ParseOptions::legacy())
        .expect("explicit legacy opt-in");
    assert_eq!(legacy.outbounds.len(), 1);
    let _ = fs::remove_dir_all(temp_dir);
}

#[tokio::test]
async fn run_cli_with_shutdown_rejects_missing_config() {
    let result = run_cli_with_shutdown(["xray-rust", "run", "-config"], async {}).await;

    assert!(result.is_err());
    assert!(result
        .unwrap_err()
        .to_string()
        .contains("flag needs an argument: -config"));
}

#[cfg(unix)]
#[test]
fn raise_nofile_limit_lifts_soft_limit_toward_the_hard_limit() {
    let before = xray_cli::nofile_limits().expect("getrlimit should succeed");

    let after = xray_cli::raise_nofile_limit().expect("raising should succeed");
    eprintln!("nofile soft: before={} after={}", before.soft, after.soft);
    assert!(after.soft >= before.soft);
    assert!(after.soft > 0);

    let again = xray_cli::raise_nofile_limit().expect("raising twice should succeed");
    assert_eq!(again.soft, after.soft);
}

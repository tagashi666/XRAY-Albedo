use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    sync::atomic::{AtomicU64, Ordering},
};

use serde_json::Value;
use xray_cli::{parse_cli_args, Base64Command, CliArgs, RunArgs, TlsCommand};

struct TempDir(PathBuf);
impl TempDir {
    fn new(prefix: &str) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "{prefix}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn xray_rust(args: &[&str], stdin: &[u8], cwd: &Path) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_xray-rust"))
        .args(args)
        .current_dir(cwd)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(stdin).unwrap();
    child.wait_with_output().unwrap()
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn parses_stage3_commands_and_run_options() {
    assert_eq!(
        parse_cli_args(["xray-rust", "version"]).unwrap(),
        CliArgs::Version
    );
    assert_eq!(
        parse_cli_args(["xray-rust", "--version"]).unwrap(),
        CliArgs::Version
    );
    assert_eq!(
        parse_cli_args(["xray-rust", "help", "api"]).unwrap(),
        CliArgs::Help {
            topic: vec!["api".to_owned()]
        }
    );
    assert_eq!(
        parse_cli_args(["xray-rust"]).unwrap(),
        CliArgs::Run(RunArgs::default())
    );
    let run = parse_cli_args([
        "xray-rust",
        "run",
        "-c",
        "a.json",
        "--config=b.json",
        "-confdir",
        "conf",
        "-format",
        "json",
        "-test",
        "-dump=false",
        "--control-socket",
        "ctl.sock",
        "--legacy-config",
    ])
    .unwrap();
    assert_eq!(
        run,
        CliArgs::Run(RunArgs {
            config_paths: vec!["a.json".to_owned(), "b.json".to_owned()],
            config_dir: Some(PathBuf::from("conf")),
            format: "json".to_owned(),
            test: true,
            dump: false,
            legacy_config: true,
            control_socket: Some(PathBuf::from("ctl.sock")),
        })
    );
    let flags_without_command = parse_cli_args(["xray-rust", "-c", "client.json"]).unwrap();
    assert_eq!(
        flags_without_command,
        CliArgs::Run(RunArgs::single(Path::new("client.json"), false))
    );
}

#[test]
fn parses_tool_subcommands() {
    assert_eq!(
        parse_cli_args(["xray-rust", "uuid", "-i", "example"]).unwrap(),
        CliArgs::Uuid {
            input: Some("example".to_owned())
        }
    );
    assert_eq!(
        parse_cli_args(["xray-rust", "x25519", "--std-encoding", "-i", "k"]).unwrap(),
        CliArgs::X25519 {
            input: Some("k".to_owned()),
            std_encoding: true,
        }
    );
    assert_eq!(
        parse_cli_args(["xray-rust", "base64", "encode", "-gzip", "in.bin"]).unwrap(),
        CliArgs::Base64 {
            command: Base64Command::Encode {
                gzip: true,
                input: "in.bin".to_owned(),
            }
        }
    );
    assert_eq!(
        parse_cli_args(["xray-rust", "base64", "decode", "eA==", "out.bin"]).unwrap(),
        CliArgs::Base64 {
            command: Base64Command::Decode {
                gzip: false,
                input: "eA==".to_owned(),
                output: Some("out.bin".to_owned()),
            }
        }
    );
    let tls = parse_cli_args([
        "xray-rust",
        "tls",
        "cert",
        "--ca",
        "--domain=one.test",
        "-domain",
        "two.test",
        "--json=false",
        "--file",
        "cert",
        "--expire=2h",
    ])
    .unwrap();
    match tls {
        CliArgs::Tls {
            command: TlsCommand::Cert(options),
        } => {
            assert!(options.is_ca);
            assert_eq!(options.domains, ["one.test", "two.test"]);
            assert!(!options.json);
            assert_eq!(options.file.as_deref(), Some("cert"));
            assert_eq!(options.expire, std::time::Duration::from_secs(2 * 3600));
        }
        other => panic!("unexpected tls command: {other:?}"),
    }
    let api = parse_cli_args([
        "xray-rust",
        "api",
        "stats",
        "--server",
        "/tmp/control.sock",
        "--name",
        "outbound>>>direct>>>traffic>>>uplink",
    ])
    .unwrap();
    match api {
        CliArgs::Api { invocation } => {
            assert_eq!(invocation.socket, Some(PathBuf::from("/tmp/control.sock")));
            assert_eq!(
                invocation.command,
                xray_cli::ApiCommand::Stats {
                    name: Some("outbound>>>direct>>>traffic>>>uplink".to_owned()),
                    reset: false,
                }
            );
        }
        other => panic!("unexpected api command: {other:?}"),
    }
    assert!(parse_cli_args(["xray-rust", "tls", "cert", "--expire=invalid"]).is_err());
    assert!(parse_cli_args(["xray-rust", "api", "bo", "direct"]).is_err());
}

#[test]
fn deterministic_key_generators_match_pinned_xray_core() {
    let cwd = TempDir::new("xray-cli-stage3-keys");
    for (args, expected) in [
        (
            vec!["uuid", "-i", "example"],
            "feb54431-301b-52bb-a6dd-e1e93e81bb9e\n",
        ),
        (
            vec!["uuid", "-i", "1234567890123456789012345678901"],
            "Input must be within 30 bytes.\n",
        ),
        (
            vec!["x25519", "-i", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"],
            "PrivateKey: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAEA\nPassword (PublicKey): L-V9o0fNYkMVKNqsX7spBzD_9oSvxM_C7ZCZX1jLO3Q\nHash32: 6nB1sbaVXtdUHujY77u5oLQyfgaYwZjur4N-Wog1ifk\n",
        ),
        (
            vec!["wg", "-i", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="],
            "PrivateKey: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAEA=\nPassword (PublicKey): L+V9o0fNYkMVKNqsX7spBzD/9oSvxM/C7ZCZX1jLO3Q=\nHash32: 6nB1sbaVXtdUHujY77u5oLQyfgaYwZjur4N+Wog1ifk=\n",
        ),
    ] {
        let output = xray_rust(&args, b"", cwd.path());
        assert!(output.status.success(), "{}", stderr(&output));
        assert_eq!(stdout(&output), expected);
    }
    let mldsa = xray_rust(
        &[
            "mldsa65",
            "-i",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        ],
        b"",
        cwd.path(),
    );
    assert!(mldsa.status.success());
    let text = stdout(&mldsa);
    assert!(text.starts_with(
        "Seed: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\nVerify: QksvJn5Y1bO0TXGs_"
    ));
    let mlkem = xray_rust(
        &[
            "mlkem768",
            "-i",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        ],
        b"",
        cwd.path(),
    );
    assert!(mlkem.status.success());
    let text = stdout(&mlkem);
    let lines = text.lines().collect::<Vec<_>>();
    assert_eq!(lines.len(), 3);
    assert_eq!(lines[0].strip_prefix("Seed: ").unwrap().len(), 86);
    assert!(lines[0]["Seed: ".len()..].bytes().all(|byte| byte == b'A'));
    assert!(lines[1].starts_with("Client: JUp5eIXGOxRAqjicZTQO8zUgzAOaqNdJrnCVuoSFokRPgHAHQT"));
    assert_eq!(
        lines[2],
        "Hash32: 7TZurzrhSyVWKV0uGc6_8I_4gofCOMBkdzsM88w4opw"
    );
    let vlessenc = xray_rust(&["vlessenc"], b"", cwd.path());
    assert!(vlessenc.status.success());
    let text = stdout(&vlessenc);
    assert!(text.contains("\"decryption\": \"mlkem768x25519plus.native.600s."));
    assert!(text.contains("\"encryption\": \"mlkem768x25519plus.native.0rtt."));
    assert!(text.contains("Authentication: ML-KEM-768, Post-Quantum"));
}

#[test]
fn base64_and_tls_tools_work_and_match_hash_format() {
    let cwd = TempDir::new("xray-cli-stage3-tools");
    let input = cwd.path().join("input.bin");
    fs::write(&input, b"hello\x00world").unwrap();
    let encoded = xray_rust(
        &["base64", "encode", input.to_str().unwrap()],
        b"",
        cwd.path(),
    );
    assert!(encoded.status.success());
    assert_eq!(stdout(&encoded), "base64:aGVsbG8Ad29ybGQ=\n");
    let decoded = xray_rust(
        &["base64", "decode", "base64:aGVsbG8Ad29ybGQ="],
        b"",
        cwd.path(),
    );
    assert!(decoded.status.success());
    assert_eq!(decoded.stdout, b"hello\x00world");
    let decoded_file = cwd.path().join("decoded.bin");
    let decoded = xray_rust(
        &[
            "base64",
            "decode",
            "base64:aGVsbG8Ad29ybGQ=",
            decoded_file.to_str().unwrap(),
        ],
        b"",
        cwd.path(),
    );
    assert!(decoded.status.success());
    assert!(decoded.stdout.is_empty());
    assert_eq!(fs::read(&decoded_file).unwrap(), b"hello\x00world");

    let gzip = xray_rust(
        &["base64", "encode", "-gzip", "-"],
        b"compress me",
        cwd.path(),
    );
    assert!(gzip.status.success());
    let value = stdout(&gzip);
    assert!(value.starts_with("base64+gzip:"));
    let restored = xray_rust(&["base64", "decode", "-"], value.as_bytes(), cwd.path());
    assert!(restored.status.success());
    assert_eq!(restored.stdout, b"compress me");

    let generated = xray_rust(
        &[
            "tls",
            "cert",
            "--domain=example.test",
            "--name=test",
            "--org=org",
            "--file=cert",
            "--json=false",
        ],
        b"",
        cwd.path(),
    );
    assert!(generated.status.success(), "{}", stderr(&generated));
    let cert_path = cwd.path().join("cert.crt");
    assert!(cert_path.is_file());
    assert!(cwd.path().join("cert.key").is_file());
    let hash = xray_rust(
        &["tls", "hash", "--cert", cert_path.to_str().unwrap()],
        b"",
        cwd.path(),
    );
    assert!(hash.status.success(), "{}", stderr(&hash));
    let text = stdout(&hash);
    let hash_value = text.trim().strip_prefix("Leaf SHA256:").unwrap().trim();
    let der = std::process::Command::new("openssl")
        .args([
            "x509",
            "-in",
            cert_path.to_str().unwrap(),
            "-outform",
            "DER",
        ])
        .output();
    if let Ok(der) = der {
        if der.status.success() {
            let expected = hex_sha256(&der.stdout);
            assert_eq!(hash_value, expected);
        }
    }
    let json_cert = xray_rust(&["tls", "cert", "--domain=example.test"], b"", cwd.path());
    assert!(json_cert.status.success());
    let document: Value = serde_json::from_slice(&json_cert.stdout).unwrap();
    assert!(document["certificate"][0]
        .as_str()
        .unwrap()
        .starts_with("-----BEGIN CERTIFICATE-----"));
    assert!(document["key"][0]
        .as_str()
        .unwrap()
        .starts_with("-----BEGIN RSA PRIVATE KEY-----"));
}

fn hex_sha256(data: &[u8]) -> String {
    Sha256Hex::digest_hex(data)
}

struct Sha256Hex;
impl Sha256Hex {
    fn digest_hex(data: &[u8]) -> String {
        let digest = <sha2::Sha256 as sha2::Digest>::digest(data);
        digest.iter().map(|byte| format!("{byte:02x}")).collect()
    }
}

#[test]
fn version_help_and_unknown_help_topics() {
    let cwd = TempDir::new("xray-cli-stage3-help");
    let version = xray_rust(&["version"], b"", cwd.path());
    assert!(version.status.success());
    let text = stdout(&version);
    assert!(text.contains(env!("CARGO_PKG_VERSION")));
    assert!(text.contains("v26.12.22"));
    let help = xray_rust(&["help"], b"", cwd.path());
    assert!(help.status.success());
    let text = stdout(&help);
    for command in [
        "run", "version", "api", "base64", "tls", "uuid", "x25519", "vlessenc", "config",
    ] {
        assert!(text.contains(command), "missing {command} in help:\n{text}");
    }
    let uuid_help = xray_rust(&["help", "uuid"], b"", cwd.path());
    assert!(uuid_help.status.success());
    assert!(stdout(&uuid_help).contains("xray-rust uuid"));
    let nested = xray_rust(&["help", "api"], b"", cwd.path());
    assert!(nested.status.success());
    assert!(stdout(&nested).contains("local control-plane"));
    let unknown = xray_rust(&["help", "not-a-topic"], b"", cwd.path());
    assert_eq!(unknown.status.code(), Some(2));
    assert!(stderr(&unknown).contains("unknown help topic"));
}

#[test]
fn run_test_dump_merge_and_legacy_opt_in() {
    let cwd = TempDir::new("xray-cli-stage3-run");
    let first = cwd.path().join("first.json");
    let second = cwd.path().join("second.json");
    fs::write(
        &first,
        r#"{
          "env": {"A": "1", "B": "2"},
          "inbounds": [{"tag":"in","protocol":"socks","listen":"127.0.0.1","port":0}],
          "outbounds": [{"tag":"direct","protocol":"freedom"}]
        }"#,
    )
    .unwrap();
    fs::write(
        &second,
        r#"{
          "env": {"B": "3"},
          "inbounds": [{"tag":"in","protocol":"socks","listen":"127.0.0.1","port":0,"settings":{"udp":true}}],
          "outbounds": [{"tag":"direct","protocol":"blackhole"},{"tag":"extra","protocol":"freedom"}]
        }"#,
    )
    .unwrap();

    let test_output = xray_rust(
        &[
            "run",
            "-test",
            "-c",
            first.to_str().unwrap(),
            "-c",
            second.to_str().unwrap(),
        ],
        b"",
        cwd.path(),
    );
    assert!(test_output.status.success(), "{}", stderr(&test_output));
    assert!(stdout(&test_output).contains("Configuration OK."));

    let dump = xray_rust(
        &[
            "run",
            "-dump",
            "-c",
            first.to_str().unwrap(),
            "-c",
            second.to_str().unwrap(),
        ],
        b"",
        cwd.path(),
    );
    assert!(dump.status.success(), "{}", stderr(&dump));
    let merged: Value = serde_json::from_slice(&dump.stdout).unwrap();
    assert_eq!(merged["env"]["A"], "1");
    assert_eq!(merged["env"]["B"], "3");
    assert_eq!(merged["inbounds"].as_array().unwrap().len(), 1);
    assert_eq!(merged["inbounds"][0]["settings"]["udp"], true);
    assert_eq!(merged["outbounds"].as_array().unwrap().len(), 2);
    assert_eq!(merged["outbounds"][0]["tag"], "extra");
    assert_eq!(merged["outbounds"][1]["protocol"], "blackhole");

    let stdin = xray_rust(
        &["run", "-test", "-c", "-"],
        &fs::read(&first).unwrap(),
        cwd.path(),
    );
    assert!(stdin.status.success(), "{}", stderr(&stdin));

    let confdir = cwd.path().join("conf.d");
    fs::create_dir(&confdir).unwrap();
    fs::copy(&first, confdir.join("01.json")).unwrap();
    fs::write(
        confdir.join("02.json"),
        r#"{"outbounds":[{"tag":"direct","protocol":"blackhole"}]}"#,
    )
    .unwrap();
    let confdir_dump = xray_rust(
        &["run", "-dump", "-confdir", confdir.to_str().unwrap()],
        b"",
        cwd.path(),
    );
    assert!(confdir_dump.status.success(), "{}", stderr(&confdir_dump));
    let merged: Value = serde_json::from_slice(&confdir_dump.stdout).unwrap();
    assert_eq!(merged["outbounds"][0]["protocol"], "blackhole");
    assert_eq!(merged["outbounds"].as_array().unwrap().len(), 1);

    let discovery = TempDir::new("xray-cli-stage3-discovery");
    fs::write(
        discovery.path().join("config.json"),
        r#"{"outbounds":[{"tag":"direct","protocol":"freedom"}]}"#,
    )
    .unwrap();
    let discovered = xray_rust(&["run", "-test"], b"", discovery.path());
    assert!(discovered.status.success(), "{}", stderr(&discovered));
    assert!(stdout(&discovered).contains("Configuration OK."));

    let legacy = cwd.path().join("legacy.json");
    fs::write(
        &legacy,
        r#"{"outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"127.0.0.1","port":443,"users":[{"id":"00010203-0405-0607-0809-0a0b0c0d0e0f","encryption":"none"}]}]}}]}"#,
    )
    .unwrap();
    let rejected = xray_rust(
        &["run", "-test", "-c", legacy.to_str().unwrap()],
        b"",
        cwd.path(),
    );
    assert!(!rejected.status.success());
    assert!(stderr(&rejected).contains("settings.vnext"));
    let accepted = xray_rust(
        &[
            "run",
            "-test",
            "-c",
            legacy.to_str().unwrap(),
            "--legacy-config",
        ],
        b"",
        cwd.path(),
    );
    assert!(accepted.status.success(), "{}", stderr(&accepted));
}

#[cfg(unix)]
#[test]
fn local_control_plane_reports_and_controls_running_core() {
    use std::os::unix::net::UnixStream;
    use std::time::{Duration, Instant};

    let cwd = TempDir::new("xray-cli-stage3-control");
    let config_path = cwd.path().join("config.json");
    fs::write(
        &config_path,
        r#"{
          "inbounds": [{"tag":"socks-in","protocol":"socks","listen":"127.0.0.1","port":0,"settings":{"udp":false}}],
          "outbounds": [{"tag":"direct","protocol":"freedom"}],
          "routing": {"balancers": [{"tag":"bal","selector":["direct"]}]}
        }"#,
    )
    .unwrap();
    let socket_path = cwd.path().join("control.sock");
    let log_path = cwd.path().join("run.log");
    let log = fs::File::create(&log_path).unwrap();
    let log_err = log.try_clone().unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_xray-rust"))
        .args([
            "run",
            "-c",
            config_path.to_str().unwrap(),
            "--control-socket",
            socket_path.to_str().unwrap(),
        ])
        .stdin(Stdio::null())
        .stdout(log)
        .stderr(log_err)
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while !socket_path.exists() {
        if let Ok(Some(status)) = child.try_wait() {
            panic!(
                "xray-rust exited early: {status}\n{}",
                fs::read_to_string(&log_path).unwrap_or_default()
            );
        }
        assert!(Instant::now() < deadline, "control socket never appeared");
        std::thread::sleep(Duration::from_millis(20));
    }
    let metadata = fs::metadata(&socket_path).unwrap();
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(metadata.permissions().mode() & 0o777, 0o600);

    let api = |args: &[&str]| -> Output {
        let mut all = vec!["api"];
        all.extend_from_slice(args);
        all.extend_from_slice(&["--server", socket_path.to_str().unwrap()]);
        Command::new(env!("CARGO_BIN_EXE_xray-rust"))
            .args(&all)
            .current_dir(cwd.path())
            .output()
            .unwrap()
    };
    let call = |args: &[&str]| -> Value {
        let output = api(args);
        assert!(
            output.status.success(),
            "api {args:?} failed: {}",
            stderr(&output)
        );
        serde_json::from_slice(&output.stdout).unwrap()
    };
    let status = call(&["status"]);
    assert_eq!(status["state"], "running");
    assert_eq!(status["reference"], "v26.12.22");
    let inbounds = call(&["lsi"]);
    assert_eq!(inbounds["inbounds"][0]["tag"], "socks-in");
    assert_eq!(inbounds["inbounds"][0]["protocol"], "socks");
    assert!(inbounds["inbounds"][0]["address"]
        .as_str()
        .unwrap()
        .starts_with("127.0.0.1:"));
    let only_tags = call(&["lsi", "--isOnlyTags=true"]);
    assert_eq!(only_tags["inbounds"][0].as_object().unwrap().len(), 1);
    assert_eq!(only_tags["inbounds"][0]["tag"], "socks-in");
    let outbounds = call(&["lso"]);
    assert_eq!(outbounds["outbounds"][0]["tag"], "direct");
    assert_eq!(outbounds["outbounds"][0]["kind"], "freedom");
    let stats = call(&["stats"]);
    assert_eq!(stats["schemaVersion"], 1);
    assert!(stats["tun"].is_object());
    let named = call(&["stats", "--name", "outbound>>>direct>>>traffic>>>uplink"]);
    assert_eq!(named["value"], 0);
    let reset = api(&["stats", "--reset"]);
    assert!(!reset.status.success());
    let rebind = call(&["rebind", "quic"]);
    assert_eq!(rebind["kind"], "quic");
    let info = call(&["bi"]);
    assert_eq!(info["groups"][0]["tag"], "bal");
    let override_result = call(&["bo", "-b", "bal", "direct"]);
    assert_eq!(override_result["overrideTag"], "direct");
    let info = call(&["bi"]);
    assert_eq!(info["groups"][0]["overrideTag"], "direct");
    let cleared = call(&["bo", "-b", "bal", "-r"]);
    assert_eq!(cleared["overrideTag"], Value::Null);
    let routing = call(&["routing"]);
    assert_eq!(routing["domainStrategy"], "asIs");
    let changed = call(&["network-changed"]);
    assert_eq!(changed["wireguard"], 0);
    assert_eq!(changed["quic"], 0);
    let probe = api(&["probe", "http://127.0.0.1:1", "--timeout-ms", "500"]);
    assert!(probe.status.success(), "{}", stderr(&probe));
    let probe: Value = serde_json::from_slice(&probe.stdout).unwrap();
    assert_eq!(probe["outcome"], "failed");

    // A malformed line gets a structured error instead of taking down the core.
    let mut stream = UnixStream::connect(&socket_path).unwrap();
    stream.write_all(b"{not-json}\n").unwrap();
    let mut response = String::new();
    let mut reader = std::io::BufReader::new(stream);
    use std::io::BufRead;
    reader.read_line(&mut response).unwrap();
    let response: Value = serde_json::from_str(response.trim()).unwrap();
    assert_eq!(response["ok"], false);

    let unknown = api(&["no-such-command"]);
    assert!(!unknown.status.success());
    let missing_socket = Command::new(env!("CARGO_BIN_EXE_xray-rust"))
        .args(["api", "status"])
        .env_remove("XRAY_CONTROL_SOCKET")
        .output()
        .unwrap();
    assert!(!missing_socket.status.success());

    let mut oversized = UnixStream::connect(&socket_path).unwrap();
    oversized.write_all(&vec![b'x'; 65537]).unwrap();
    oversized
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let mut line = String::new();
    std::io::BufReader::new(oversized)
        .read_line(&mut line)
        .unwrap();
    assert!(line.contains("64 KiB"));
    let _idle: Vec<_> = (0..35)
        .map(|_| UnixStream::connect(&socket_path).unwrap())
        .collect();
    std::thread::sleep(Duration::from_millis(100));

    // SAFETY: plain kill(2) on the child we spawned and have not reaped.
    unsafe {
        libc::kill(child.id() as libc::pid_t, libc::SIGTERM);
    }
    let deadline = Instant::now() + Duration::from_secs(10);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        assert!(Instant::now() < deadline, "xray-rust did not stop");
        std::thread::sleep(Duration::from_millis(20));
    };
    assert!(
        status.success(),
        "{status}\n{}",
        fs::read_to_string(&log_path).unwrap_or_default()
    );
    assert!(
        !socket_path.exists(),
        "control socket must be removed on stop"
    );
}

#[test]
fn tls_ech_generates_parseable_keys_and_convert_fails_closed() {
    let cwd = TempDir::new("xray-cli-stage3-unsupported");
    let ech = xray_rust(
        &["tls", "ech", "--serverName=example.test"],
        b"",
        cwd.path(),
    );
    assert!(ech.status.success(), "{}", stderr(&ech));
    let text = stdout(&ech);
    let lines = text.lines().collect::<Vec<_>>();
    assert_eq!(lines.len(), 4);
    assert_eq!(lines[0], "ECH config list: ");
    assert_eq!(lines[2], "ECH server keys: ");
    let decode = |value: &str| {
        use base64::{engine::general_purpose::STANDARD, Engine as _};
        STANDARD.decode(value).unwrap()
    };
    let config_list = decode(lines[1]);
    let keys = decode(lines[3]);
    assert_eq!(config_list.len(), 97);
    assert_eq!(
        &config_list[..8],
        &[0x00, 0x5f, 0xfe, 0x0d, 0x00, 0x5b, 0x00, 0x00]
    );
    assert_eq!(u16::from_be_bytes([keys[0], keys[1]]), 32);
    let keyset = lines[3].to_owned();
    let again = xray_rust(&["tls", "ech", "-i", &keyset], b"", cwd.path());
    assert!(again.status.success(), "{}", stderr(&again));
    assert_eq!(stdout(&again).lines().nth(1).unwrap(), lines[1]);
    let pem = xray_rust(&["tls", "ech", "--pem"], b"", cwd.path());
    assert!(pem.status.success());
    let text = stdout(&pem);
    assert!(text.contains("-----BEGIN ECH CONFIGS-----"));
    assert!(text.contains("-----BEGIN ECH KEYS-----"));
    let convert = xray_rust(&["convert", "json"], b"", cwd.path());
    assert!(!convert.status.success());
    assert!(stderr(&convert).contains("not supported"));
}

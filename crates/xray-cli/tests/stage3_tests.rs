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
    assert!(stdout(&nested).contains("statsquery"));
    assert!(stdout(&xray_rust(&["help", "local"], b"", cwd.path())).contains("local control-plane"));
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
fn tls_ech_generates_parseable_keys_and_convert_requires_input() {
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
    assert!(stderr(&convert).contains("empty input list"));
}

#[test]
fn mixed_formats_and_discovery() {
    let dir = TempDir::new("xray-formats");
    let cwd = dir.path();
    let yaml = b"outbounds:\n  - tag: direct\n    protocol: freedom\n";
    let toml = b"[[outbounds]]\ntag = 'direct'\nprotocol = 'blackhole'\n";
    fs::write(cwd.join("config.yaml"), yaml).unwrap();
    fs::write(cwd.join("config.toml"), toml).unwrap();
    let dump = |args: &[&str]| {
        let out = xray_rust(args, b"", cwd);
        assert!(out.status.success(), "{}", stderr(&out));
        serde_json::from_slice::<Value>(&out.stdout).unwrap()
    };
    assert_eq!(
        dump(&["run", "-dump"])["outbounds"][0]["protocol"],
        "blackhole"
    );
    assert_eq!(
        dump(&["run", "-dump", "-confdir", "."])["outbounds"][0]["protocol"],
        "freedom"
    );
    assert_eq!(
        dump(&["run", "-dump", "-confdir", ".", "-format=yml"])["outbounds"][0]["protocol"],
        "freedom"
    );
    for (format, input) in [("yaml", yaml.as_slice()), ("toml", toml.as_slice())] {
        let out = xray_rust(
            &["run", "-test", "-format", format, "-c", "stdin:"],
            input,
            cwd,
        );
        assert!(out.status.success(), "{}", stderr(&out));
    }
    let bad = xray_rust(
        &["run", "-test", "-format=yaml", "-c", "stdin:"],
        b"outbounds: [",
        cwd,
    );
    assert_eq!(bad.status.code(), Some(23));
    let empty = TempDir::new("xray-empty");
    fs::write(
        cwd.join("config.json"),
        r#"{"outbounds":[{"tag":"via-env","protocol":"freedom"}]}"#,
    )
    .unwrap();
    for var in [
        "XRAY_LOCATION_CONFIG",
        "xray.location.config",
        "XRAY_LOCATION_CONFDIR",
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_xray-rust"))
            .current_dir(empty.path())
            .env(var, cwd)
            .args(["run", "-dump"])
            .output()
            .unwrap();
        assert!(out.status.success(), "{}", stderr(&out));
        assert!(stdout(&out).contains("via-env"));
    }
}

#[test]
fn go_flag_errors_and_help_aliases() {
    let dir = TempDir::new("xray-flags");
    let run = |args: &[&str]| xray_rust(args, b"", dir.path());
    assert_eq!(
        run(&["api", "help", "stats"]).stdout,
        run(&["help", "api", "stats"]).stdout
    );
    for args in [
        &["uuid", "-h"][..],
        &["tls", "cert", "--help"],
        &["run", "-test=bad"],
        &["api", "stats", "-name"],
    ] {
        let out = run(args);
        assert_eq!(out.status.code(), Some(2));
        assert!(out.stdout.is_empty());
        assert!(stderr(&out).contains("usage: xray-rust"));
    }
    assert_eq!(
        run(&["uuid", "-i", "example", "--", "-h"]).stdout,
        run(&["uuid", "-i=example"]).stdout
    );
    assert_eq!(
        run(&["uuid", "-i", "-h"]).stdout,
        run(&["uuid", "-i=-h"]).stdout
    );
}

#[test]
fn typed_message_and_binary_configuration() {
    let dir = TempDir::new("xray-protobuf");
    let run = |args: &[&str], data: &[u8]| xray_rust(args, data, dir.path());
    let account = br#"{"type":"xray.proxy.shadowsocks.Account","value":"CgMxMTEQBg=="}"#;
    let out = run(&["convert", "json", "-t", "stdin:"], account);
    assert!(out.status.success(), "{}", stderr(&out));
    let decoded: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(decoded["cipherType"], "AES_256_GCM");
    assert_eq!(decoded["password"], "111");
    assert_eq!(decoded["_TypedMessage_"], "xray.proxy.shadowsocks.Account");
    let bad = run(
        &["convert", "json", "stdin:"],
        br#"{"type":"no.such.Config"}"#,
    );
    assert_eq!(bad.status.code(), Some(1));
    let cfg=br#"{"inbounds":[{"protocol":"socks","tag":"in","listen":"127.0.0.1","port":1080,"settings":{"udp":true}}],"outbounds":[{"tag":"direct","protocol":"freedom"}]}"#;
    let encoded = run(&["convert", "pb", "-o", "config.pb", "stdin:"], cfg);
    assert!(encoded.status.success(), "{}", stderr(&encoded));
    let path = dir.path().join("config.pb");
    let bytes = fs::read(&path).unwrap();
    let out = run(&["convert", "pb", "-debug", "-type", "config.pb"], b"");
    let debug: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(debug["inbound"][0]["proxySettings"]["udpEnabled"], true);
    assert_eq!(debug["inbound"][0]["receiverSettings"]["portList"], 1080);
    for args in [
        &["run", "-test", "-c", "config.pb"][..],
        &["run", "-test", "-format=protobuf", "-c", "stdin:"],
    ] {
        let out = run(args, &bytes);
        assert!(out.status.success(), "{}", stderr(&out));
    }
    let multi = run(&["run", "-test", "-c", "config.pb", "-c", "config.pb"], b"");
    assert_eq!(multi.status.code(), Some(23));
    let mut unknown = bytes.clone();
    unknown.extend_from_slice(&[0x78, 1]); // Unknown field 15 must not disappear.
    fs::write(&path, &unknown).unwrap();
    assert_eq!(
        run(&["run", "-test", "-c", "config.pb"], b"").status.code(),
        Some(23)
    );
    let unsupported = run(
        &["convert", "pb", "-o", "config.pb", "stdin:"],
        br#"{"routing":{"rules":[],"unsupported":true}}"#,
    );
    assert!(!unsupported.status.success());
    assert_eq!(fs::read(&path).unwrap(), unknown);
}

#[test]
fn protobuf_apps_and_handlers_round_trip() {
    let dir = TempDir::new("xray-apps");
    fs::write(
        dir.path().join("resolver.lua"),
        include_str!("fixtures/stage3/resolver.lua"),
    )
    .unwrap();
    for name in [
        "auth",
        "outbounds",
        "routing",
        "dns",
        "streams",
        "balancers",
        "advanced-dns",
        "dns-script",
        "protocols",
        "protocols-extended",
        "streams-extended",
    ] {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/stage3")
            .join(format!("{name}.json"));
        let out = xray_rust(
            &["convert", "pb", "-o", "config.pb", path.to_str().unwrap()],
            b"",
            dir.path(),
        );
        assert!(out.status.success(), "{name}: {}", stderr(&out));
        let out = xray_rust(&["run", "-test", "-c", "config.pb"], b"", dir.path());
        assert!(out.status.success(), "{name}: {}", stderr(&out));
        let out = xray_rust(
            &["convert", "pb", "-debug", "-type", "config.pb"],
            b"",
            dir.path(),
        );
        let v: Value = serde_json::from_slice(&out.stdout).unwrap();
        match name {
            "auth" => {
                assert_eq!(v["inbound"][0]["proxySettings"]["authType"], "PASSWORD");
                assert_eq!(v["inbound"][0]["proxySettings"]["accounts"]["alice"], "a");
                assert_eq!(v["inbound"][1]["proxySettings"]["allowTransparent"], true);
                assert_eq!(v["app"][4]["level"]["0"]["buffer"]["connection"], 4096);
                assert_eq!(
                    v["app"][4]["level"]["0"]["timeout"]["handshake"],
                    serde_json::json!({})
                );
            }
            "balancers" => {
                let router = &v["app"][3];
                assert_eq!(router["rule"][0]["TargetTag"]["balancingTag"], "bal0");
                assert_eq!(
                    router["balancingRule"][3]["strategySettings"]["maxRTT"],
                    500000000
                );
                assert_eq!(v["app"][4]["probeInterval"], 30000000000_i64);
                assert_eq!(v["app"][5]["pingConfig"]["httpMethod"], "HEAD");
                let socket = |i: usize| {
                    &v["outbound"][i]["senderSettings"]["streamSettings"]["socketSettings"]
                };
                assert_eq!(socket(0)["tfo"], 256);
                assert_eq!(socket(1)["tfo"], -1);
                assert_eq!(socket(1)["happyEyeballs"]["maxConcurrentTry"], 4);
            }
            "streams" => {
                let out = &v["outbound"];
                let stream = |i: usize| &out[i]["senderSettings"]["streamSettings"];
                assert_eq!(stream(0)["securitySettings"][0]["nextProtocol"][0], "h2");
                assert_eq!(
                    stream(1)["securitySettings"][0]["shortId"],
                    serde_json::json!([171, 205, 0, 0, 0, 0, 0, 0])
                );
                assert_eq!(
                    stream(1)["securitySettings"][0]["spiderY"],
                    serde_json::json!([2, 5, 3, 3, 0, 0, 0, 0, 0, 0])
                );
                assert_eq!(
                    out[1]["proxySettings"]["vnext"]["user"]["account"]["flow"],
                    "xtls-rprx-vision"
                );
                assert_eq!(out[2]["proxySettings"]["multiplex"]["maxReuseTimes"], 1024);
                assert_eq!(stream(4)["transportSettings"][0]["settings"]["ed"], 1024);
                assert_eq!(
                    stream(6)["transportSettings"][0]["settings"]["xmux"]["maxConcurrency"]["to"],
                    8
                );
                assert_eq!(
                    out[7]["proxySettings"]["vnext"]["user"]["account"]["xorMode"],
                    1
                );
                assert_eq!(out[8]["proxySettings"]["multiplex"]["maxReuseTimes"], 25);
            }
            "protocols" => {
                let proxy = |i: usize| &v["outbound"][i]["proxySettings"];
                assert_eq!(proxy(0)["firewall"][0]["action"], "Block");
                assert_eq!(
                    proxy(1)["firewall"][0]["reply"]["customResponseData"],
                    serde_json::json!([72, 105])
                );
                assert_eq!(
                    proxy(3)["rule"][1]["qType"],
                    serde_json::json!([15, 16, 17])
                );
                assert_eq!(
                    proxy(4)["server"]["user"]["account"]["cipherType"],
                    "AES_128_GCM"
                );
                assert_eq!(proxy(5)["method"], "2022-blake3-aes-128-gcm");
                assert_eq!(proxy(6)["rule"][1]["action"], "Hijack");
                assert_eq!(proxy(6)["rule"][2]["rCode"], 5);
                assert_eq!(proxy(7)["firewall"][0]["reply"]["type"], "http");
                assert_eq!(proxy(8)["server"]["user"]["level"], 1);
            }
            "streams-extended" => {
                let stream = |i: usize| &v["outbound"][i]["senderSettings"]["streamSettings"];
                let transport = |i: usize| &stream(i)["transportSettings"][0]["settings"];
                assert_eq!(stream(0)["protocolName"], "mkcp");
                assert_eq!(transport(0)["mtu"], 1350);
                assert_eq!(stream(0)["udpmasks"][1]["ID"], 1);
                assert_eq!(transport(1)["xmux"]["maxConnections"]["to"], 1);
                assert_eq!(
                    v["outbound"][1]["proxySettings"]["multiplex"],
                    serde_json::json!({"maxInnerConns":128})
                );
                assert_eq!(
                    transport(2)["sessionIDTable"],
                    "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
                );
                assert_eq!(
                    stream(3)["tcpmasks"][0]["lengthsMax"],
                    serde_json::json!([12, 30])
                );
                assert_eq!(stream(4)["quicParams"]["brutalUp"], 1250000);
                assert_eq!(stream(4)["udpmasks"][2]["intervalMin"], 30);
                assert_eq!(
                    stream(4)["udpmasks"][2]["remotePorts"],
                    serde_json::json!([443, 8443, 8444])
                );
                assert_eq!(stream(8)["udpmasks"][0]["resolvers"][1]["addr"], "[::1]:53");
                assert_eq!(
                    transport(12)["headerSettings"]["response"]["status"]["code"],
                    "202"
                );
                assert_eq!(stream(14)["tcpmasks"][1]["version"], 2);
                assert_eq!(
                    stream(15)["tcpmasks"][0]["profiles"][0]["username"],
                    "Test_1"
                );
            }
            "protocols-extended" => {
                let inbound = &v["inbound"];
                assert_eq!(inbound[0]["proxySettings"]["accounts"]["u"], "p");
                assert_eq!(
                    inbound[0]["receiverSettings"]["sniffingSettings"]["enabled"],
                    true
                );
                assert_eq!(inbound[1]["proxySettings"]["allowTransparent"], true);
                assert_eq!(
                    inbound[2]["proxySettings"]["portMap"]["1081"],
                    "127.0.0.1:8443"
                );
                assert_eq!(inbound[3]["proxySettings"]["followRedirect"], true);
                assert_eq!(
                    inbound[3]["receiverSettings"]["receiveOriginalDestination"],
                    true
                );
                assert_eq!(
                    inbound[3]["receiverSettings"]["streamSettings"]["socketSettings"]["tproxy"],
                    "TProxy"
                );
                assert_eq!(inbound[4]["proxySettings"]["MTU"], 1400);
                assert_eq!(
                    inbound[4]["proxySettings"]["autoSystemWfpBlockLeak"],
                    serde_json::json!(["53", "853", "windnsclient"])
                );
                let outbound = &v["outbound"];
                let freedom = &outbound[0]["proxySettings"];
                assert_eq!(freedom["destinationOverride"]["server"]["port"], 8080);
                assert_eq!(freedom["domainStrategy"], "USE_IP4");
                assert_eq!(freedom["firewall"][1]["reply"]["type"], "custom");
                assert_eq!(freedom["fragment"]["lengthMax"], 20);
                assert_eq!(
                    freedom["noises"][3]["packet"],
                    serde_json::json!([72, 101, 108, 108, 111])
                );
                assert_eq!(
                    outbound[0]["senderSettings"]["streamSettings"]["tcpmasks"][0]["version"],
                    2
                );
                assert_eq!(
                    outbound[0]["senderSettings"]["streamSettings"]["socketSettings"]
                        ["domainStrategy"],
                    "USE_IP4"
                );
                assert!(outbound[1]["proxySettings"].get("firewall").is_none());
                assert_eq!(
                    outbound[2]["proxySettings"]["firewall"][0]["reply"]["type"],
                    "http"
                );
                assert_eq!(
                    outbound[3]["proxySettings"]["peers"][0]["allowedIps"][1],
                    "::0/0"
                );
                assert_eq!(
                    outbound[4]["proxySettings"]["reserved"],
                    serde_json::json!([1, 2, 3])
                );
                assert_eq!(
                    outbound[5]["senderSettings"]["streamSettings"]["transportSettings"][0]
                        ["settings"]["udpIdleTimeout"],
                    60
                );
                assert_eq!(outbound[6]["proxySettings"]["sniffing"]["enabled"], true);
                assert_eq!(outbound[7]["proxySettings"]["header"][0]["key"], "X-Test");
                assert_eq!(outbound[8]["proxySettings"]["remoteDns"][0], "1.1.1.1");
                let masque = &outbound[8]["senderSettings"]["streamSettings"]["transportSettings"]
                    [0]["settings"];
                assert_eq!(masque["host"], "example.org");
                assert_eq!(masque["path"], "/.well-known/masque/ip/*/*/");
                assert_eq!(masque["headers"]["X-Test"], "value");
                assert_eq!(masque["xmux"]["maxConnections"]["to"], 3);
            }
            "dns-script" => {
                let dns = &v["app"][3];
                assert_eq!(dns["script"], "resolver.lua");
                let servers = &dns["nameServer"];
                assert_eq!(servers[0]["id"], "primary");
                assert_eq!(servers[1]["id"], "secondary");
                assert_eq!(servers[0]["disableCache"], false);
                assert_eq!(servers[1]["serveExpiredTTL"], 0);
                assert_eq!(servers[0]["policyID"], servers[1]["policyID"]);
            }
            "advanced-dns" => {
                let dns = &v["app"][3];
                let servers = &dns["nameServer"];
                assert_eq!(servers[0]["policyID"], 1);
                assert_eq!(servers[1]["policyID"], 1);
                assert_eq!(servers[2]["policyID"], 2);
                assert_eq!(servers[0]["actPrior"], true);
                assert_eq!(servers[0]["clientIp"].as_array().unwrap().len(), 16);
                assert_eq!(dns["staticHosts"].as_array().unwrap().len(), 2);
                assert_eq!(
                    servers[2]["expectedIp"][0]["Value"]["Custom"]["cidr"]["prefix"],
                    24
                );
            }
            "dns" => {
                let servers = &v["app"][3]["nameServer"];
                assert_eq!(servers[0]["policyID"], 1);
                assert_eq!(servers[2]["policyID"], 1);
                assert_eq!(servers[3]["policyID"], 2);
                assert_eq!(servers[3]["disableCache"], false);
            }
            "routing" => {
                let rule = &v["app"][3]["rule"][0];
                assert_eq!(rule["TargetTag"]["Tag"], "direct");
                assert_eq!(rule["portList"], "80,443,8000-8100");
                assert_eq!(rule["ip"][0]["Value"]["Custom"]["cidr"]["prefix"], 8);
            }
            _ => assert_eq!(v["outbound"].as_array().unwrap().len(), 5),
        }
    }
}

#[test]
fn protobuf_rejects_unsupported_and_invalid_options() {
    let dir = TempDir::new("xray-reject");
    for text in [
        r#"{"policy":{"levels":{"0":{"bufferSize":2147483647}}}}"#,
        r#"{"routing":{"rules":[{"outboundTag":"direct","ip":["127.0.0.1/33"]}]}}"#,
        r#"{"routing":{"rules":[{"outboundTag":"a","balancerTag":"b","network":"tcp"}]}}"#,
        r#"{"routing":{"balancers":[{"tag":"b","selector":[]}]}}"#,
        r#"{"routing":{"balancers":[{"tag":"b","selector":["a"],"strategy":{"type":"unknown"}}]}}"#,
        r#"{"outbounds":[{"protocol":"blackhole","settings":{"response":{"type":"custom","customResponseData":"%%%"}}}]}"#,
        r#"{"outbounds":[{"protocol":"dns","settings":{"rules":[],"nonIPQuery":"drop"}}]}"#,
        r#"{"outbounds":[{"protocol":"dns","settings":{"rules":[{"action":"return","rCode":65536}]}}]}"#,
        r#"{"outbounds":[{"protocol":"shadowsocks","settings":{"address":"example.org","port":443,"method":"invalid","password":"p"}}]}"#,
        r#"{"dns":{"clientIp":"example.org"}}"#,
        r#"{"dns":{"servers":[{"address":"localhost","expectedIPs":["192.0.2.0/33"]}]}}"#,
        r#"{"routing":{"rules":[{"outboundTag":"direct","domain":["geosite:cn@@foo"]}]}}"#,
        r#"{"routing":{"rules":[{"outboundTag":"direct","ip":["geoip:!"]}]}}"#,
        r#"{"observatory":{"probeInterval":"999999999999999999999999999h"}}"#,
        r#"{"burstObservatory":{"subjectSelector":["node"]}}"#,
        r#"{"outbounds":[{"protocol":"freedom","streamSettings":{"sockopt":{"tcpFastOpen":"yes"}}}]}"#,
        r#"{"outbounds":[{"protocol":"trojan","settings":{"address":"example.org","port":443,"password":"test"}}]}"#,
        r#"{"inbounds":[{"protocol":"socks","port":1080,"settings":{"auth":"unknown"}}]}"#,
        r#"{"outbounds":[{"protocol":"freedom","settings":{"firewall":[{"action":"allow","delay":1}]}}]}"#,
        r#"{"outbounds":[{"protocol":"freedom","settings":{"firewall":[{"action":"block","reply":{"type":"unknown"}}]}}]}"#,
        r#"{"outbounds":[{"protocol":"freedom","settings":{"fragment":{"packets":"tlshello","interval":"1"}}}]}"#,
        r#"{"outbounds":[{"protocol":"wireguard","settings":{"secretKey":"4242424242424242424242424242424242424242424242424242424242424242","reserved":[1,2],"peers":[{"publicKey":"5353535353535353535353535353535353535353535353535353535353535353","endpoint":"127.0.0.1:1"}]}}]}"#,
        r#"{"outbounds":[{"protocol":"hysteria","settings":{"version":1,"address":"127.0.0.1","port":443}}]}"#,
        r#"{"inbounds":[{"protocol":"tun","settings":{"name":"tun0","guid":"bad"}}]}"#,
        r#"{"outbounds":[{"protocol":"masque","settings":{"address":"127.0.0.1","port":0}}]}"#,
        r#"{"outbounds":[{"protocol":"masque","settings":{"address":"127.0.0.1","port":443},"streamSettings":{"network":"masque","security":"tls","masqueSettings":{"path":"relative"}}}]}"#,
    ] {
        let out = xray_rust(
            &["convert", "pb", "-o", "bad.pb", "stdin:"],
            text.as_bytes(),
            dir.path(),
        );
        assert!(!out.status.success(), "{text}");
        assert!(!dir.path().join("bad.pb").exists(), "{text}");
    }
}

#[test]
fn protobuf_rejects_invalid_stream_settings_before_writing() {
    let dir = TempDir::new("xray-stream-reject");
    let fixtures: Value =
        serde_json::from_str(include_str!("fixtures/stage3/streams.json")).unwrap();
    for (index, path, bad) in [
        (
            1,
            "/streamSettings/realitySettings/shortId",
            serde_json::json!("abc"),
        ),
        (
            1,
            "/streamSettings/realitySettings/password",
            serde_json::json!("short"),
        ),
        (
            0,
            "/streamSettings/tlsSettings/pinnedPeerCertSha256",
            serde_json::json!("ab"),
        ),
        (
            2,
            "/settings/multiplex/maxInnerConns",
            serde_json::json!(-1),
        ),
        (4, "/streamSettings/wsSettings", serde_json::json!(42)),
        (7, "/settings/encryption", serde_json::json!("invalid")),
    ] {
        let mut item = fixtures["outbounds"][index].clone();
        *item.pointer_mut(path).unwrap() = bad;
        let config = serde_json::json!({"outbounds":[item]}).to_string();
        let res = xray_rust(
            &["convert", "pb", "-o", "invalid.pb", "stdin:"],
            config.as_bytes(),
            dir.path(),
        );
        assert_eq!(res.status.code(), Some(1), "{path}: {}", stderr(&res));
        assert!(!dir.path().join("invalid.pb").exists());
    }
}

#[test]
fn protobuf_rejects_invalid_extended_streams() {
    let dir = TempDir::new("xray-mask-reject");
    let fixtures: Value =
        serde_json::from_str(include_str!("fixtures/stage3/streams-extended.json")).unwrap();
    for (i, path, bad) in [
        (0, "/kcpSettings/tti", serde_json::json!(1)),
        (1, "/xdriveSettings/service", serde_json::json!("unknown")),
        (2, "/xhttpSettings/sessionIDLength", serde_json::json!(1)),
        (
            3,
            "/finalmask/tcp/0/settings/lengths",
            serde_json::json!([0]),
        ),
        (
            4,
            "/finalmask/udp/1/settings/packetSize",
            serde_json::json!("10-3000"),
        ),
        (
            4,
            "/finalmask/udp/2/settings/mode",
            serde_json::json!("unknown"),
        ),
        (
            4,
            "/finalmask/quicParams/brutalUp",
            serde_json::json!("8bps"),
        ),
        (5, "/finalmask/tcp/0/type", serde_json::json!("unknown")),
    ] {
        let mut outbound = fixtures["outbounds"][i].clone();
        *outbound["streamSettings"].pointer_mut(path).unwrap() = bad;
        let input = serde_json::json!({"outbounds":[outbound]}).to_string();
        let res = xray_rust(
            &["convert", "pb", "-o", "invalid.pb", "stdin:"],
            input.as_bytes(),
            dir.path(),
        );
        assert_eq!(res.status.code(), Some(1), "{path}: {}", stderr(&res));
        assert!(!dir.path().join("invalid.pb").exists());
    }
}

#[test]
fn protobuf_keeps_conditional_freedom_firewall() {
    let dir = TempDir::new("xray-conditional-firewall");
    let config = br#"{"outbounds":[{"tag":"direct","protocol":"freedom","settings":{"firewall":[{"action":"block","port":443}]}}]}"#;
    let encoded = xray_rust(
        &["convert", "pb", "-o", "firewall.pb", "stdin:"],
        config,
        dir.path(),
    );
    assert!(encoded.status.success(), "{}", stderr(&encoded));
    let tested = xray_rust(&["run", "-test", "-c", "firewall.pb"], b"", dir.path());
    assert!(tested.status.success(), "{}", stderr(&tested));
    let debug = xray_rust(
        &["convert", "pb", "-debug", "-type", "firewall.pb"],
        b"",
        dir.path(),
    );
    assert!(debug.status.success(), "{}", stderr(&debug));
    let decoded: Value = serde_json::from_slice(&debug.stdout).unwrap();
    let rule = &decoded["outbound"][0]["proxySettings"]["firewall"][0];
    assert_eq!(rule["action"], "Block");
    assert_eq!(rule["portList"], 443);
}

#[test]
fn xhttp_preserves_raw_h2_params_across_merge_and_binary_loading() {
    let dir = TempDir::new("xray-h2-raw");
    let raw = r#"{ "MaxReadFrameSize":16384, "MaxReadFrameSize": 32768 }"#;
    let input=r#"{"outbounds":[{"protocol":"vless","tag":"x","settings":{"address":"127.0.0.1","port":443,"id":"00010203-0405-0607-0809-0a0b0c0d0e0f","encryption":"none"},"streamSettings":{"network":"xhttp","xhttpSettings":{"extra":{"h2Params":RAW}}}}]}"#.replace("RAW",raw);
    fs::write(dir.path().join("first.json"), input).unwrap();
    fs::write(dir.path().join("second.json"), "{}").unwrap();
    let run = |args: &[&str]| {
        let out = xray_rust(args, b"", dir.path());
        assert!(out.status.success(), "{args:?} {}", stderr(&out));
        stdout(&out)
    };
    let dump = run(&["run", "-dump", "-c", "first.json", "-c", "second.json"]);
    assert_eq!(dump.matches("MaxReadFrameSize").count(), 2);
    assert!(dump.contains(r#""MaxReadFrameSize": 16384,"#));
    run(&[
        "convert",
        "pb",
        "-o",
        "config.pb",
        "first.json",
        "second.json",
    ]);
    run(&["run", "-test", "-c", "config.pb"]);
    let debug: Value =
        serde_json::from_str(&run(&["convert", "pb", "-debug", "config.pb"])).unwrap();
    let payload = &debug["outbound"][0]["senderSettings"]["streamSettings"]["transportSettings"][0]
        ["settings"]["h2Params"];
    assert_eq!(payload, &serde_json::json!(raw.as_bytes()));
}

#[test]
fn dns_script_validation_never_executes_the_file() {
    let dir = TempDir::new("xray-dns-script");
    let input = include_bytes!("fixtures/stage3/dns-script.json");
    let convert = xray_rust(
        &["convert", "pb", "-o", "config.pb", "stdin:"],
        input,
        dir.path(),
    );
    assert!(convert.status.success(), "{}", stderr(&convert));
    let check = || xray_rust(&["run", "-test", "-c", "config.pb"], b"", dir.path());
    assert!(!check().status.success());
    let path = dir.path().join("resolver.lua");
    fs::write(&path, "function broken(").unwrap();
    assert!(!check().status.success());
    fs::write(&path, "error('must not execute')").unwrap();
    let valid = check();
    assert!(valid.status.success(), "{}", stderr(&valid));
    for conflict in [
        "disableFallback",
        "disableFallbackIfMatch",
        "enableParallelQuery",
        "domains",
        "skipFallback",
        "finalQuery",
    ] {
        let mut value: Value = serde_json::from_slice(input).unwrap();
        match conflict {
            "domains" => value["dns"]["servers"][0][conflict] = serde_json::json!("example.org"),
            "skipFallback" | "finalQuery" => {
                value["dns"]["servers"][0][conflict] = Value::Bool(true)
            }
            _ => value["dns"][conflict] = Value::Bool(true),
        }
        let result = xray_rust(
            &["convert", "pb", "-o", "invalid.pb", "stdin:"],
            value.to_string().as_bytes(),
            dir.path(),
        );
        assert!(!result.status.success(), "{conflict}");
        assert!(!dir.path().join("invalid.pb").exists());
    }
}

#[test]
fn dump_reflects_typed_defaults_and_preserves_raw_json() {
    let dir = TempDir::new("xray-dump");
    let input = br#"{"LOG":{"loglevel":"debug","unknown":123},"ignored":true,
        "inbounds":[{"port":"443","listen":"::1"}],
        "outbounds":[{"settings":{"z":1.00,"z":2,"empty":[],"a":"a,b}["}}]}"#;
    let out = xray_rust(&["run", "-dump", "-c", "stdin:"], input, dir.path());
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(
        stdout(&out),
        r#"{
    "inbounds": [
        {
            "listen": "[::1]",
            "port": 443
        }
    ],
    "log": {
        "dnsLog": false,
        "logLevel": "debug"
    },
    "outbounds": [
        {
            "settings": {
                "z": 1.00,
                "z": 2,
                "empty": [],
                "a": "a,b}["
            }
        }
    ]
}
"#
    );
}

#[test]
fn dump_merges_null_sections_empty_lists_and_tail_files() {
    let dir = TempDir::new("xray-tail");
    fs::write(
        dir.path().join("01.json"),
        r#"{"log":{"loglevel":"info"},"inbounds":null,"outbounds":[{"tag":"base"}]}"#,
    )
    .unwrap();
    fs::write(
        dir.path().join("02.json"),
        r#"{"log":null,"inbounds":[],"outbounds":[{"tag":"first"},{"tag":"second"}]}"#,
    )
    .unwrap();
    fs::write(dir.path().join("03-TAIL.yaml"),"outbounds:\n  - tag: end\n  - tag: end\n    settings: {flag: yes, text: 'yes', octal: 012}\n").unwrap();
    let out = xray_rust(&["run", "-dump", "-confdir", "."], b"", dir.path());
    assert!(out.status.success(), "{}", stderr(&out));
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(v.get("inbounds").is_none());
    assert_eq!(v["log"]["logLevel"], "info");
    let entries = v["outbounds"].as_array().unwrap();
    assert_eq!(
        entries
            .iter()
            .map(|e| e["tag"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["first", "second", "base", "end"]
    );
    assert_eq!(
        entries[3]["settings"],
        serde_json::json!({"flag":true,"text":"yes","octal":10})
    );
}

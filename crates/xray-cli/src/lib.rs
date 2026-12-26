#![recursion_limit = "512"]

mod config;
mod control;
mod merge;
mod tools;

pub use config::ConfigCommand;
pub use control::{ApiCommand, ApiInvocation};
pub use tools::{Base64Command, TlsCertOptions, TlsCommand};

use std::{
    env, fs,
    future::Future,
    io::{self, Write},
    net::SocketAddr,
    path::{Path, PathBuf},
    task::Poll,
};

use thiserror::Error;
use xray_config::{
    parse_xray_json_with_geodata_dirs, parse_xray_json_with_geodata_dirs_and_options, CoreConfig,
    Diagnostic, ParseOptions,
};
use xray_core_rs::{
    Core, CoreError, TunFdClosePolicy, TunFdConfig, TunFdPacketFormat, TunFdRuntime,
    TunRuntimeOptions, TunRuntimeProfile,
};

use control::default_control_socket;

const USAGE: &str = "usage: xray-rust run [-c config.json] [--legacy-config]\n       xray-rust config <check|contract|example> (see config --help)\n       xray-rust <command> [arguments] (see xray-rust help)";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunArgs {
    pub config_paths: Vec<String>,
    pub config_dir: Option<PathBuf>,
    pub format: String,
    pub test: bool,
    pub dump: bool,
    pub legacy_config: bool,
    pub control_socket: Option<PathBuf>,
}

impl Default for RunArgs {
    fn default() -> Self {
        Self {
            config_paths: Vec::new(),
            config_dir: None,
            format: "auto".to_owned(),
            test: false,
            dump: false,
            legacy_config: false,
            control_socket: None,
        }
    }
}

impl RunArgs {
    pub fn single(config_path: &Path, legacy_config: bool) -> Self {
        Self {
            config_paths: vec![config_path.to_string_lossy().into_owned()],
            legacy_config,
            ..Self::default()
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliArgs {
    Run(RunArgs),
    Config {
        command: ConfigCommand,
    },
    Help {
        topic: Vec<String>,
    },
    Version,
    Uuid {
        input: Option<String>,
    },
    X25519 {
        input: Option<String>,
        std_encoding: bool,
    },
    Wg {
        input: Option<String>,
    },
    Mldsa65 {
        input: Option<String>,
    },
    Mlkem768 {
        input: Option<String>,
    },
    VlessEnc,
    Base64 {
        command: Base64Command,
    },
    Tls {
        command: TlsCommand,
    },
    Api {
        invocation: ApiInvocation,
    },
    Convert {
        command: Option<String>,
    },
}

#[derive(Debug, Error)]
pub enum CliError {
    #[error("{0}")]
    InvalidArguments(String),
    #[error("failed to read config `{path}`: {source}")]
    ReadConfig {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("config parse failed: {0}")]
    ConfigParse(String),
    #[error("configuration check failed")]
    ConfigCheckFailed { code: u8 },
    #[error("failed to write output: {source}")]
    Output { source: std::io::Error },
    #[error("core error: {0}")]
    Core(#[from] CoreError),
    #[error("TUN fd error: {source}")]
    TunFd { source: std::io::Error },
    #[error("{0}")]
    Tool(String),
    #[error("{0}")]
    StartupFailed(String),
}

impl CliError {
    pub(crate) fn io_output(source: std::io::Error) -> Self {
        Self::Output { source }
    }
}

fn split_flag(raw: &str) -> (&str, Option<&str>) {
    let without = raw
        .strip_prefix("--")
        .or_else(|| raw.strip_prefix('-'))
        .unwrap_or(raw);
    match without.split_once('=') {
        Some((name, value)) => (name, Some(value)),
        None => (without, None),
    }
}

fn take_value(
    args: &[String],
    index: &mut usize,
    inline: Option<&str>,
    name: &str,
    usage: &str,
) -> Result<String, CliError> {
    if let Some(value) = inline {
        if value.is_empty() {
            return Err(CliError::InvalidArguments(format!(
                "missing value for -{name}\n{usage}"
            )));
        }
        return Ok(value.to_owned());
    }
    *index += 1;
    args.get(*index)
        .cloned()
        .filter(|value| !value.is_empty())
        .ok_or_else(|| CliError::InvalidArguments(format!("missing value for -{name}\n{usage}")))
}

fn bool_value(inline: Option<&str>) -> Result<bool, CliError> {
    match inline {
        None => Ok(true),
        Some(value) => tools::parse_bool_flag(value)
            .map_err(|error| CliError::InvalidArguments(error.to_string())),
    }
}

pub fn parse_cli_args<I, S>(args: I) -> Result<CliArgs, CliError>
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    let args = args.into_iter().map(Into::into).collect::<Vec<_>>();
    if args.is_empty() {
        return Err(CliError::InvalidArguments(USAGE.to_owned()));
    }
    let Some(command) = args.get(1) else {
        return Ok(CliArgs::Run(RunArgs::default()));
    };
    match command.as_str() {
        "run" => parse_run_args(&args[2..]).map(CliArgs::Run),
        "config" => config::parse_args(&args[2..]).map(|command| CliArgs::Config { command }),
        "help" => Ok(CliArgs::Help {
            topic: args[2..].to_vec(),
        }),
        "version" => {
            if args.len() > 2 {
                return Err(CliError::InvalidArguments(USAGE.to_owned()));
            }
            Ok(CliArgs::Version)
        }
        "uuid" => {
            parse_single_value_flag("uuid", &args[2..], "i").map(|input| CliArgs::Uuid { input })
        }
        "x25519" => {
            let mut input = None;
            let mut std_encoding = false;
            let mut index = 2_usize;
            while index < args.len() {
                let raw = &args[index];
                let (flag, inline) = split_flag(raw);
                match flag {
                    "i" => {
                        input = Some(take_value(&args, &mut index, inline, flag, USAGE)?);
                    }
                    "std-encoding" => std_encoding = bool_value(inline)?,
                    _ => return Err(CliError::InvalidArguments(USAGE.to_owned())),
                }
                index += 1;
            }
            Ok(CliArgs::X25519 {
                input,
                std_encoding,
            })
        }
        "wg" => parse_single_value_flag("wg", &args[2..], "i").map(|input| CliArgs::Wg { input }),
        "mldsa65" => parse_single_value_flag("mldsa65", &args[2..], "i")
            .map(|input| CliArgs::Mldsa65 { input }),
        "mlkem768" => parse_single_value_flag("mlkem768", &args[2..], "i")
            .map(|input| CliArgs::Mlkem768 { input }),
        "vlessenc" => {
            if args.len() > 2 {
                return Err(CliError::InvalidArguments(USAGE.to_owned()));
            }
            Ok(CliArgs::VlessEnc)
        }
        "base64" => parse_base64(&args[2..]).map(|command| CliArgs::Base64 { command }),
        "tls" => parse_tls(&args[2..]).map(|command| CliArgs::Tls { command }),
        "api" => {
            let default = default_control_socket();
            control::parse_api_invocation(&args[2..], default)
                .map(|invocation| CliArgs::Api { invocation })
        }
        "convert" => Ok(CliArgs::Convert {
            command: args.get(2).cloned(),
        }),
        "--help" | "-h" => Ok(CliArgs::Help {
            topic: args[2..].to_vec(),
        }),
        "--version" | "-version" => Ok(CliArgs::Version),
        raw if raw.starts_with('-') => parse_run_args(&args[1..]).map(CliArgs::Run),
        _ => Err(CliError::InvalidArguments(USAGE.to_owned())),
    }
}

fn parse_single_value_flag(
    _command: &str,
    args: &[String],
    flag_name: &str,
) -> Result<Option<String>, CliError> {
    let mut input = None;
    let mut index = 0_usize;
    while index < args.len() {
        let raw = &args[index];
        let (flag, inline) = split_flag(raw);
        if flag != flag_name {
            return Err(CliError::InvalidArguments(USAGE.to_owned()));
        }
        input = Some(take_value(args, &mut index, inline, flag, USAGE)?);
        index += 1;
    }
    Ok(input)
}

fn parse_run_args(args: &[String]) -> Result<RunArgs, CliError> {
    let mut run = RunArgs::default();
    let mut saw_legacy = false;
    let mut index = 0_usize;
    while index < args.len() {
        let raw = &args[index];
        let (flag, inline) = split_flag(raw);
        if !raw.starts_with('-') || raw == "-" {
            return Err(CliError::InvalidArguments(USAGE.to_owned()));
        }
        match flag {
            "c" | "config" => {
                let value = match inline {
                    Some(value) if !value.is_empty() => value.to_owned(),
                    Some(_) => {
                        return Err(CliError::InvalidArguments(format!(
                            "missing config path\n{USAGE}"
                        )));
                    }
                    None => {
                        index += 1;
                        args.get(index).cloned().ok_or_else(|| {
                            CliError::InvalidArguments(format!("missing config path\n{USAGE}"))
                        })?
                    }
                };
                run.config_paths.push(value);
            }
            "confdir" => {
                let value = take_value(args, &mut index, inline, flag, USAGE)?;
                run.config_dir = Some(PathBuf::from(value));
            }
            "format" => {
                run.format = take_value(args, &mut index, inline, flag, USAGE)?;
            }
            "test" => run.test = bool_value(inline)?,
            "dump" => run.dump = bool_value(inline)?,
            "legacy-config" => {
                if saw_legacy {
                    return Err(CliError::InvalidArguments(USAGE.to_owned()));
                }
                saw_legacy = true;
                run.legacy_config = bool_value(inline)?;
            }
            "control-socket" => {
                let value = take_value(args, &mut index, inline, flag, USAGE)?;
                run.control_socket = Some(PathBuf::from(value));
            }
            _ => {
                return Err(CliError::InvalidArguments(USAGE.to_owned()));
            }
        }
        index += 1;
    }
    if run.config_paths.iter().any(|path| path.is_empty()) {
        return Err(CliError::InvalidArguments(format!(
            "missing config path\n{USAGE}"
        )));
    }
    Ok(run)
}

fn parse_base64(args: &[String]) -> Result<Base64Command, CliError> {
    let Some(subcommand) = args.first() else {
        return Err(CliError::InvalidArguments(USAGE.to_owned()));
    };
    let mut gzip = false;
    let mut positional = Vec::new();
    let mut index = 1_usize;
    while index < args.len() {
        let raw = &args[index];
        if raw == "--" {
            positional.extend_from_slice(&args[index + 1..]);
            break;
        }
        if raw.starts_with('-') && raw != "-" {
            let (flag, inline) = split_flag(raw);
            match flag {
                "gzip" => gzip = bool_value(inline)?,
                _ => return Err(CliError::InvalidArguments(USAGE.to_owned())),
            }
        } else {
            positional.push(raw.clone());
        }
        index += 1;
    }
    match subcommand.as_str() {
        "encode" => {
            if positional.len() != 1 {
                return Err(CliError::InvalidArguments(USAGE.to_owned()));
            }
            Ok(Base64Command::Encode {
                gzip,
                input: positional.remove(0),
            })
        }
        "decode" => {
            if positional.is_empty() || positional.len() > 2 {
                return Err(CliError::InvalidArguments(USAGE.to_owned()));
            }
            let input = positional.remove(0);
            let output = positional.pop();
            Ok(Base64Command::Decode {
                gzip,
                input,
                output,
            })
        }
        _ => Err(CliError::InvalidArguments(USAGE.to_owned())),
    }
}

fn parse_tls(args: &[String]) -> Result<TlsCommand, CliError> {
    let Some(subcommand) = args.first() else {
        return Err(CliError::InvalidArguments(USAGE.to_owned()));
    };
    let rest = &args[1..];
    match subcommand.as_str() {
        "cert" => parse_tls_cert(rest).map(TlsCommand::Cert),
        "hash" => {
            let mut cert = "fullchain.pem".to_owned();
            let mut index = 0_usize;
            while index < rest.len() {
                let raw = &rest[index];
                let (flag, inline) = split_flag(raw);
                if !raw.starts_with('-') {
                    index += 1;
                    continue;
                }
                match flag {
                    "cert" => cert = take_value(rest, &mut index, inline, flag, USAGE)?,
                    _ => return Err(CliError::InvalidArguments(USAGE.to_owned())),
                }
                index += 1;
            }
            Ok(TlsCommand::Hash { cert })
        }
        "ping" => {
            let mut ip = None;
            let mut positionals = Vec::new();
            let mut index = 0_usize;
            while index < rest.len() {
                let raw = &rest[index];
                if raw.starts_with('-') && raw != "-" {
                    let (flag, inline) = split_flag(raw);
                    match flag {
                        "ip" => ip = Some(take_value(rest, &mut index, inline, flag, USAGE)?),
                        _ => return Err(CliError::InvalidArguments(USAGE.to_owned())),
                    }
                } else {
                    positionals.push(raw.clone());
                }
                index += 1;
            }
            if positionals.len() != 1 {
                return Err(CliError::InvalidArguments(
                    "domain not specified\nusage: xray-rust tls ping [-ip <ip>] <domain>"
                        .to_owned(),
                ));
            }
            Ok(TlsCommand::Ping {
                domain: positionals.remove(0),
                ip,
            })
        }
        "ech" => {
            let mut server_name = "cloudflare-ech.com".to_owned();
            let mut pem = false;
            let mut input = None;
            let mut index = 0_usize;
            while index < rest.len() {
                let raw = &rest[index];
                let (flag, inline) = split_flag(raw);
                match flag {
                    "serverName" | "server-name" => {
                        server_name = take_value(rest, &mut index, inline, flag, USAGE)?;
                    }
                    "pem" => pem = bool_value(inline)?,
                    "i" => input = Some(take_value(rest, &mut index, inline, flag, USAGE)?),
                    _ => return Err(CliError::InvalidArguments(USAGE.to_owned())),
                }
                index += 1;
            }
            Ok(TlsCommand::Ech {
                server_name,
                pem,
                input,
            })
        }
        _ => Err(CliError::InvalidArguments(USAGE.to_owned())),
    }
}

fn parse_tls_cert(args: &[String]) -> Result<TlsCertOptions, CliError> {
    let mut options = TlsCertOptions::default();
    let mut index = 0_usize;
    while index < args.len() {
        let raw = &args[index];
        let (flag, inline) = split_flag(raw);
        match flag {
            "ca" => options.is_ca = bool_value(inline)?,
            "json" => options.json = bool_value(inline)?,
            "domain" => {
                options
                    .domains
                    .push(take_value(args, &mut index, inline, flag, USAGE)?);
            }
            "name" => options.name = take_value(args, &mut index, inline, flag, USAGE)?,
            "org" => options.org = take_value(args, &mut index, inline, flag, USAGE)?,
            "file" => options.file = Some(take_value(args, &mut index, inline, flag, USAGE)?),
            "expire" => {
                let value = take_value(args, &mut index, inline, flag, USAGE)?;
                options.expire = tools::parse_go_duration(&value)?;
            }
            _ => return Err(CliError::InvalidArguments(USAGE.to_owned())),
        }
        index += 1;
    }
    Ok(options)
}

pub fn load_config(path: &Path) -> Result<CoreConfig, CliError> {
    load_config_with_diagnostics(path).map(|(config, _diagnostics)| config)
}

pub fn load_config_with_diagnostics(
    path: &Path,
) -> Result<(CoreConfig, Vec<Diagnostic>), CliError> {
    load_config_with_options_and_diagnostics(path, ParseOptions::strict())
}

pub fn load_config_with_options(
    path: &Path,
    options: ParseOptions,
) -> Result<CoreConfig, CliError> {
    load_config_with_options_and_diagnostics(path, options).map(|(config, _diagnostics)| config)
}

fn load_config_with_options_and_diagnostics(
    path: &Path,
    options: ParseOptions,
) -> Result<(CoreConfig, Vec<Diagnostic>), CliError> {
    let raw = fs::read_to_string(path).map_err(|source| CliError::ReadConfig {
        path: path.to_path_buf(),
        source,
    })?;
    let geodata_dirs = geodata_dirs_for_config(path);
    let parsed = if options.legacy_config {
        parse_xray_json_with_geodata_dirs_and_options(&raw, &geodata_dirs, options)
    } else {
        parse_xray_json_with_geodata_dirs(&raw, &geodata_dirs)
    }
    .map_err(|error| CliError::ConfigParse(format_diagnostics(&error.diagnostics)))?;

    Ok((parsed.config, parsed.diagnostics))
}

fn geodata_dirs_for_config(path: &Path) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        dirs.push(parent.to_path_buf());
    }
    if let Ok(cwd) = env::current_dir() {
        if !dirs.iter().any(|dir| dir == &cwd) {
            dirs.push(cwd);
        }
    }

    dirs
}

pub(crate) fn format_diagnostics(diagnostics: &[Diagnostic]) -> String {
    diagnostics
        .iter()
        .map(format_diagnostic)
        .collect::<Vec<_>>()
        .join("; ")
}

pub fn format_config_warnings(diagnostics: &[Diagnostic]) -> String {
    diagnostics
        .iter()
        .map(|diagnostic| format!("warning: {}", format_diagnostic(diagnostic)))
        .collect::<Vec<_>>()
        .join("\n")
}

fn format_diagnostic(diagnostic: &Diagnostic) -> String {
    match &diagnostic.path {
        Some(path) => format!("{path}: {}", diagnostic.message),
        None => diagnostic.message.clone(),
    }
}

pub fn format_bound_inbounds(inbounds: &[(Option<String>, SocketAddr)]) -> String {
    inbounds
        .iter()
        .map(|(tag, addr)| {
            let tag = tag.as_deref().unwrap_or("<untagged>");
            format!("bound inbound {tag} at {addr}")
        })
        .collect::<Vec<_>>()
        .join("\n")
}

pub fn parse_tun_fd_env_from_pairs<I, K, V>(vars: I) -> Result<Option<TunFdConfig>, CliError>
where
    I: IntoIterator<Item = (K, V)>,
    K: AsRef<str>,
    V: AsRef<str>,
{
    let mut fd = None;
    let mut packet_format = None;
    let mut close_policy = None;

    for (key, value) in vars {
        match key.as_ref() {
            "XRAY_TUN_FD" | "xray.tun.fd" => fd = Some(value.as_ref().to_owned()),
            "XRAY_TUN_FD_PACKET_FORMAT" => packet_format = Some(value.as_ref().to_owned()),
            "XRAY_TUN_FD_CLOSE_POLICY" => close_policy = Some(value.as_ref().to_owned()),
            _ => {}
        }
    }

    let Some(fd) = fd else {
        return Ok(None);
    };

    let fd = fd.parse::<i32>().map_err(|_| {
        CliError::InvalidArguments(format!("invalid TUN fd value `{fd}` in XRAY_TUN_FD"))
    })?;
    if fd < 0 {
        return Err(CliError::InvalidArguments(
            "XRAY_TUN_FD must be non-negative".to_owned(),
        ));
    }

    Ok(Some(TunFdConfig::new(
        fd,
        parse_tun_fd_packet_format(packet_format.as_deref().unwrap_or("raw-ip"))?,
        parse_tun_fd_close_policy(close_policy.as_deref().unwrap_or("borrowed"))?,
    )))
}

fn parse_tun_fd_env() -> Result<Option<TunFdConfig>, CliError> {
    parse_tun_fd_env_from_pairs(env::vars())
}

pub fn parse_tun_runtime_options_env_from_pairs<I, K, V>(
    vars: I,
) -> Result<TunRuntimeOptions, CliError>
where
    I: IntoIterator<Item = (K, V)>,
    K: AsRef<str>,
    V: AsRef<str>,
{
    let mut options = TunRuntimeOptions::default();

    for (key, value) in vars {
        match key.as_ref() {
            "XRAY_TUN_PROFILE" | "xray.tun.profile" => {
                options.profile = parse_tun_runtime_profile(value.as_ref())?;
            }
            "XRAY_TUN_COLLECT_TCP_TIMINGS" | "xray.tun.collect_tcp_timings" => {
                options.collect_tcp_timings = parse_bool_env(value.as_ref(), key.as_ref())?;
            }
            _ => {}
        }
    }

    Ok(options)
}

fn parse_tun_runtime_options_env() -> Result<TunRuntimeOptions, CliError> {
    parse_tun_runtime_options_env_from_pairs(env::vars())
}

fn parse_tun_runtime_profile(raw: &str) -> Result<TunRuntimeProfile, CliError> {
    match raw {
        "default" => Ok(TunRuntimeProfile::Default),
        "mobile" => Ok(TunRuntimeProfile::Mobile),
        "mobile-plus" | "mobile_plus" | "mobileplus" => Ok(TunRuntimeProfile::MobilePlus),
        "desktop" => Ok(TunRuntimeProfile::Desktop),
        "low-memory" | "low_memory" | "lowmemory" => Ok(TunRuntimeProfile::LowMemory),
        "throughput" => Ok(TunRuntimeProfile::Throughput),
        other => Err(CliError::InvalidArguments(format!(
            "unsupported TUN runtime profile `{other}`"
        ))),
    }
}

fn parse_bool_env(raw: &str, key: &str) -> Result<bool, CliError> {
    match raw {
        "1" | "true" | "yes" | "on" => Ok(true),
        "0" | "false" | "no" | "off" => Ok(false),
        other => Err(CliError::InvalidArguments(format!(
            "invalid boolean value `{other}` in {key}"
        ))),
    }
}

fn parse_tun_fd_packet_format(raw: &str) -> Result<TunFdPacketFormat, CliError> {
    match raw {
        "raw-ip" | "raw_ip" | "raw" => Ok(TunFdPacketFormat::RawIp),
        "darwin-utun" | "darwin_utun" | "utun" => Ok(TunFdPacketFormat::DarwinUtun),
        other => Err(CliError::InvalidArguments(format!(
            "unsupported TUN fd packet format `{other}`"
        ))),
    }
}

fn parse_tun_fd_close_policy(raw: &str) -> Result<TunFdClosePolicy, CliError> {
    match raw {
        "borrowed" => Ok(TunFdClosePolicy::Borrowed),
        "owned" => Ok(TunFdClosePolicy::Owned),
        other => Err(CliError::InvalidArguments(format!(
            "unsupported TUN fd close policy `{other}`"
        ))),
    }
}

#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NofileLimits {
    pub soft: u64,
    pub hard: u64,
}

#[cfg(unix)]
#[allow(
    clippy::unnecessary_cast,
    reason = "rlim_t is only u64 on some unix targets"
)]
pub fn nofile_limits() -> Option<NofileLimits> {
    let mut limits = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: getrlimit writes into the provided struct only on success.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limits) } != 0 {
        return None;
    }
    Some(NofileLimits {
        soft: limits.rlim_cur as u64,
        hard: limits.rlim_max as u64,
    })
}

// The Go runtime raises the soft fd limit to the hard limit at startup, so
// Xray-core and sing-box run at the hard limit; without the same lift this
// binary would hit EMFILE orders of magnitude earlier on identical hosts.
#[cfg(unix)]
#[allow(
    clippy::unnecessary_cast,
    reason = "rlim_t is only u64 on some unix targets"
)]
pub fn raise_nofile_limit() -> Option<NofileLimits> {
    let current = nofile_limits()?;
    let target = current.hard;
    // macOS rejects setrlimit above kern.maxfilesperproc even though the
    // hard limit reports unlimited. Shadow rather than mutate so the binding
    // needs no `mut` on the unix targets that skip this clamp.
    #[cfg(target_os = "macos")]
    let target = match darwin_max_files_per_proc() {
        Some(max_files) => target.min(max_files),
        None => target,
    };
    if current.soft >= target {
        return Some(current);
    }
    let desired = libc::rlimit {
        rlim_cur: target as libc::rlim_t,
        rlim_max: current.hard as libc::rlim_t,
    };
    // SAFETY: setrlimit reads the provided struct; failure leaves limits
    // unchanged, so the follow-up getrlimit reports whatever is in effect.
    unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &desired) };
    nofile_limits()
}

#[cfg(target_os = "macos")]
fn darwin_max_files_per_proc() -> Option<u64> {
    let mut value: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>();
    // SAFETY: sysctlbyname writes at most `len` bytes into `value`.
    let rc = unsafe {
        libc::sysctlbyname(
            c"kern.maxfilesperproc".as_ptr(),
            std::ptr::from_mut(&mut value).cast(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    (rc == 0 && value > 0).then_some(value as u64)
}

#[cfg(unix)]
struct ControlSocketGuard(PathBuf, fs::Metadata);

#[cfg(unix)]
impl Drop for ControlSocketGuard {
    fn drop(&mut self) {
        use std::os::unix::fs::MetadataExt as _;
        if fs::symlink_metadata(&self.0)
            .is_ok_and(|now| (now.dev(), now.ino()) == (self.1.dev(), self.1.ino()))
        {
            let _ = fs::remove_file(&self.0);
        }
    }
}

#[cfg(unix)]
enum RunningCore {
    Plain(Box<Core>),
    Controlled {
        core: std::sync::Arc<Core>,
        cancel: tokio::sync::watch::Sender<bool>,
        task: tokio::task::JoinHandle<()>,
        _socket: Box<ControlSocketGuard>,
    },
}

#[cfg(not(unix))]
type RunningCore = Core;

#[cfg(unix)]
async fn stop_running_core(running: RunningCore) -> Result<(), CliError> {
    match running {
        RunningCore::Plain(core) => {
            let mut core = *core;
            core.stop().await?;
        }
        RunningCore::Controlled {
            core,
            cancel,
            task,
            _socket,
        } => {
            let _ = cancel.send(true);
            let _ = task.await;
            let mut core = std::sync::Arc::try_unwrap(core).map_err(|_| {
                CliError::Tool("local control plane still holds the core".to_owned())
            })?;
            core.stop().await?;
        }
    }
    Ok(())
}

#[cfg(not(unix))]
async fn stop_running_core(mut core: Core) -> Result<(), CliError> {
    core.stop().await?;
    Ok(())
}

pub async fn run_with_shutdown<F>(config: CoreConfig, shutdown: F) -> Result<(), CliError>
where
    F: Future<Output = ()>,
{
    run_with_options_and_shutdown(config, None, shutdown).await
}

pub async fn run_with_options_and_shutdown<F>(
    config: CoreConfig,
    control_socket: Option<&Path>,
    shutdown: F,
) -> Result<(), CliError>
where
    F: Future<Output = ()>,
{
    #[cfg(unix)]
    let _ = raise_nofile_limit();
    if control_socket.is_some() {
        #[cfg(not(unix))]
        return Err(CliError::InvalidArguments(
            "--control-socket is supported only on Unix hosts".to_owned(),
        ));
    }
    let configured_inbounds = config.inbounds.clone();

    #[cfg(unix)]
    let control_setup = match control_socket {
        Some(path) => {
            let listener = control::bind_listener(path).await?;
            let metadata = control::ControlMetadata::new(&config);
            Some((
                listener,
                ControlSocketGuard(
                    path.to_path_buf(),
                    fs::symlink_metadata(path)
                        .map_err(|e| CliError::Tool(format!("cannot stat control socket: {e}")))?,
                ),
                metadata,
            ))
        }
        None => None,
    };

    let tun_fd_config = parse_tun_fd_env()?;
    let tun_runtime_options = parse_tun_runtime_options_env()?;
    let mut core = Core::with_tun_runtime_options(config, tun_runtime_options)?;
    core.start().await?;
    let mut tun_fd_runtime = None;
    if let Some(config) = tun_fd_config {
        match TunFdRuntime::start(config, core.tun_handle()) {
            Ok(runtime) => tun_fd_runtime = Some(runtime),
            Err(source) => {
                let _ = core.stop().await;
                return Err(CliError::TunFd { source });
            }
        }
    }
    let bound = configured_inbounds
        .iter()
        .filter_map(|inbound| {
            core.inbound_addr(inbound.tag.as_deref())
                .map(|addr| (inbound.tag.clone(), addr))
        })
        .collect::<Vec<_>>();
    #[cfg(unix)]
    let running = match control_setup {
        Some((listener, socket, metadata)) => {
            let core = std::sync::Arc::new(core);
            let (cancel, cancel_rx) = tokio::sync::watch::channel(false);
            let task = tokio::spawn(control::serve(
                listener,
                std::sync::Arc::clone(&core),
                metadata,
                cancel_rx,
            ));
            RunningCore::Controlled {
                core,
                cancel,
                task,
                _socket: Box::new(socket),
            }
        }
        None => RunningCore::Plain(Box::new(core)),
    };
    #[cfg(not(unix))]
    let running: RunningCore = core;
    // Poll the shutdown future once before reporting the bound inbounds. A
    // signal-backed future installs its handlers on its first poll, and the
    // report is the readiness line that supervisors and tests wait for, so a
    // stop signal sent after it always takes the graceful path below.
    let mut shutdown = std::pin::pin!(shutdown);
    let stop_requested =
        std::future::poll_fn(|cx| Poll::Ready(shutdown.as_mut().poll(cx).is_ready())).await;
    if !bound.is_empty() {
        eprintln!("{}", format_bound_inbounds(&bound));
    }
    if !stop_requested {
        shutdown.await;
    }
    if let Some(runtime) = tun_fd_runtime.take() {
        runtime.stop().await;
    }
    stop_running_core(running).await?;

    Ok(())
}

pub async fn run_cli_with_shutdown<I, S, F>(args: I, shutdown: F) -> Result<(), CliError>
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
    F: Future<Output = ()>,
{
    match parse_cli_args(args)? {
        CliArgs::Config { command } => config::run(command),
        CliArgs::Help { topic } => {
            let text = help_text(&topic)?;
            print!("{text}");
            io::stdout().flush().map_err(CliError::io_output)
        }
        CliArgs::Version => {
            println!("{}", tools::version_statement());
            Ok(())
        }
        CliArgs::Uuid { input } => {
            let mut stdout = io::stdout().lock();
            tools::run_uuid(input.as_deref(), &mut stdout)
        }
        CliArgs::X25519 { input, std_encoding } => {
            let mut stdout = io::stdout().lock();
            tools::run_x25519(input.as_deref(), std_encoding, &mut stdout)
        }
        CliArgs::Wg { input } => {
            let mut stdout = io::stdout().lock();
            tools::run_wg(input.as_deref(), &mut stdout)
        }
        CliArgs::Mldsa65 { input } => {
            let mut stdout = io::stdout().lock();
            tools::run_mldsa65(input.as_deref(), &mut stdout)
        }
        CliArgs::Mlkem768 { input } => {
            let mut stdout = io::stdout().lock();
            tools::run_mlkem768(input.as_deref(), &mut stdout)
        }
        CliArgs::VlessEnc => {
            let mut stdout = io::stdout().lock();
            tools::run_vlessenc(&mut stdout)
        }
        CliArgs::Base64 { command } => {
            let mut stdout = io::stdout().lock();
            tools::run_base64(&command, &mut stdout)
        }
        CliArgs::Tls { command } => {
            let mut stdout = io::stdout().lock();
            tools::run_tls(&command, &mut stdout)
        }
        CliArgs::Api { invocation } => control::execute_api(&invocation).await,
        CliArgs::Convert { .. } => Err(CliError::Tool(
            "config protobuf conversion is not supported by xray-rust; pass JSON directly to config check or run"
                .to_owned(),
        )),
        CliArgs::Run(args) => run_run_command(args, shutdown).await,
    }
}

async fn run_run_command<F>(args: RunArgs, shutdown: F) -> Result<(), CliError>
where
    F: Future<Output = ()>,
{
    if args.dump {
        let dumped =
            merge::dump(&args).map_err(|error| CliError::StartupFailed(error.to_string()))?;
        print!("{dumped}");
        io::stdout().flush().map_err(CliError::io_output)?;
        return Ok(());
    }
    println!("{}", tools::version_statement());
    let options = ParseOptions {
        legacy_config: args.legacy_config,
    };
    let loaded = merge::load(&args, options)
        .map_err(|error| CliError::StartupFailed(format!("Failed to start: {error}")))?;
    if !loaded.diagnostics.is_empty() {
        eprintln!("{}", format_config_warnings(&loaded.diagnostics));
    }
    if args.test {
        let tun_options = parse_tun_runtime_options_env().map_err(startup_error)?;
        let _core = Core::with_tun_runtime_options(loaded.config, tun_options)
            .map_err(|error| startup_error(error.into()))?;
        println!("Configuration OK.");
        return Ok(());
    }
    let control_socket = args
        .control_socket
        .or_else(|| env::var_os("XRAY_CONTROL_SOCKET").map(PathBuf::from));
    run_with_options_and_shutdown(loaded.config, control_socket.as_deref(), shutdown)
        .await
        .map_err(|error| match error {
            CliError::Output { .. } | CliError::StartupFailed(_) => error,
            other => startup_error(other),
        })
}

fn startup_error(error: CliError) -> CliError {
    CliError::StartupFailed(format!("Failed to start: {error}"))
}

fn help_text(topic: &[String]) -> Result<String, CliError> {
    let Some(first) = topic.first() else {
        return Ok(HELP_ROOT.to_owned());
    };
    let text = match first.as_str() {
        "run" if topic.len() == 1 => HELP_RUN,
        "version" if topic.len() == 1 => HELP_VERSION,
        "uuid" if topic.len() == 1 => HELP_UUID,
        "x25519" if topic.len() == 1 => HELP_X25519,
        "wg" if topic.len() == 1 => HELP_WG,
        "mldsa65" if topic.len() == 1 => HELP_MLDSA65,
        "mlkem768" if topic.len() == 1 => HELP_MLKEM768,
        "vlessenc" if topic.len() == 1 => HELP_VLESSENC,
        "base64" if topic.len() == 1 => HELP_BASE64,
        "base64" if topic.len() == 2 && topic[1] == "encode" => HELP_BASE64_ENCODE,
        "base64" if topic.len() == 2 && topic[1] == "decode" => HELP_BASE64_DECODE,
        "tls" if topic.len() == 1 => HELP_TLS,
        "tls" if topic.len() == 2 && topic[1] == "cert" => HELP_TLS_CERT,
        "tls" if topic.len() == 2 && topic[1] == "hash" => HELP_TLS_HASH,
        "tls" if topic.len() == 2 && topic[1] == "ping" => HELP_TLS_PING,
        "tls" if topic.len() == 2 && topic[1] == "ech" => HELP_TLS_ECH,
        "api" if topic.len() == 1 => HELP_API,
        "convert" if topic.len() == 1 => HELP_CONVERT,
        "config" if topic.len() == 1 => return Ok(config_help_text()),
        _ => {
            return Err(CliError::InvalidArguments(format!(
                "xray-rust help {}: unknown help topic. Run 'xray-rust help'.",
                topic.join(" ")
            )));
        }
    };
    Ok(text.to_owned())
}

fn config_help_text() -> String {
    "usage: xray-rust config check -config <file|-> [--json] [--geodata-dir <dir>]... [--legacy-config]\n       xray-rust config contract\n       xray-rust config example <name>\n".to_owned()
}

const HELP_ROOT: &str = "A compact, fail-closed Xray-core v26.12.22-compatible client core.

Usage:

\txray-rust <command> [arguments]

The commands are:

\trun          Run xray-rust with config, the default command
\tversion      Show current version of xray-rust
\tapi          Call the local control plane of a running xray-rust
\tbase64       Encode and decode Base64
\tconvert      Convert configs (protobuf conversion is outside client scope)
\ttls          TLS tools
\tuuid         Generate UUIDv4 or UUIDv5 (VLESS)
\tx25519       Generate key pair for X25519 key exchange (REALITY, VLESS Encryption)
\twg           Generate key pair for X25519 key exchange (WireGuard)
\tmldsa65      Generate key pair for ML-DSA-65 post-quantum signature (REALITY)
\tmlkem768     Generate key pair for ML-KEM-768 post-quantum key exchange (VLESS Encryption)
\tvlessenc     Generate decryption/encryption json pair (VLESS Encryption)
\tconfig       Validate configurations and inspect the executable config contract

Use \"xray-rust help <command>\" for more information about a command.
";

const HELP_RUN: &str = "usage: xray-rust run [-c config.json]... [-confdir dir] [-format json] [-test] [-dump] [--legacy-config] [--control-socket path]

Run xray-rust with config, the default command.

The -config, -c flags set the config files for xray-rust. Multiple assign is
accepted. The -confdir=dir flag sets a dir with multiple json config.
The -format=json flag sets the format of config files. Default \"auto\".
The -test flag tells xray-rust to test config files only, without launching
the server. The -dump flag tells xray-rust to print the merged config.
The --control-socket flag opens a local Unix control socket (or set
XRAY_CONTROL_SOCKET). The --legacy-config flag is explicit opt-in for removed
legacy outbound forms.
";

const HELP_VERSION: &str =
    "usage: xray-rust version\n\nVersion prints the build information for xray-rust.\n";

const HELP_UUID: &str = "usage: xray-rust uuid [-i \"example\"]\n\nGenerate UUIDv4 or UUIDv5 (VLESS).\n\nUUIDv4 (random): xray-rust uuid\n\nUUIDv5 (from input): xray-rust uuid -i \"example\"\n";

const HELP_X25519: &str = "usage: xray-rust x25519 [-i \"private key (base64.RawURLEncoding)\"] [--std-encoding]\n\nGenerate key pair for X25519 key exchange (REALITY, VLESS Encryption).\n\nRandom: xray-rust x25519\n\nFrom private key: xray-rust x25519 -i \"private key (base64.RawURLEncoding)\"\nFor Std Encoding: xray-rust x25519 --std-encoding\n";

const HELP_WG: &str = "usage: xray-rust wg [-i \"private key (base64.StdEncoding)\"]\n\nGenerate key pair for X25519 key exchange (WireGuard).\n\nRandom: xray-rust wg\n\nFrom private key: xray-rust wg -i \"private key (base64.StdEncoding)\"\n";

const HELP_MLDSA65: &str = "usage: xray-rust mldsa65 [-i \"seed (base64.RawURLEncoding)\"]\n\nGenerate key pair for ML-DSA-65 post-quantum signature (REALITY).\n\nRandom: xray-rust mldsa65\n\nFrom seed: xray-rust mldsa65 -i \"seed (base64.RawURLEncoding)\"\n";

const HELP_MLKEM768: &str = "usage: xray-rust mlkem768 [-i \"seed (base64.RawURLEncoding)\"]\n\nGenerate key pair for ML-KEM-768 post-quantum key exchange (VLESS Encryption).\n\nRandom: xray-rust mlkem768\n\nFrom seed: xray-rust mlkem768 -i \"seed (base64.RawURLEncoding)\"\n";

const HELP_VLESSENC: &str =
    "usage: xray-rust vlessenc\n\nGenerate decryption/encryption json pair (VLESS Encryption).\n";

const HELP_BASE64: &str = "xray-rust base64 provides tools to encode and decode arbitrary bytes.\n\nUsage:\n\n\txray-rust base64 <command> [arguments]\n\nThe commands are:\n\n\tencode       Encode as Base64\n\tdecode       Decode Base64\n\nUse \"xray-rust help base64 <command>\" for more information about a command.\n";

const HELP_BASE64_ENCODE: &str = "usage: xray-rust base64 encode [-gzip] <input-file | - | stdin:>\n\nEncode input-file as Base64 with the base64: prefix.\nPass \"-\" or \"stdin:\" to read stdin.\nUse -gzip to compress and output base64+gzip:.\n";

const HELP_BASE64_DECODE: &str = "usage: xray-rust base64 decode [-gzip] <value | - | stdin:> [output-file]\n\nDecode a Base64 value, or pass \"-\" or \"stdin:\" to read stdin.\nWrite to output-file, or stdout if omitted.\nAccepts base64:, base64+gzip:, or no prefix; gzip is enabled by base64+gzip: or -gzip.\n";

const HELP_TLS: &str = "xray-rust tls provides tools for TLS.\n\nUsage:\n\n\txray-rust tls <command> [arguments]\n\nThe commands are:\n\n\tcert         Generate TLS certificates\n\tping         Ping the domain with TLS handshake\n\thash         Calculate TLS certificate hash.\n\tech          Generate TLS-ECH certificates (outside client scope)\n\nUse \"xray-rust help tls <command>\" for more information about a command.\n";

const HELP_TLS_CERT: &str = "usage: xray-rust tls cert [--ca] [--domain=example.com] [--expire=240h]\n\nGenerate TLS certificates.\n\nArguments:\n\n\t-domain=domain_name  The domain name for the certificate (repeatable)\n\t-name=common_name   The common name for the certificate\n\t-org=organization   The organization name for the certificate\n\t-ca                  Whether this certificate is a CA\n\t-json                Print certificate in JSON format (default true)\n\t-file                Save certificate and key as <file>.crt/<file>.key\n\t-expire              Expire time of the certificate (default 2160h)\n";

const HELP_TLS_HASH: &str =
    "usage: xray-rust tls hash --cert <cert.pem>\n\nCalculate TLS certificate hash.\n";

const HELP_TLS_PING: &str = "usage: xray-rust tls ping [-ip <ip>] <domain>\n\nPing the domain with TLS handshake.\nArguments:\n\n\t-ip  The IP address of the domain.\n";

const HELP_TLS_ECH: &str = "usage: xray-rust tls ech [--serverName (string)] [--pem] [-i \"ECHServerKeys (base64.StdEncoding)\"]\n\nTLS-ECH server key generation is outside the client-parity subset.\n";

const HELP_API: &str = "xray-rust api provides local control-plane commands for a running xray-rust process.\n\nUsage:\n\n\txray-rust api <command> [arguments]\n\nThe commands are:\n\n\tstatus        Retrieve core process state\n\tstats         Retrieve outbound accounting and TUN statistics\n\tstatssys      Retrieve process and TUN statistics\n\tlsi           List inbounds\n\tlso           List outbounds\n\tbi            Retrieve balancer/selector and outbound health information\n\tbo            Override or remove a balancer target\n\tconnections   List active/opening managed connections\n\trouting       Show active routing policy revision\n\tclose-connection  Cancel one active connection by id\n\tnetwork-changed   Apply the host's one network-change report\n\tprobe         Probe an outbound URL once\n\trebind        Rebind WireGuard, Hysteria or QUIC carriers\n\nCommon arguments:\n\n\t-s, -server, --control-socket <path>  Local Unix control socket path\n\t-t, -timeout <seconds>                Dial/request timeout (default 3)\n\t-json                                 Accepted for compatibility; output is JSON\n\nStart a controllable core with: xray-rust run -c config.json --control-socket /tmp/xray-rust.sock\nOr set XRAY_CONTROL_SOCKET. The gRPC API server and server-management commands (add/remove inbounds, users, rules, stats reset, remote logger restart) remain outside client scope.\n";

const HELP_CONVERT: &str = "usage: xray-rust convert pb|json ...\n\nProtobuf config conversion is not supported by xray-rust. JSON and JSONC configs are consumed directly by config check and run.\n";

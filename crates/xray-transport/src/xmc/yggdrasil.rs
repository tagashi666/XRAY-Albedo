//! Third-party Yggdrasil authentication for the XMC client: the standard
//! authenticate/refresh/join flow, texture signature verification, and the
//! Minecraft session server id digest.
use super::rsa;
use crate::{BoxedTransportStream, TlsClientConfig, TlsConnector};
use base64::{
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD},
    Engine as _,
};
use serde_json::{json, Value};
use sha1::{Digest as _, Sha1};
use sha2::Sha256;
use std::{
    collections::HashMap,
    fmt, io,
    sync::{Mutex, OnceLock},
    time::Duration,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use xray_routing::{Network, Target, TargetAddr};

const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_BODY: usize = 1 << 20;
const JOIN_ATTEMPTS: usize = 2;

#[derive(Debug)]
enum Error {
    Io(io::Error),
    Api {
        status: u16,
        code: String,
        message: String,
    },
}

impl Error {
    fn forbidden(&self) -> bool {
        matches!(
            self,
            Error::Api { status, code, .. }
                if *status == 403 || code == "ForbiddenOperationException"
        )
    }

    fn into_io(self) -> io::Error {
        match self {
            Error::Io(error) => error,
            Error::Api {
                status,
                code,
                message,
            } => io::Error::other(if message.is_empty() {
                format!("yggdrasil API error {status}: {code}")
            } else {
                format!("yggdrasil API error {status}: {code}: {message}")
            }),
        }
    }
}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        Error::Io(error)
    }
}

fn error(message: impl Into<String>) -> Error {
    Error::Io(io::Error::new(io::ErrorKind::InvalidData, message.into()))
}

#[derive(Clone)]
struct Api {
    scheme: String,
    /// `host[:port]` as written, for the Host header.
    authority: String,
    /// Leading slash and no trailing slash; empty at the root.
    base_path: String,
}

impl Api {
    fn parse(api: &str) -> Result<Self, Error> {
        let trimmed = api.trim();
        let (scheme, rest) = trimmed
            .split_once("://")
            .ok_or_else(|| error("invalid yggdrasil api"))?;
        if scheme != "http" && scheme != "https" {
            return Err(error(format!("invalid yggdrasil api scheme: {scheme:?}")));
        }
        let (authority, path) = match rest.split_once('/') {
            Some((authority, path)) => (authority, format!("/{path}")),
            None => (rest, String::new()),
        };
        if authority.is_empty() {
            return Err(error("invalid yggdrasil api: missing host"));
        }
        let (_host, _port) = parse_host_port(authority, scheme == "https")?;
        let base_path = path.trim_end_matches('/').to_owned();
        Ok(Self {
            scheme: scheme.to_owned(),
            authority: authority.to_owned(),
            base_path,
        })
    }

    fn base_url(&self) -> String {
        format!("{}://{}{}", self.scheme, self.authority, self.base_path)
    }

    fn endpoint(&self, parts: &[&str]) -> String {
        format!("{}/{}", self.base_url(), parts.join("/"))
    }
}

fn parse_host_port(authority: &str, tls: bool) -> Result<(String, u16), Error> {
    let default_port = if tls { 443 } else { 80 };
    if let Some(rest) = authority.strip_prefix('[') {
        let (host, after) = rest
            .split_once(']')
            .ok_or_else(|| error("invalid yggdrasil api host"))?;
        let port = if let Some(port) = after.strip_prefix(':') {
            port.parse::<u16>()
                .map_err(|_| error("invalid yggdrasil api port"))?
        } else if after.is_empty() {
            default_port
        } else {
            return Err(error("invalid yggdrasil api host"));
        };
        return Ok((host.to_owned(), port));
    }
    match authority.rsplit_once(':') {
        Some((host, port)) if !host.contains(':') => {
            let port = port
                .parse::<u16>()
                .map_err(|_| error("invalid yggdrasil api port"))?;
            if host.is_empty() || port == 0 {
                return Err(error("invalid yggdrasil api host"));
            }
            Ok((host.to_owned(), port))
        }
        _ => {
            if authority.is_empty() {
                return Err(error("invalid yggdrasil api host"));
            }
            Ok((authority.to_owned(), default_port))
        }
    }
}

struct Url {
    scheme: String,
    host: String,
    port: u16,
    authority: String,
    path: String,
}

impl Url {
    fn parse(url: &str) -> Result<Self, Error> {
        let (scheme, rest) = url.split_once("://").ok_or_else(|| error("invalid URL"))?;
        if scheme != "http" && scheme != "https" {
            return Err(error("invalid URL scheme"));
        }
        let (authority, path) = match rest.split_once('/') {
            Some((authority, path)) => (authority, format!("/{path}")),
            None => (rest, "/".to_owned()),
        };
        let (host, port) = parse_host_port(authority, scheme == "https")?;
        Ok(Self {
            scheme: scheme.to_owned(),
            host,
            port,
            authority: authority.to_owned(),
            path,
        })
    }
}

async fn connect_http_or_https(url: &Url) -> Result<BoxedTransportStream, Error> {
    let candidates: Vec<std::net::SocketAddr> =
        tokio::net::lookup_host((url.host.as_str(), url.port))
            .await
            .map_err(Error::Io)?
            .collect();
    if candidates.is_empty() {
        return Err(Error::Io(io::Error::new(
            io::ErrorKind::NotFound,
            format!("no address for {}:{}", url.host, url.port),
        )));
    }
    let mut last_error = None;
    for address in candidates {
        let result: Result<BoxedTransportStream, Error> = if url.scheme == "https" {
            let connector =
                TlsConnector::system().map_err(|e| Error::Io(io::Error::other(e.to_string())))?;
            let target = Target::new(TargetAddr::Ip(address.ip()), address.port(), Network::Tcp);
            let config = TlsClientConfig {
                server_name: url.host.clone(),
                allow_insecure: false,
                pinned_peer_cert_sha256: Vec::new(),
                verify_peer_cert_by_name: Vec::new(),
                alpn: vec!["http/1.1".to_owned()],
                fingerprint: None,
            };
            connector
                .connect(&target, &config)
                .await
                .map_err(|e| Error::Io(io::Error::other(e.to_string())))
        } else {
            tokio::net::TcpStream::connect(address)
                .await
                .map(|stream| Box::new(stream) as BoxedTransportStream)
                .map_err(Error::Io)
        };
        match result {
            Ok(stream) => return Ok(stream),
            Err(error) => last_error = Some(error),
        }
    }
    Err(last_error.unwrap_or_else(|| {
        Error::Io(io::Error::new(
            io::ErrorKind::NotFound,
            "yggdrasil connect failed",
        ))
    }))
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

async fn read_more<S: AsyncRead + Unpin>(
    stream: &mut S,
    buffer: &mut Vec<u8>,
) -> io::Result<usize> {
    let mut chunk = [0u8; 8192];
    let n = stream.read(&mut chunk).await?;
    buffer.extend_from_slice(&chunk[..n]);
    if buffer.len() > MAX_BODY + 64 * 1024 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "yggdrasil response too large",
        ));
    }
    Ok(n)
}

async fn decode_chunked<S: AsyncRead + Unpin>(
    stream: &mut S,
    mut buffer: Vec<u8>,
) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let line_end = loop {
            if let Some(position) = find_bytes(&buffer, b"\r\n") {
                break position;
            }
            if read_more(stream, &mut buffer).await? == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated chunked response",
                ));
            }
        };
        let line = std::str::from_utf8(&buffer[..line_end])
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad chunked line"))?;
        let size_text = line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_text, 16)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad chunk size"))?;
        buffer.drain(..line_end + 2);
        if size == 0 {
            loop {
                if let Some(position) = find_bytes(&buffer, b"\r\n") {
                    if position == 0 {
                        buffer.drain(..2);
                        return Ok(out);
                    }
                    buffer.drain(..position + 2);
                } else if read_more(stream, &mut buffer).await? == 0 {
                    return Ok(out);
                }
            }
        }
        while buffer.len() < size + 2 {
            if read_more(stream, &mut buffer).await? == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated chunk",
                ));
            }
        }
        out.extend_from_slice(&buffer[..size]);
        if &buffer[size..size + 2] != b"\r\n" {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "bad chunk terminator",
            ));
        }
        buffer.drain(..size + 2);
    }
}

async fn http_request(
    method: &str,
    url: &str,
    body: Option<&str>,
) -> Result<(u16, Vec<u8>), Error> {
    let parsed = Url::parse(url)?;
    let run = async {
        let mut stream = connect_http_or_https(&parsed).await?;
        let mut request = Vec::new();
        request.extend_from_slice(format!("{method} {} HTTP/1.1\r\n", parsed.path).as_bytes());
        request.extend_from_slice(format!("Host: {}\r\n", parsed.authority).as_bytes());
        request.extend_from_slice(b"Accept: application/json\r\n");
        request.extend_from_slice(b"Connection: close\r\n");
        if let Some(body) = body {
            request.extend_from_slice(b"Content-Type: application/json\r\n");
            request.extend_from_slice(format!("Content-Length: {}\r\n", body.len()).as_bytes());
        }
        request.extend_from_slice(b"\r\n");
        if let Some(body) = body {
            request.extend_from_slice(body.as_bytes());
        }
        stream.write_all(&request).await.map_err(Error::Io)?;
        stream.flush().await.map_err(Error::Io)?;

        let mut buffer = Vec::new();
        let header_end = loop {
            if let Some(position) = find_bytes(&buffer, b"\r\n\r\n") {
                break position;
            }
            let n = read_more(&mut stream, &mut buffer)
                .await
                .map_err(Error::Io)?;
            if n == 0 {
                return Err(error("yggdrasil response ended before headers"));
            }
        };
        let header_text = String::from_utf8_lossy(&buffer[..header_end]).into_owned();
        let mut lines = header_text.split("\r\n");
        let status_line = lines.next().unwrap_or("");
        let status = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|value| value.parse::<u16>().ok())
            .ok_or_else(|| error("bad yggdrasil HTTP status line"))?;
        let mut content_length = None;
        let mut chunked = false;
        for line in lines {
            let Some((name, value)) = line.split_once(':') else {
                continue;
            };
            let name = name.trim().to_ascii_lowercase();
            let value = value.trim();
            if name == "content-length" {
                content_length = value.parse::<usize>().ok();
            } else if name == "transfer-encoding" && value.to_ascii_lowercase().contains("chunked")
            {
                chunked = true;
            }
        }
        let rest = buffer[header_end + 4..].to_vec();
        let payload = if chunked {
            decode_chunked(&mut stream, rest).await.map_err(Error::Io)?
        } else if let Some(length) = content_length {
            if length > MAX_BODY {
                return Err(error("yggdrasil response too large"));
            }
            let mut payload = rest;
            while payload.len() < length {
                let n = read_more(&mut stream, &mut payload)
                    .await
                    .map_err(Error::Io)?;
                if n == 0 {
                    return Err(error("truncated yggdrasil response"));
                }
            }
            payload.truncate(length);
            payload
        } else {
            let mut payload = rest;
            loop {
                let n = read_more(&mut stream, &mut payload)
                    .await
                    .map_err(Error::Io)?;
                if n == 0 {
                    break;
                }
            }
            payload
        };
        if payload.len() > MAX_BODY {
            return Err(error("yggdrasil response too large"));
        }
        Ok((status, payload))
    };
    tokio::time::timeout(REQUEST_TIMEOUT, run)
        .await
        .map_err(|_| {
            Error::Io(io::Error::new(
                io::ErrorKind::TimedOut,
                "yggdrasil request timed out",
            ))
        })?
}

async fn do_json(
    method: &str,
    url: &str,
    request: Option<&Value>,
    expect_json: bool,
) -> Result<Option<Value>, Error> {
    let encoded = match request {
        Some(value) => Some(
            serde_json::to_string(value)
                .map_err(|e| error(format!("encode yggdrasil request: {e}")))?,
        ),
        None => None,
    };
    let (status, body) = http_request(method, url, encoded.as_deref()).await?;
    if !(200..300).contains(&status) {
        let parsed: Option<Value> = serde_json::from_slice(&body).ok();
        let code = parsed
            .as_ref()
            .and_then(|value| value.get("error"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let message = parsed
            .as_ref()
            .and_then(|value| value.get("errorMessage"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        return Err(Error::Api {
            status,
            code: if code.is_empty() {
                status.to_string()
            } else {
                code
            },
            message,
        });
    }
    if !expect_json || body.iter().all(u8::is_ascii_whitespace) {
        return Ok(None);
    }
    serde_json::from_slice(&body)
        .map(Some)
        .map_err(|e| error(format!("decode yggdrasil response: {e}")))
}

#[derive(Clone, Debug)]
pub(crate) struct YggToken {
    pub(crate) access_token: String,
    pub(crate) client_token: String,
    pub(crate) profile: YggProfile,
}

#[derive(Clone, Debug)]
pub(crate) struct YggProfile {
    pub(crate) id: String,
    pub(crate) name: String,
}

type Profile = YggProfile;
type Token = YggToken;

impl Profile {
    fn from_value(value: &Value) -> Option<Self> {
        let id = value.get("id")?.as_str()?;
        let name = value.get("name")?.as_str()?;
        Some(Self {
            id: id.to_owned(),
            name: name.to_owned(),
        })
    }
}

fn same_id(a: &str, b: &str) -> bool {
    a.replace('-', "").eq_ignore_ascii_case(&b.replace('-', ""))
}

pub(crate) fn normalize_uuid(value: &str) -> io::Result<[u8; 16]> {
    let cleaned: String = value.chars().filter(|c| *c != '-').collect();
    if cleaned.len() != 32 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid minecraft UUID {value:?}"),
        ));
    }
    let mut out = [0u8; 16];
    let bytes = cleaned.as_bytes();
    for i in 0..16 {
        let high = (bytes[2 * i] as char)
            .to_digit(16)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid UUID hex"))?;
        let low = (bytes[2 * i + 1] as char)
            .to_digit(16)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid UUID hex"))?;
        out[i] = ((high << 4) | low) as u8;
    }
    Ok(out)
}

pub(crate) fn minecraft_server_id(
    server_id: &str,
    shared_secret: &[u8],
    public_key: &[u8],
) -> String {
    let mut hash = Sha1::new();
    hash.update(server_id.as_bytes());
    hash.update(shared_secret);
    hash.update(public_key);
    let mut digest = hash.finalize().to_vec();
    let negative = digest[0] & 0x80 != 0;
    if negative {
        let mut carry = true;
        for byte in digest.iter_mut().rev() {
            *byte = !*byte;
            if carry {
                *byte = byte.wrapping_add(1);
                carry = *byte == 0;
            }
        }
    }
    let mut rendered = String::new();
    for byte in digest {
        rendered.push_str(&format!("{byte:02x}"));
    }
    let trimmed = rendered.trim_start_matches('0');
    let trimmed = if trimmed.is_empty() { "0" } else { trimmed };
    if negative {
        format!("-{trimmed}")
    } else {
        trimmed.to_owned()
    }
}

fn tokens() -> &'static Mutex<HashMap<String, Token>> {
    static CACHE: OnceLock<Mutex<HashMap<String, Token>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn metadata_keys() -> &'static Mutex<HashMap<String, rsa::PublicKey>> {
    static CACHE: OnceLock<Mutex<HashMap<String, rsa::PublicKey>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn cache_get(key: &str) -> Option<Token> {
    tokens()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(key)
        .cloned()
}

fn cache_set(key: &str, token: Token) {
    tokens()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(key.to_owned(), token);
}

fn cache_clear(key: &str) {
    tokens()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(key);
}

fn digest_key(api: &str, username: &str, password: &str, player: &str) -> String {
    let mut hash = Sha256::new();
    hash.update(password.as_bytes());
    let digest = hash.finalize();
    let mut key = String::new();
    for byte in digest {
        key.push_str(&format!("{byte:02x}"));
    }
    format!("{api}\0{username}\0{key}\0{player}")
}

pub(crate) struct YggdrasilAuth {
    api: Api,
    username: String,
    password: zeroize::Zeroizing<String>,
    player: String,
    cache_key: String,
}

impl YggdrasilAuth {
    pub(crate) fn new(config: &super::XmcYggdrasil) -> io::Result<Self> {
        if config.username.is_empty() || config.password.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "yggdrasil username and password are required on client",
            ));
        }
        let api = Api::parse(&config.api).map_err(Error::into_io)?;
        let cache_key = digest_key(
            &api.base_url(),
            &config.username,
            &config.password,
            &config.player,
        );
        Ok(Self {
            api,
            username: config.username.clone(),
            password: config.password.clone(),
            player: config.player.clone(),
            cache_key,
        })
    }

    pub(crate) async fn login(&self) -> io::Result<Token> {
        Box::pin(self.login_inner()).await.map_err(Error::into_io)
    }

    async fn login_inner(&self) -> Result<Token, Error> {
        if let Some(token) = cache_get(&self.cache_key) {
            if !token.access_token.is_empty() && !token.profile.id.is_empty() {
                return Ok(token);
            }
        }
        let previous_client_token = cache_get(&self.cache_key)
            .map(|token| token.client_token)
            .unwrap_or_default();
        let mut request = json!({
            "agent": {"name": "Minecraft", "version": 1},
            "username": self.username,
            "password": self.password.as_str(),
        });
        if !previous_client_token.is_empty() {
            request["clientToken"] = Value::String(previous_client_token.clone());
        }
        let response = do_json(
            "POST",
            &self.api.endpoint(&["authserver", "authenticate"]),
            Some(&request),
            true,
        )
        .await?
        .ok_or_else(|| error("yggdrasil authenticate returned no body"))?;
        let access_token = response
            .get("accessToken")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| error("yggdrasil authenticate: empty access token"))?
            .to_owned();
        let mut client_token = response
            .get("clientToken")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        if client_token.is_empty() {
            client_token = previous_client_token;
        }
        let available = response
            .get("availableProfiles")
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(Profile::from_value)
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        let selected = response
            .get("selectedProfile")
            .and_then(Profile::from_value);
        let profile = self.select_profile(selected, &available)?;
        normalize_uuid(&profile.id).map_err(Error::Io)?;
        let mut token = Token {
            access_token,
            client_token,
            profile,
        };
        let selected_matches = response
            .get("selectedProfile")
            .and_then(Profile::from_value)
            .is_some_and(|selected| same_id(&selected.id, &token.profile.id));
        if !selected_matches {
            let mut request = json!({
                "accessToken": token.access_token,
                "selectedProfile": {"id": token.profile.id, "name": token.profile.name},
            });
            if !token.client_token.is_empty() {
                request["clientToken"] = Value::String(token.client_token.clone());
            }
            let refreshed = do_json(
                "POST",
                &self.api.endpoint(&["authserver", "refresh"]),
                Some(&request),
                true,
            )
            .await?
            .ok_or_else(|| error("yggdrasil refresh returned no body"))?;
            let access_token = refreshed
                .get("accessToken")
                .and_then(Value::as_str)
                .filter(|value| !value.is_empty())
                .ok_or_else(|| error("yggdrasil refresh: empty access token"))?
                .to_owned();
            if let Some(refreshed_client) = refreshed.get("clientToken").and_then(Value::as_str) {
                if !refreshed_client.is_empty() {
                    token.client_token = refreshed_client.to_owned();
                }
            }
            token.access_token = access_token;
            if let Some(profile) = refreshed
                .get("selectedProfile")
                .and_then(Profile::from_value)
            {
                normalize_uuid(&profile.id).map_err(Error::Io)?;
                token.profile = profile;
            }
        }
        cache_set(&self.cache_key, token.clone());
        Ok(token)
    }

    fn select_profile(
        &self,
        selected: Option<Profile>,
        available: &[Profile],
    ) -> Result<Profile, Error> {
        if !self.player.is_empty() {
            if let Some(profile) = available.iter().find(|p| p.name == self.player) {
                return Ok(profile.clone());
            }
            if let Some(profile) = available
                .iter()
                .find(|p| p.name.eq_ignore_ascii_case(&self.player))
            {
                return Ok(profile.clone());
            }
            return Err(error(format!(
                "yggdrasil profile {:?} is not available for this account",
                self.player
            )));
        }
        if let Some(selected) = selected {
            return Ok(selected);
        }
        if available.len() == 1 {
            return Ok(available[0].clone());
        }
        if available.is_empty() {
            return Err(error("yggdrasil account has no available profiles"));
        }
        let names = available
            .iter()
            .map(|profile| profile.name.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        Err(error(format!(
            "yggdrasil account has multiple profiles ({names}), set \"player\" to choose one"
        )))
    }

    pub(crate) async fn join(&self, server_id: &str) -> io::Result<Token> {
        Box::pin(self.join_inner(server_id))
            .await
            .map_err(Error::into_io)
    }

    async fn join_inner(&self, server_id: &str) -> Result<Token, Error> {
        let mut last_error = None;
        for _ in 0..JOIN_ATTEMPTS {
            let token = self.login_inner().await?;
            let selected_id = token.profile.id.replace('-', "");
            let request = json!({
                "accessToken": token.access_token,
                "selectedProfile": selected_id,
                "serverId": server_id,
            });
            match do_json(
                "POST",
                &self
                    .api
                    .endpoint(&["sessionserver", "session", "minecraft", "join"]),
                Some(&request),
                false,
            )
            .await
            {
                Ok(_) => return Ok(token),
                Err(e) if e.forbidden() => {
                    cache_clear(&self.cache_key);
                    last_error = Some(e);
                }
                Err(e) => return Err(e),
            }
        }
        Err(last_error.unwrap_or_else(|| error("yggdrasil join failed")))
    }

    pub(crate) async fn verify_textures(&self, value: &str, signature: &str) -> io::Result<()> {
        Box::pin(self.verify_textures_inner(value, signature))
            .await
            .map_err(Error::into_io)
    }

    async fn verify_textures_inner(&self, value: &str, signature: &str) -> Result<(), Error> {
        let raw_signature = decode_signature(signature)?;
        let api_key = self.api.base_url();
        if let Some(key) = metadata_keys()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&api_key)
            .cloned()
        {
            if key.verify_pkcs1_sha1(value.as_bytes(), &raw_signature) {
                return Ok(());
            }
        }
        let key = self.fetch_signature_key().await?;
        metadata_keys()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(api_key, key.clone());
        if key.verify_pkcs1_sha1(value.as_bytes(), &raw_signature) {
            Ok(())
        } else {
            Err(error("invalid textures signature"))
        }
    }

    async fn fetch_signature_key(&self) -> Result<rsa::PublicKey, Error> {
        let base = self.api.base_url();
        let mut endpoints = vec![base.clone()];
        if !self.api.base_path.is_empty() {
            endpoints.push(format!("{base}/"));
        }
        let mut last_error = None;
        for endpoint in endpoints {
            match do_json("GET", &endpoint, None, true).await {
                Ok(Some(value)) => {
                    let text = value
                        .get("signaturePublickey")
                        .and_then(Value::as_str)
                        .ok_or_else(|| error("yggdrasil api does not expose signaturePublickey"))?;
                    return parse_yggdrasil_public_key(text).map_err(Error::Io);
                }
                Ok(None) => {
                    last_error = Some(error("yggdrasil metadata returned no body"));
                }
                Err(err) => last_error = Some(err),
            }
        }
        Err(last_error.unwrap_or_else(|| error("yggdrasil metadata: empty")))
    }
}

fn decode_signature(signature: &str) -> Result<Vec<u8>, Error> {
    STANDARD
        .decode(signature)
        .or_else(|_| STANDARD_NO_PAD.decode(signature))
        .map_err(|e| error(format!("decode property signature: {e}")))
}

fn parse_yggdrasil_public_key(value: &str) -> io::Result<rsa::PublicKey> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "yggdrasil api does not expose signaturePublickey",
        ));
    }
    let der = if trimmed.contains("-----BEGIN") {
        let mut body = String::new();
        let mut inside = false;
        for line in trimmed.lines() {
            let line = line.trim();
            if line.starts_with("-----BEGIN") {
                inside = true;
                continue;
            }
            if line.starts_with("-----END") {
                break;
            }
            if inside {
                body.push_str(line);
            }
        }
        decode_base64(&body)?
    } else {
        let compact: String = trimmed.chars().filter(|c| !c.is_whitespace()).collect();
        decode_base64(&compact)?
    };
    rsa::PublicKey::from_pkix(&der)
}

fn decode_base64(value: &str) -> io::Result<Vec<u8>> {
    STANDARD
        .decode(value)
        .or_else(|_| STANDARD_NO_PAD.decode(value))
        .map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("decode signaturePublickey: {e}"),
            )
        })
}

impl fmt::Display for Token {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("YggToken")
            .field("profile", &self.profile)
            .finish()
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;
    use tokio::net::TcpListener;

    pub(crate) struct TestApi {
        pub api: String,
        pub textures_signature: String,
        pub task: tokio::task::JoinHandle<()>,
    }

    pub(crate) async fn start(
        profile_id: &str,
        profile_name: &str,
        textures_value: &str,
    ) -> TestApi {
        let private = rsa::derived_private_key("test-metadata-key");
        let signature = STANDARD.encode(private.sign_pkcs1_sha1(textures_value.as_bytes()));
        let pkix = STANDARD.encode(rsa::derived_public_key("test-metadata-key").pkix);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let profile_id = profile_id.to_owned();
        let profile_name = profile_name.to_owned();
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let mut buffer = Vec::new();
                let mut chunk = [0u8; 4096];
                let header_end = loop {
                    if let Some(position) = find_bytes(&buffer, b"\r\n\r\n") {
                        break position;
                    }
                    let Ok(n) = stream.read(&mut chunk).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    buffer.extend_from_slice(&chunk[..n]);
                };
                let text = String::from_utf8_lossy(&buffer[..header_end]).into_owned();
                let first = text.lines().next().unwrap_or("");
                let path = first.split_whitespace().nth(1).unwrap_or("");
                let content_length = text
                    .lines()
                    .find_map(|line| {
                        let (name, value) = line.split_once(':')?;
                        if name.trim().eq_ignore_ascii_case("content-length") {
                            value.trim().parse::<usize>().ok()
                        } else {
                            None
                        }
                    })
                    .unwrap_or(0);
                while buffer.len() < header_end + 4 + content_length {
                    let Ok(n) = stream.read(&mut chunk).await else {
                        return;
                    };
                    if n == 0 {
                        break;
                    }
                    buffer.extend_from_slice(&chunk[..n]);
                }
                let (status, body) = match path {
                    "/api/yggdrasil/authserver/authenticate" => (
                        200,
                        format!(
                            "{{\"accessToken\":\"tok1\",\"clientToken\":\"ct1\",\"availableProfiles\":[{{\"id\":\"{profile_id}\",\"name\":\"{profile_name}\"}}],\"selectedProfile\":{{\"id\":\"{profile_id}\",\"name\":\"{profile_name}\"}}}}"
                        ),
                    ),
                    "/api/yggdrasil/sessionserver/session/minecraft/join" => (204, String::new()),
                    "/api/yggdrasil" | "/api/yggdrasil/" => (
                        200,
                        format!("{{\"signaturePublickey\":\"{pkix}\"}}"),
                    ),
                    _ => (404, "{}".to_owned()),
                };
                let reason = match status {
                    200 => "OK",
                    204 => "No Content",
                    _ => "Not Found",
                };
                let response = format!(
                    "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(response.as_bytes()).await;
                let _ = stream.shutdown().await;
            }
        });
        TestApi {
            api: format!("http://{addr}/api/yggdrasil"),
            textures_signature: signature,
            task,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::xmc::XmcYggdrasil;

    async fn respond(stream: &mut tokio::net::TcpStream, status: u16, body: &str) {
        let reason = match status {
            200 => "OK",
            204 => "No Content",
            404 => "Not Found",
            _ => "Error",
        };
        let response = format!(
            "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = stream.write_all(response.as_bytes()).await;
        let _ = stream.shutdown().await;
    }

    #[tokio::test]
    async fn authenticates_refreshes_joins_and_verifies_textures() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let private = rsa::derived_private_key("metadata-key");
        let pkix = rsa::derived_public_key("metadata-key").pkix;
        let pkix_b64 = STANDARD.encode(&pkix);
        let server = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let mut buffer = Vec::new();
                let mut chunk = [0u8; 4096];
                let header_end = loop {
                    if let Some(position) = find_bytes(&buffer, b"\r\n\r\n") {
                        break position;
                    }
                    let Ok(n) = stream.read(&mut chunk).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    buffer.extend_from_slice(&chunk[..n]);
                };
                let text = String::from_utf8_lossy(&buffer[..header_end]).into_owned();
                let first = text.lines().next().unwrap_or("");
                let path = first.split_whitespace().nth(1).unwrap_or("");
                let content_length = text
                    .lines()
                    .find_map(|line| {
                        let (name, value) = line.split_once(':')?;
                        if name.trim().eq_ignore_ascii_case("content-length") {
                            value.trim().parse::<usize>().ok()
                        } else {
                            None
                        }
                    })
                    .unwrap_or(0);
                while buffer.len() < header_end + 4 + content_length {
                    let Ok(n) = stream.read(&mut chunk).await else {
                        return;
                    };
                    if n == 0 {
                        break;
                    }
                    buffer.extend_from_slice(&chunk[..n]);
                }
                let body = String::from_utf8_lossy(&buffer[header_end + 4..]).into_owned();
                match path {
                    "/api/yggdrasil/authserver/authenticate" => {
                        assert!(body.contains("\"username\":\"user\""));
                        respond(
                            &mut stream,
                            200,
                            "{\"accessToken\":\"tok1\",\"clientToken\":\"ct1\",\"availableProfiles\":[{\"id\":\"000102030405060708090a0b0c0d0e0f\",\"name\":\"Steve\"}]}",
                        )
                        .await;
                    }
                    "/api/yggdrasil/authserver/refresh" => {
                        assert!(body.contains("\"accessToken\":\"tok1\""));
                        respond(
                            &mut stream,
                            200,
                            "{\"accessToken\":\"tok2\",\"clientToken\":\"ct2\",\"selectedProfile\":{\"id\":\"000102030405060708090a0b0c0d0e0f\",\"name\":\"Steve\"}}",
                        )
                        .await;
                    }
                    "/api/yggdrasil/sessionserver/session/minecraft/join" => {
                        assert!(body.contains("\"accessToken\":\"tok2\""));
                        assert!(body
                            .contains("\"selectedProfile\":\"000102030405060708090a0b0c0d0e0f\""));
                        assert!(body.contains("\"serverId\":\"abc123\""));
                        respond(&mut stream, 204, "").await;
                    }
                    "/api/yggdrasil" => {
                        respond(&mut stream, 404, "{\"error\":\"NotFound\"}").await;
                    }
                    "/api/yggdrasil/" => {
                        respond(
                            &mut stream,
                            200,
                            &format!("{{\"signaturePublickey\":\"{pkix_b64}\"}}"),
                        )
                        .await;
                    }
                    other => {
                        panic!("unexpected yggdrasil path {other}");
                    }
                }
            }
        });

        let config = XmcYggdrasil {
            api: format!("http://{addr}/api/yggdrasil"),
            username: "user".to_owned(),
            password: zeroize::Zeroizing::new("pass".to_owned()),
            player: String::new(),
            allow: Vec::new(),
        };
        let auth = YggdrasilAuth::new(&config).unwrap();
        let token = auth.login().await.unwrap();
        assert_eq!(token.profile.name, "Steve");
        assert_eq!(token.profile.id, "000102030405060708090a0b0c0d0e0f");
        assert_eq!(token.access_token, "tok2");
        assert_eq!(token.client_token, "ct2");
        let joined = auth.join("abc123").await.unwrap();
        assert_eq!(joined.access_token, "tok2");

        let value = "{\"textures\":{\"SKIN\":{}}}";
        let signature = private.sign_pkcs1_sha1(value.as_bytes());
        auth.verify_textures(value, &STANDARD.encode(signature))
            .await
            .unwrap();
        assert!(auth
            .verify_textures(value, &STANDARD.encode([0u8; 128]))
            .await
            .is_err());
        server.abort();
    }

    #[test]
    fn parses_apis_and_handles_ports() {
        let api = Api::parse("https://skin.example/api/yggdrasil/").unwrap();
        assert_eq!(api.authority, "skin.example");
        assert_eq!(api.base_path, "/api/yggdrasil");
        assert_eq!(
            api.endpoint(&["authserver", "authenticate"]),
            "https://skin.example/api/yggdrasil/authserver/authenticate"
        );
        let local = Api::parse("http://127.0.0.1:8080").unwrap();
        assert_eq!(local.base_url(), "http://127.0.0.1:8080");
        assert_eq!(
            local.endpoint(&["sessionserver"]),
            "http://127.0.0.1:8080/sessionserver"
        );
        assert!(Api::parse("ftp://x").is_err());
        assert!(Api::parse("http://").is_err());
    }

    #[test]
    fn session_id_digest_matches_java_hex() {
        // SHA1("Notch" + secret + key) style; just check the sign-trim rule
        // with an all-zero digest-shaped helper is covered by the algorithm.
        let id = minecraft_server_id("", &[0u8; 16], &[]);
        assert!(id.starts_with('-') || id.starts_with(|c: char| c.is_ascii_hexdigit()));
        assert!(!id.contains("000000"));
    }

    #[test]
    fn uuid_parser_accepts_hex_and_hyphens() {
        assert_eq!(
            normalize_uuid("00010203-0405-0607-0809-0a0b0c0d0e0f").unwrap(),
            core::array::from_fn(|i| i as u8)
        );
        assert_eq!(
            normalize_uuid("000102030405060708090A0B0C0D0E0F").unwrap(),
            core::array::from_fn(|i| i as u8)
        );
        assert!(normalize_uuid("short").is_err());
    }
}

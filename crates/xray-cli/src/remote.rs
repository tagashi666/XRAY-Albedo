//! Xray confloader HTTP sources. Keep credentials and query strings out of diagnostics.
use std::{path::PathBuf, time::Duration};

use reqwest::{Client, StatusCode, Url};

use crate::CliError;

const LIMIT: usize = 16 * 1024 * 1024;

#[derive(Clone, PartialEq, Eq)]
pub struct Endpoint {
    url: Url,
    socket: Option<PathBuf>,
}

fn error(message: &str) -> CliError {
    CliError::Tool(format!("remote config: {message}"))
}

#[cfg(unix)]
fn is_socket(path: &str) -> bool {
    use std::os::unix::fs::FileTypeExt;
    std::fs::metadata(path).is_ok_and(|m| m.file_type().is_socket())
}

#[cfg(not(unix))]
fn is_socket(_: &str) -> bool {
    false
}

fn socket_path(path: &str) -> Result<PathBuf, CliError> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if let Some(name) = path.strip_prefix('@') {
        use std::{ffi::OsString, os::unix::ffi::OsStringExt};
        let padded = name.starts_with('@');
        let name = name.strip_prefix('@').unwrap_or(name);
        if name.is_empty() || name.len() > 107 {
            return Err(error("invalid abstract socket name"));
        }
        let mut bytes = vec![0];
        bytes.extend_from_slice(name.as_bytes());
        if padded {
            bytes.resize(108, 0);
        }
        return Ok(OsString::from_vec(bytes).into());
    }
    Ok(path.into())
}

impl Endpoint {
    pub fn parse(arg: &str) -> Result<Option<Self>, CliError> {
        let invalid = |_| error("invalid configuration URL");
        if arg.starts_with("https://") || arg.starts_with("http://") {
            return Ok(Some(Self {
                url: Url::parse(arg).map_err(invalid)?,
                socket: None,
            }));
        }
        let canonical;
        let raw = if let Some(raw) = arg.strip_prefix("http+unix://") {
            canonical = raw.replacen(".sock/", ".sock:/", 1);
            canonical.as_str()
        } else if arg.starts_with('@')
            || (arg.starts_with('/') && (arg.contains(":/") || is_socket(arg)))
        {
            arg
        } else {
            return Ok(None);
        };
        let (path, route) = raw.split_once(":/").unwrap_or((raw, ""));
        if !path.starts_with('/') && !path.starts_with('@') {
            return Err(error("expected absolute Unix socket path"));
        }
        let url = Url::parse(&format!("http://localhost/{route}")).map_err(invalid)?;
        Ok(Some(Self {
            url,
            socket: Some(socket_path(path)?),
        }))
    }

    pub async fn read(&self) -> Result<(String, String), CliError> {
        let body = self.bytes().await?;
        let raw = String::from_utf8(body).map_err(|_| error("response is not UTF-8"))?;
        // Use the original request path for format detection and the tail merge rule.
        Ok((self.url.path().to_owned(), raw))
    }

    pub async fn bytes(&self) -> Result<Vec<u8>, CliError> {
        let builder = Client::builder()
            .timeout(Duration::from_secs(30))
            .referer(false)
            .redirect(reqwest::redirect::Policy::limited(9));
        let builder = if let Some(socket) = &self.socket {
            #[cfg(unix)]
            {
                builder.no_proxy().unix_socket(socket.clone())
            }
            #[cfg(not(unix))]
            {
                let _ = socket;
                return Err(error("Unix sockets unavailable on this host"));
            }
        } else {
            builder
        };
        let client = builder
            .build()
            .map_err(|_| error("cannot initialize HTTP client"))?;
        let mut response = client
            .get(self.url.clone())
            .header("Connection", "close")
            .send()
            .await
            .map_err(|e| {
                error(if e.is_timeout() {
                    "request timed out"
                } else if e.is_redirect() {
                    "too many redirects"
                } else {
                    "HTTP request failed"
                })
            })?;
        if response.status() != StatusCode::OK {
            return Err(error(&format!(
                "unexpected HTTP status code: {}",
                response.status().as_u16()
            )));
        }
        let too_large = || error("response exceeds 16 MiB");
        if response.content_length().is_some_and(|n| n > LIMIT as u64) {
            return Err(too_large());
        }
        let mut body = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| error("failed to read response"))?
        {
            if chunk.len() > LIMIT - body.len() {
                return Err(too_large());
            }
            body.extend_from_slice(&chunk);
        }
        Ok(body)
    }
}

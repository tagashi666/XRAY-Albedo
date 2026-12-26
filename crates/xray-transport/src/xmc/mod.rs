//! The `xmc` finalmask of Xray-core v26.12.22: a TCP carrier dressed as a
//! Minecraft login. The client sends a handshake and a Login Start for one
//! of its profiles (or a Yggdrasil account), checks that the server's RSA key
//! is the one the password derives, and sends a shared secret and password
//! under it. Both sides then switch to AES-128-CFB8. Once the server confirms
//! the profile, startup padding travels as configuration-state custom payload
//! frames on the padding channel, and the proxied bytes travel in custom
//! payload frames on the data channel.
mod cfb8;
mod handshake;
mod padding;
mod proto;
mod protocol;
mod rsa;
mod stream;
#[cfg(test)]
mod testing;
mod yggdrasil;

use crate::BoxedTransportStream;
use rand::Rng;
pub use rsa::legacy_config_keys;
use std::{fmt, io, net::SocketAddr, time::Duration};
pub use stream::XmcStream;

/// A profile the client logs in as. The server must hold the same one, as
/// the session server signed it.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct XmcProfile {
    pub username: String,
    pub uuid: [u8; 16],
    pub textures_value: String,
    pub textures_signature: String,
}

/// One configured XMC startup padding turn.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct XmcPadding {
    pub length_min: usize,
    pub length_max: usize,
    pub client_sends: bool,
    pub delay_min: Duration,
    pub delay_max: Duration,
}

/// Third-party Yggdrasil authentication settings.
#[derive(Clone, PartialEq, Eq)]
pub struct XmcYggdrasil {
    pub api: String,
    pub username: String,
    pub password: zeroize::Zeroizing<String>,
    pub player: String,
    pub allow: Vec<XmcYggdrasilAllow>,
}

impl fmt::Debug for XmcYggdrasil {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("XmcYggdrasil")
            .field("api", &self.api)
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .field("player", &self.player)
            .field("allow", &self.allow)
            .finish()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct XmcYggdrasilAllow {
    pub uuid: [u8; 16],
    pub name: String,
}

const DEFAULT_DATA_CHANNEL: &str = "xmc:data";
const DEFAULT_PADDING_CHANNEL: &str = "xmc:pad";
const MAX_CHANNEL_ID_LENGTH: usize = 128;

/// The mask's settings, with the public key the password derives.
#[derive(Clone)]
pub struct XmcConfig {
    hostname: String,
    profiles: Vec<XmcProfile>,
    password: String,
    key: rsa::PublicKey,
    protocol_version: u32,
    no_padding: bool,
    data_channel: String,
    padding_channel: String,
    custom_schedule: Option<Vec<padding::Turn>>,
    yggdrasil: Option<XmcYggdrasil>,
}

impl fmt::Debug for XmcConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("XmcConfig")
            .field("hostname", &self.hostname)
            .field("profiles", &self.profiles)
            .field("password", &"<redacted>")
            .field("protocol_version", &self.protocol_version)
            .field("no_padding", &self.no_padding)
            .field("data_channel", &self.data_channel)
            .field("padding_channel", &self.padding_channel)
            .field("yggdrasil", &self.yggdrasil)
            .finish()
    }
}

impl XmcConfig {
    /// `XMC.Build`: profiles and a password are required, and the password
    /// derives the server's RSA key, which takes a moment.
    pub fn new(
        hostname: impl Into<String>,
        profiles: Vec<XmcProfile>,
        password: impl Into<String>,
    ) -> io::Result<Self> {
        let password = password.into();
        if profiles.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "minecraft profiles are required",
            ));
        }
        if password.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "empty password",
            ));
        }
        Ok(Self {
            key: rsa::derived_public_key(&password),
            hostname: hostname.into(),
            profiles,
            password,
            protocol_version: 0,
            no_padding: false,
            data_channel: DEFAULT_DATA_CHANNEL.to_owned(),
            padding_channel: DEFAULT_PADDING_CHANNEL.to_owned(),
            custom_schedule: None,
            yggdrasil: None,
        })
    }

    /// The parsed mask settings: the selected protocol row and whether
    /// startup padding is disabled. Zero leaves the version unset, so the
    /// dialer probes the peer and falls back to the newest row.
    pub fn with_options(
        hostname: impl Into<String>,
        profiles: Vec<XmcProfile>,
        password: impl Into<String>,
        protocol_version: u32,
        no_padding: bool,
    ) -> io::Result<Self> {
        let mut config = Self::new(hostname, profiles, password)?;
        config.protocol_version = protocol_version;
        config.no_padding = no_padding;
        Ok(config)
    }

    /// The complete parsed mask settings: channels, configured padding turns
    /// and Yggdrasil authentication. Bounds are checked here so a bad
    /// configuration fails before a connection is attempted.
    #[allow(clippy::too_many_arguments)]
    pub fn with_configured_options(
        hostname: impl Into<String>,
        profiles: Vec<XmcProfile>,
        password: impl Into<String>,
        protocol_version: u32,
        no_padding: bool,
        data_channel: &str,
        padding_channel: &str,
        paddings: Vec<XmcPadding>,
        yggdrasil: Option<XmcYggdrasil>,
    ) -> io::Result<Self> {
        let password = password.into();
        if yggdrasil.is_none() {
            if profiles.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "minecraft profiles are required",
                ));
            }
            if password.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "empty password",
                ));
            }
        } else if yggdrasil
            .as_ref()
            .is_some_and(|auth| auth.username.is_empty() || auth.password.is_empty())
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "yggdrasil username and password are required on client",
            ));
        }
        protocol::validate(protocol_version)?;
        let data_channel = if data_channel.is_empty() {
            DEFAULT_DATA_CHANNEL
        } else {
            data_channel
        };
        let padding_channel = if padding_channel.is_empty() {
            DEFAULT_PADDING_CHANNEL
        } else {
            padding_channel
        };
        validate_channel_id(data_channel).map_err(|message| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("data channel: {message}"),
            )
        })?;
        validate_channel_id(padding_channel).map_err(|message| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("padding channel: {message}"),
            )
        })?;
        if data_channel == padding_channel {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("data and padding channels must differ: {data_channel:?}"),
            ));
        }
        if no_padding && !paddings.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "padding is disabled and configured at the same time",
            ));
        }
        let custom_schedule = if paddings.is_empty() || no_padding {
            None
        } else {
            Some(padding::configured_schedule(&paddings)?)
        };
        if let Some(auth) = &yggdrasil {
            yggdrasil::YggdrasilAuth::new(auth)?;
        }
        Ok(Self {
            key: rsa::derived_public_key(&password),
            hostname: hostname.into(),
            profiles,
            password,
            protocol_version,
            no_padding,
            data_channel: data_channel.to_owned(),
            padding_channel: padding_channel.to_owned(),
            custom_schedule,
            yggdrasil,
        })
    }

    pub fn protocol_version(&self) -> u32 {
        self.protocol_version
    }

    pub fn hostname(&self) -> &str {
        &self.hostname
    }

    fn channels(&self) -> (&str, &str) {
        (&self.data_channel, &self.padding_channel)
    }
}

fn validate_channel_id(id: &str) -> Result<(), String> {
    if id.is_empty() {
        return Err("channel id is empty".to_owned());
    }
    if id.len() > MAX_CHANNEL_ID_LENGTH {
        return Err(format!(
            "channel id {id:?} is longer than {MAX_CHANNEL_ID_LENGTH} bytes"
        ));
    }
    let Some((namespace, path)) = id.split_once(':') else {
        return Err(format!("channel id {id:?} is not namespace:path"));
    };
    if path.contains(':') {
        return Err(format!("channel id {id:?} is not namespace:path"));
    }
    if namespace.is_empty()
        || namespace == ".."
        || !namespace
            .bytes()
            .all(|byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'.' | b'-'))
    {
        return Err(format!("channel id {id:?} has an invalid namespace"));
    }
    if namespace == "minecraft" {
        return Err(format!(
            "channel id {id:?} uses the vanilla \"minecraft\" namespace"
        ));
    }
    if path.is_empty()
        || !path
            .bytes()
            .all(|byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-' | b'.' | b'/'))
    {
        return Err(format!("channel id {id:?} has an invalid path"));
    }
    Ok(())
}

/// Xray's `handshakeTimeout`: the login's deadline.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(120);

/// The status probe used by the dialer when `protocolVersion` is unset.
pub(crate) async fn detect_protocol(
    remote: SocketAddr,
    hostname: &str,
    protector: Option<&dyn crate::SocketProtector>,
) -> io::Result<u32> {
    protocol::detect_protocol(remote, hostname, protector)
        .await
        .map(|version| version.number as u32)
}

/// Logs in over `inner`, a carrier whose remote end is `remote`, as one of
/// the profiles chosen at random, and returns the carrier for the proxied
/// bytes. With no configured protocol version this uses the newest row; the
/// dialer calls [`connect_with_protocol`] with a probed version instead.
pub async fn connect(
    inner: BoxedTransportStream,
    config: &XmcConfig,
    remote: SocketAddr,
) -> io::Result<XmcStream> {
    connect_with_protocol(inner, config, remote, None).await
}

pub(crate) async fn connect_with_protocol(
    inner: BoxedTransportStream,
    config: &XmcConfig,
    remote: SocketAddr,
    probed_protocol: Option<u32>,
) -> io::Result<XmcStream> {
    let version = protocol::resolve_configured(probed_protocol.unwrap_or(config.protocol_version))?;
    let yggdrasil_auth = match &config.yggdrasil {
        Some(auth) => Some(yggdrasil::YggdrasilAuth::new(auth)?),
        None => None,
    };
    let profile = if let Some(auth) = &yggdrasil_auth {
        let token = Box::pin(auth.login()).await?;
        let uuid = yggdrasil::normalize_uuid(&token.profile.id)?;
        XmcProfile {
            username: token.profile.name,
            uuid,
            textures_value: String::new(),
            textures_signature: String::new(),
        }
    } else {
        if config.profiles.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "minecraft profiles are required",
            ));
        }
        config.profiles[rand::thread_rng().gen_range(0..config.profiles.len())].clone()
    };
    let schedule = if config.no_padding {
        Vec::new()
    } else if let Some(schedule) = &config.custom_schedule {
        schedule.clone()
    } else {
        padding::client_schedule()
    };
    let (data_channel, padding_channel) = config.channels();
    let mut conn = proto::Conn::new(inner);
    let handshake = Box::pin(handshake::client(
        &mut conn,
        config,
        remote,
        &profile,
        version,
        &schedule,
        padding_channel,
        yggdrasil_auth.as_ref(),
    ));
    tokio::time::timeout(HANDSHAKE_TIMEOUT, handshake)
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "xmc login timed out"))??;
    XmcStream::new_configured(conn, data_channel, padding_channel)
}

/// A server's bytes as the client reads them: the login's packets before
/// the ciphers, then, under a known key, the stream of custom payloads and
/// keep-alives after it. The first byte picks the read sizes.
#[cfg(feature = "fuzzing")]
pub(crate) async fn fuzz_server(data: &[u8]) {
    use tokio::io::AsyncReadExt;

    const SECRET: [u8; 16] = [0x42; 16];
    let (sizes, data) = crate::fuzzing::read_sizes(data);
    let mut login = proto::Conn::new(crate::fuzzing::Peer::new(data.to_vec(), sizes));
    handshake::fuzz_server_packets(&mut login).await;

    // What the server sends after the login, encrypted as it encrypts.
    let mut wire = data.to_vec();
    cfb8::Cfb8::new(&SECRET, false).apply(&mut wire);
    let carrier: BoxedTransportStream = Box::new(crate::fuzzing::Peer::new(wire, sizes));
    let mut conn = proto::Conn::new(carrier);
    conn.read_cipher = Some(cfb8::Cfb8::new(&SECRET, true));
    conn.write_cipher = Some(cfb8::Cfb8::new(&SECRET, false));
    let Ok(mut stream) = XmcStream::new(conn) else {
        return;
    };
    let mut plain = Vec::new();
    let _ = stream.read_to_end(&mut plain).await;
}

#[cfg(test)]
mod tests {
    use super::yggdrasil::YggdrasilAuth;
    use super::*;

    fn profile() -> XmcProfile {
        XmcProfile {
            username: "Steve".to_owned(),
            uuid: [1u8; 16],
            textures_value: "value".to_owned(),
            textures_signature: "signature".to_owned(),
        }
    }

    fn configured(
        protocol_version: u32,
        no_padding: bool,
        data_channel: &str,
        padding_channel: &str,
        paddings: Vec<XmcPadding>,
    ) -> io::Result<XmcConfig> {
        XmcConfig::with_configured_options(
            "mc.example.com",
            vec![profile()],
            "pw",
            protocol_version,
            no_padding,
            data_channel,
            padding_channel,
            paddings,
            None,
        )
    }

    #[test]
    fn channels_are_validated_as_minecraft_resource_locations() {
        let config = configured(777, true, "custom:data", "custom:pad", Vec::new()).unwrap();
        assert_eq!(config.channels(), ("custom:data", "custom:pad"));
        let defaults = configured(0, false, "", "", Vec::new()).unwrap();
        assert_eq!(defaults.channels(), ("xmc:data", "xmc:pad"));
        for (data, padding) in [
            ("same:channel", "same:channel"),
            ("minecraft:data", "xmc:pad"),
            ("Upper:data", "xmc:pad"),
            ("xmc:data", "bad"),
            ("xmc:data", &"xmc:pad".repeat(30)),
        ] {
            assert!(
                configured(777, true, data, padding, Vec::new()).is_err(),
                "{data} {padding}"
            );
        }
    }

    #[test]
    fn configured_padding_and_protocol_are_checked() {
        let padding = XmcPadding {
            length_min: 1,
            length_max: 16,
            client_sends: true,
            delay_min: Duration::ZERO,
            delay_max: Duration::from_millis(1),
        };
        assert!(configured(777, false, "", "", vec![padding.clone()]).is_ok());
        assert!(configured(1, false, "", "", Vec::new()).is_err());
        assert!(configured(775, false, "", "", Vec::new()).is_ok());
        assert!(configured(0, false, "", "", Vec::new()).is_ok());
        assert!(configured(777, true, "", "", vec![padding]).is_err());
    }

    #[test]
    fn yggdrasil_configuration_is_validated() {
        let base = XmcYggdrasil {
            api: "http://127.0.0.1:8080/api/yggdrasil".to_owned(),
            username: "user".to_owned(),
            password: zeroize::Zeroizing::new("pass".to_owned()),
            player: String::new(),
            allow: Vec::new(),
        };
        let config = XmcConfig::with_configured_options(
            "mc.example.com",
            Vec::new(),
            "",
            777,
            true,
            "",
            "",
            Vec::new(),
            Some(base.clone()),
        )
        .unwrap();
        assert!(config.yggdrasil.is_some());
        let mut bad = base.clone();
        bad.api = "ftp://x.example".to_owned();
        assert!(YggdrasilAuth::new(&bad).is_err());
        let mut bad = base;
        bad.username.clear();
        assert!(YggdrasilAuth::new(&bad).is_err());
    }
}

//! The client's login, as Xray-core v26.12.22's `clientConn.handshake` runs it.
use super::{
    cfb8::Cfb8,
    padding::{self, Turn},
    proto::{bytes, invalid, string, varint, Conn, Fields},
    protocol::{self, ProtocolVersion},
    rsa,
    yggdrasil::{self, YggdrasilAuth},
    XmcConfig, XmcProfile,
};
use rand::RngCore;
use std::{io, net::SocketAddr};
use tokio::io::{AsyncRead, AsyncWrite};

/// The handshake's next state: login.
const LOGIN: i32 = 2;

const CLIENTBOUND_LOGIN_DISCONNECT: i32 = 0x00;
const CLIENTBOUND_HELLO: i32 = 0x01;
const CLIENTBOUND_LOGIN_FINISHED: i32 = 0x02;
const CLIENTBOUND_LOGIN_COMPRESSION: i32 = 0x03;
const CLIENTBOUND_CUSTOM_QUERY: i32 = 0x04;
const CLIENTBOUND_COOKIE_REQUEST: i32 = 0x05;

const SERVERBOUND_LOGIN_START: i32 = 0x00;
const SERVERBOUND_KEY: i32 = 0x01;
const SERVERBOUND_CUSTOM_QUERY_ANSWER: i32 = 0x02;
const SERVERBOUND_LOGIN_ACKNOWLEDGED: i32 = 0x03;
const SERVERBOUND_COOKIE_RESPONSE: i32 = 0x04;

const MAX_LOGIN_PROPERTIES: i32 = 16;

/// The handshake packet's address: the configured host name, or the host the
/// carrier reports as its remote end, as Go prints it.
fn server_address(config: &XmcConfig, remote: SocketAddr) -> String {
    if config.hostname.is_empty() {
        remote.ip().to_canonical().to_string()
    } else {
        config.hostname.clone()
    }
}

/// Logs in as `profile` and runs `schedule`, leaving the ciphers on.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn client<S: AsyncRead + AsyncWrite + Unpin>(
    conn: &mut Conn<S>,
    config: &XmcConfig,
    remote: SocketAddr,
    profile: &XmcProfile,
    version: ProtocolVersion,
    schedule: &[Turn],
    padding_channel: &str,
    yggdrasil: Option<&YggdrasilAuth>,
) -> io::Result<()> {
    let mut expected_username = profile.username.clone();
    let mut expected_uuid = profile.uuid;
    let mut handshake = Vec::new();
    varint(&mut handshake, version.number);
    string(&mut handshake, &server_address(config, remote));
    handshake.extend_from_slice(&remote.port().to_be_bytes());
    varint(&mut handshake, LOGIN);
    conn.write_packet(0x00, &handshake).await?;

    let mut login_start = Vec::new();
    string(&mut login_start, &profile.username);
    login_start.extend_from_slice(&profile.uuid);
    conn.write_packet(SERVERBOUND_LOGIN_START, &login_start)
        .await?;

    let mut handled_encryption = false;
    loop {
        let (id, packet) = conn.read_packet().await?;
        match id {
            CLIENTBOUND_HELLO => {
                if handled_encryption {
                    return Err(invalid("duplicate encryption request"));
                }
                handled_encryption = true;
                if let Some((username, uuid)) =
                    Box::pin(handle_encryption_request(conn, config, &packet, yggdrasil)).await?
                {
                    expected_username = username;
                    expected_uuid = uuid;
                }
            }
            CLIENTBOUND_LOGIN_COMPRESSION => {
                let threshold = Fields(&packet).varint()?;
                if threshold >= 0 {
                    conn.set_compression(true);
                }
            }
            CLIENTBOUND_CUSTOM_QUERY => {
                let transaction_id = Fields(&packet).varint()?;
                let mut answer = Vec::new();
                varint(&mut answer, transaction_id);
                answer.push(0); // null payload
                conn.write_packet(SERVERBOUND_CUSTOM_QUERY_ANSWER, &answer)
                    .await?;
            }
            CLIENTBOUND_COOKIE_REQUEST => {
                let key = Fields(&packet).string()?.to_vec();
                let mut answer = Vec::new();
                bytes(&mut answer, &key);
                answer.push(0); // no cookie
                conn.write_packet(SERVERBOUND_COOKIE_RESPONSE, &answer)
                    .await?;
            }
            CLIENTBOUND_LOGIN_DISCONNECT => {
                let message = match Fields(&packet).string() {
                    Ok(reason) => {
                        let reason = String::from_utf8_lossy(reason);
                        if reason.contains("multiplayer.disconnect.incompatible")
                            || reason.contains("multiplayer.disconnect.outdated_client")
                        {
                            protocol::forget_probed_versions();
                        }
                        format!("authentication rejected: {reason}")
                    }
                    Err(_) => "authentication rejected".to_owned(),
                };
                return Err(io::Error::new(io::ErrorKind::PermissionDenied, message));
            }
            CLIENTBOUND_LOGIN_FINISHED => {
                if !handled_encryption {
                    return Err(invalid(
                        "server finished the login without an encryption request: offline-mode servers are not supported",
                    ));
                }
                let received = read_login_finished(&packet, version.login_finished_session_id)?;
                if let Some(auth) = yggdrasil {
                    if received.username != expected_username.as_bytes()
                        || received.uuid != expected_uuid
                    {
                        return Err(invalid("login profile mismatch"));
                    }
                    let textures = textures(&received)
                        .ok_or_else(|| invalid("login success has no textures property"))?;
                    if !textures.signed || textures.signature.is_empty() {
                        return Err(invalid("textures property is not signed"));
                    }
                    Box::pin(auth.verify_textures(
                        &String::from_utf8_lossy(&textures.value),
                        &String::from_utf8_lossy(&textures.signature),
                    ))
                    .await?;
                } else if !same_login_profile(&received, profile) {
                    return Err(invalid("login profile mismatch"));
                }
                let acknowledged = conn
                    .write_packet(SERVERBOUND_LOGIN_ACKNOWLEDGED, &[])
                    .await?;
                return Box::pin(padding::run(
                    conn,
                    schedule,
                    true,
                    acknowledged,
                    padding_channel,
                    super::stream::SERVERBOUND_CUSTOM_PAYLOAD_ID,
                ))
                .await;
            }
            _ => {
                return Err(invalid(format!("unexpected login packet: 0x{id:02x}")));
            }
        }
    }
}

async fn handle_encryption_request<S: AsyncRead + AsyncWrite + Unpin>(
    conn: &mut Conn<S>,
    config: &XmcConfig,
    request: &[u8],
    yggdrasil: Option<&YggdrasilAuth>,
) -> io::Result<Option<(String, [u8; 16])>> {
    let mut fields = Fields(request);
    let server_id = fields.string()?.to_vec();
    let public_key = fields.bytes()?;
    let verify_token = fields.bytes()?;
    let should_authenticate = fields.boolean()?;
    if let Some(auth) = yggdrasil {
        if !should_authenticate {
            return Err(invalid(
                "server asked the client not to authenticate: offline-mode servers are not supported",
            ));
        }
        let key = rsa::PublicKey::from_pkix(public_key)?;
        if key.bit_len() < 1024 {
            return Err(invalid(format!(
                "server public key is too short: {} bits",
                key.bit_len()
            )));
        }
        let mut secret = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut secret);
        let encrypted_secret = key.encrypt(&secret)?;
        let encrypted_token = key.encrypt(verify_token)?;
        let mut response = Vec::new();
        bytes(&mut response, &encrypted_secret);
        bytes(&mut response, &encrypted_token);
        conn.write_packet(SERVERBOUND_KEY, &response).await?;
        conn.read_cipher = Some(Cfb8::new(&secret, true));
        conn.write_cipher = Some(Cfb8::new(&secret, false));
        let server_id = String::from_utf8_lossy(&server_id);
        let session_hash = yggdrasil::minecraft_server_id(&server_id, &secret, public_key);
        let token = auth.join(&session_hash).await?;
        let uuid = yggdrasil::normalize_uuid(&token.profile.id)?;
        return Ok(Some((token.profile.name, uuid)));
    }

    if public_key != config.key.pkix.as_slice() {
        return Err(invalid("server public key mismatch"));
    }

    let mut secret = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut secret);
    let encrypted_secret = config.key.encrypt(&secret)?;
    // The password rides after the verify token.
    let encrypted_token = config
        .key
        .encrypt(&[verify_token, config.password.as_bytes()].concat())?;
    let mut response = Vec::new();
    bytes(&mut response, &encrypted_secret);
    bytes(&mut response, &encrypted_token);
    conn.write_packet(SERVERBOUND_KEY, &response).await?;

    conn.read_cipher = Some(Cfb8::new(&secret, true));
    conn.write_cipher = Some(Cfb8::new(&secret, false));
    Ok(None)
}

#[derive(Debug, PartialEq, Eq)]
struct Property {
    name: Vec<u8>,
    value: Vec<u8>,
    signed: bool,
    signature: Vec<u8>,
}

#[derive(Debug, PartialEq, Eq)]
struct FinishedProfile {
    uuid: [u8; 16],
    username: Vec<u8>,
    properties: Vec<Property>,
}

fn read_login_finished(data: &[u8], session_id: bool) -> io::Result<FinishedProfile> {
    let mut fields = Fields(data);
    let uuid = fields.uuid()?;
    let username = fields.string()?.to_vec();
    let count = fields.varint()?;
    if !(0..=MAX_LOGIN_PROPERTIES).contains(&count) {
        return Err(invalid(format!("read property count: bad value: {count}")));
    }
    let mut properties = Vec::with_capacity(count as usize);
    for _ in 0..count {
        let name = fields.string()?.to_vec();
        let value = fields.string()?.to_vec();
        let signed = fields.boolean()?;
        let signature = if signed {
            fields.string()?.to_vec()
        } else {
            Vec::new()
        };
        properties.push(Property {
            name,
            value,
            signed,
            signature,
        });
    }
    if session_id {
        let _session_id = fields.uuid()?;
    }
    Ok(FinishedProfile {
        uuid,
        username,
        properties,
    })
}

fn textures(profile: &FinishedProfile) -> Option<&Property> {
    profile
        .properties
        .iter()
        .find(|property| property.name == b"textures")
}

fn same_profile_identity(received: &FinishedProfile, configured: &XmcProfile) -> bool {
    received.uuid == configured.uuid && received.username == configured.username.as_bytes()
}

fn same_login_profile(received: &FinishedProfile, configured: &XmcProfile) -> bool {
    if !same_profile_identity(received, configured) {
        return false;
    }
    let Some(textures) = textures(received) else {
        return false;
    };
    textures.value == configured.textures_value.as_bytes()
        && textures.signature == configured.textures_signature.as_bytes()
}

/// `readLoginSuccess`, compared with the profile the client logged in as.
#[allow(dead_code)]
fn confirms(data: &[u8], profile: &XmcProfile) -> io::Result<bool> {
    let received = read_login_finished(data, false)?;
    Ok(same_login_profile(&received, profile))
}

/// The server's packets before the ciphers turn on, each read as the
/// login reads it: the Encryption Request's fields, then Login Finished.
#[cfg(feature = "fuzzing")]
pub(super) async fn fuzz_server_packets<S: AsyncRead + AsyncWrite + Unpin>(conn: &mut Conn<S>) {
    let profile = XmcProfile {
        username: "Steve".to_owned(),
        uuid: [0x11; 16],
        textures_value: "e30=".to_owned(),
        textures_signature: "c2ln".to_owned(),
    };
    while let Ok((_, data)) = conn.read_packet().await {
        let mut fields = Fields(&data);
        let _ = (
            fields.string(),
            fields.bytes(),
            fields.bytes(),
            fields.boolean(),
        );
        let _ = confirms(&data, &profile);
    }
}

#[cfg(test)]
mod tests;

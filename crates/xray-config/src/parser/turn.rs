//! The `turn` UDP mask, as Xray-core v26.12.22's `Turn.Build` and
//! `turn.ParseServer` read it.
use super::*;
use crate::{go_lowercase, TurnMask, TurnServer};
use std::net::IpAddr;

impl Parser<'_> {
    /// The `turn` entry of `finalmask.udp`. The stream checks its carrier
    /// and the masks it cannot run with.
    pub(super) fn parse_udp_turn(
        &mut self,
        stream: Option<&Value>,
        index: usize,
    ) -> Option<TurnMask> {
        let masks = stream?.pointer("/finalmask/udp")?.as_array()?;
        let i = masks.iter().position(|mask| {
            mask.get("type")
                .and_then(Value::as_str)
                .is_some_and(|kind| go_lowercase(kind) == "turn")
        })?;
        let path = format!("$.outbounds[{index}].streamSettings.finalmask.udp[{i}]");
        // Turn has HandleDial: after Xray reverses the list it must be at
        // index 0, so in JSON it must be the last mask, even before filters.
        if i + 1 != masks.len() {
            self.error(
                &path,
                "turn must be the last UDP mask: Xray-core fails every dial with it anywhere else",
            );
        }
        let settings_path = format!("{path}.settings");
        // Absent or null settings decode as an empty Turn, whose Build fails
        // for empty servers.
        let empty = Value::Object(Default::default());
        let settings = match masks[i].get("settings") {
            None | Some(Value::Null) => &empty,
            Some(settings) if settings.is_object() => settings,
            Some(_) => {
                self.error(&settings_path, "turn settings must be an object or null");
                return None;
            }
        };
        self.reject_unknown_fields(settings, &settings_path, &surface::TURN_MASK);
        let servers_path = format!("{settings_path}.servers");
        let entries = match settings.get("servers") {
            None | Some(Value::Null) => {
                self.error(&servers_path, "\"servers\" cannot be empty");
                return None;
            }
            Some(Value::Array(entries)) => entries,
            Some(_) => {
                self.error(&servers_path, "turn servers must be an array or null");
                return None;
            }
        };
        if entries.is_empty() {
            self.error(&servers_path, "\"servers\" cannot be empty");
            return None;
        }
        let timeout = self.go_int64_at(settings, "timeout", format!("{settings_path}.timeout"));
        let lifetime = self.go_int64_at(settings, "lifetime", format!("{settings_path}.lifetime"));
        let idle = self.go_int64_at(settings, "idle", format!("{settings_path}.idle"));
        let no_channel_bind = self.go_bool_at(
            settings,
            "noChannelBind",
            format!("{settings_path}.noChannelBind"),
        );
        let mut valid = true;
        let mut servers = Vec::with_capacity(entries.len());
        for (j, entry) in entries.iter().enumerate() {
            let entry_path = format!("{servers_path}[{j}]");
            if entry.is_null() {
                self.error(&entry_path, "empty entry in \"servers\"");
                valid = false;
                continue;
            }
            if !entry.is_object() {
                self.error(&entry_path, "a turn server must be an object");
                valid = false;
                continue;
            }
            self.reject_unknown_fields(entry, &entry_path, &surface::TURN_SERVER);
            let raw_server =
                self.nullable_string_at(entry, "server", format!("{entry_path}.server"));
            let username =
                self.nullable_string_at(entry, "username", format!("{entry_path}.username"));
            let password =
                self.nullable_string_at(entry, "password", format!("{entry_path}.password"));
            let (Some(raw_server), Some(username), Some(password)) =
                (raw_server, username, password)
            else {
                valid = false;
                continue;
            };
            let server = match parse_turn_server(raw_server) {
                Ok(server) => server,
                Err(message) => {
                    self.error(
                        format!("{entry_path}.server"),
                        format!("invalid \"servers\" entry: {raw_server}: {message}"),
                    );
                    valid = false;
                    continue;
                }
            };
            if username.is_empty() || password.is_empty() {
                self.error(
                    &entry_path,
                    format!("\"username\" and \"password\" are required for {raw_server}"),
                );
                valid = false;
                continue;
            }
            servers.push(TurnServer {
                server,
                username: username.to_owned(),
                password: zeroize::Zeroizing::new(password.to_owned()),
            });
        }
        let (Some(timeout_ms), Some(lifetime_secs), Some(idle_secs), Some(no_channel_bind)) =
            (timeout, lifetime, idle, no_channel_bind)
        else {
            return None;
        };
        let mask = TurnMask {
            servers,
            timeout_ms,
            lifetime_secs,
            idle_secs,
            no_channel_bind,
        };
        (valid && !mask.servers.is_empty()).then_some(mask)
    }
}

/// Xray-core's `turn.ParseServer`, with the same acceptance and errors.
pub(super) fn parse_turn_server(server: &str) -> Result<String, String> {
    let mut value = server.trim();
    if value.is_empty() {
        return Err("empty server".to_owned());
    }
    let low = value.to_ascii_lowercase();
    if low.starts_with("turns:") {
        return Err("TURN over TLS is not supported".to_owned());
    }
    if low.starts_with("stun:") || low.starts_with("stuns:") {
        return Err("a STUN server cannot allocate a relay".to_owned());
    }
    if low.starts_with("turn://") {
        value = &value["turn://".len()..];
    } else if low.starts_with("turn:") {
        value = &value["turn:".len()..];
    } else if low.contains("://") {
        return Err("unsupported scheme".to_owned());
    }
    if let Some(query_start) = value.find('?') {
        for pair in value[query_start + 1..].split('&') {
            if let Some((key, val)) = pair.split_once('=') {
                if key == "transport" && !val.eq_ignore_ascii_case("udp") {
                    return Err("only \"transport=udp\" is supported".to_owned());
                }
            }
        }
        value = &value[..query_start];
    }
    if value.contains('/') || value.contains('@') {
        return Err("unexpected server address".to_owned());
    }
    let (host, port) = match go_split_host_port(value) {
        Ok((host, port)) => (host, port),
        Err(_) => (value, "3478"),
    };
    let host = host.strip_suffix(']').unwrap_or(host);
    let host = host.strip_prefix('[').unwrap_or(host);
    if host.is_empty() {
        return Err("empty server host".to_owned());
    }
    if host.parse::<IpAddr>().is_err() && host.contains(':') {
        return Err(format!("invalid server address: {host}"));
    }
    let port_number = parse_go_port(port)
        .filter(|port| (1..=65_535).contains(port))
        .ok_or_else(|| format!("invalid server port: {port}"))?;
    Ok(if host.contains(':') {
        format!("[{host}]:{port_number}")
    } else {
        format!("{host}:{port_number}")
    })
}

/// Go's `strconv.Atoi` for a port string: optional sign, ASCII digits only.
fn parse_go_port(text: &str) -> Option<i64> {
    if text.is_empty() {
        return None;
    }
    let (sign, digits) = match text.as_bytes()[0] {
        b'+' => (1i64, &text[1..]),
        b'-' => (-1i64, &text[1..]),
        _ => (1, text),
    };
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    digits.parse::<i64>().ok().map(|value| sign * value)
}

#[cfg(test)]
mod tests {
    use super::parse_turn_server;

    #[test]
    fn parse_server_matches_xray_vectors() {
        for (input, output) in [
            ("turn.example.com", "turn.example.com:3478"),
            ("turn.example.com:3479", "turn.example.com:3479"),
            ("turn:turn.example.com:3478", "turn.example.com:3478"),
            ("turn://turn.example.com", "turn.example.com:3478"),
            ("turn:192.0.2.1:3478?transport=udp", "192.0.2.1:3478"),
            ("[::1]:3478", "[::1]:3478"),
            ("2001:db8::1", "[2001:db8::1]:3478"),
            (" turn.example.com:3478 ", "turn.example.com:3478"),
        ] {
            assert_eq!(parse_turn_server(input).as_deref(), Ok(output), "{input}");
        }
        for input in [
            "",
            "turn:",
            "turns:example.com:5349",
            "stun:example.com:3478",
            "turn:example.com:3478?transport=tcp",
            "http://example.com:3478",
            "turn:user:pass@example.com:3478",
            "example.com:0",
            "example.com:70000",
        ] {
            assert!(parse_turn_server(input).is_err(), "{input}");
        }
    }
}

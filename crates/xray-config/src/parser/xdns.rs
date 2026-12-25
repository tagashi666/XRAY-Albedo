//! The `xdns` UDP mask, as Xray-core v26.10.31's `XDNS.Build` reads it.
use super::go_url;
use super::*;
use crate::{go_lowercase, XdnsDomain, XdnsMask, XdnsProtocol, XdnsResolver};

impl Parser<'_> {
    /// The `xdns` entry of `finalmask.udp`. The stream checks its carrier
    /// and the masks it cannot run with.
    pub(super) fn parse_udp_xdns(
        &mut self,
        stream: Option<&Value>,
        index: usize,
    ) -> Option<XdnsMask> {
        let masks = stream?.pointer("/finalmask/udp")?.as_array()?;
        let i = masks.iter().position(|mask| {
            mask.get("type")
                .and_then(Value::as_str)
                .is_some_and(|kind| go_lowercase(kind) == "xdns")
        })?;
        let path = format!("$.outbounds[{index}].streamSettings.finalmask.udp[{i}]");
        // The client opens its own resolver sockets and never uses the one
        // under it, so Xray-core dials the masks listed after it for
        // nothing. A filter there wraps nothing anyway.
        if masks[i + 1..].iter().any(|mask| !filter::is_filter(mask)) {
            self.error(
                &path,
                "xdns must be the last UDP mask: Xray-core dials the masks listed after it and never uses them",
            );
        }
        let path = format!("{path}.settings");
        let Some(settings) = masks[i].get("settings").filter(|s| s.is_object()) else {
            self.error(path, "xdns settings must be an object");
            return None;
        };
        self.reject_unknown_fields(settings, &path, &surface::XDNS_MASK);
        let domains = self.xdns_domains(settings, &path);
        let resolvers = self.xdns_resolvers(settings, &path);
        let extra_poll = self.go_int32_at(settings, "extraPoll", format!("{path}.extraPoll"));
        let extra_poll = match extra_poll {
            Some(value @ 0..=3) => Some(value as u8),
            Some(_) => {
                self.error(format!("{path}.extraPoll"), "extraPoll must be 0 to 3");
                None
            }
            None => None,
        };
        let (domains, resolvers, extra_poll) = (domains?, resolvers?, extra_poll?);
        // Xray-core builds these empty and fails every dial.
        if domains.is_empty() {
            self.error(format!("{path}.domains"), "xdns needs a domain name");
            return None;
        }
        if resolvers.is_empty() {
            self.error(format!("{path}.resolvers"), "xdns needs a resolver address");
            return None;
        }
        Some(XdnsMask {
            domains,
            resolvers,
            extra_poll,
        })
    }

    /// `domains`: one entry per name, each name read as `NewDomain` reads
    /// it.
    fn xdns_domains(&mut self, settings: &Value, path: &str) -> Option<Vec<XdnsDomain>> {
        let entries = match settings.get("domains") {
            None | Some(Value::Null) => return Some(Vec::new()),
            Some(Value::Array(entries)) => entries,
            Some(_) => {
                self.error(format!("{path}.domains"), "xdns domains must be an array");
                return None;
            }
        };
        let mut domains = Vec::new();
        let mut valid = true;
        for (i, entry) in entries.iter().enumerate() {
            let path = format!("{path}.domains[{i}]");
            if !entry.is_object() {
                self.error(path, "an xdns domain must be an object");
                valid = false;
                continue;
            }
            self.reject_unknown_fields(entry, &path, &surface::XDNS_DOMAIN);
            let names = self.go_string_list_at(entry, "names", format!("{path}.names"));
            let len_limit = self.go_int32_at(entry, "lenLimit", format!("{path}.lenLimit"));
            let label_limit = self.go_int32_at(entry, "labelLimit", format!("{path}.labelLimit"));
            let types = self.xdns_types(entry, &format!("{path}.types"));
            let edns0 = self.go_int32_at(entry, "edns0", format!("{path}.edns0"));
            let alphabet = self.nullable_string_at(entry, "alphabet", format!("{path}.alphabet"));
            let (
                Some(names),
                Some(len_limit),
                Some(label_limit),
                Some(types),
                Some(edns0),
                Some(alphabet),
            ) = (names, len_limit, label_limit, types, edns0, alphabet)
            else {
                valid = false;
                continue;
            };
            let alphabet = alphabet.to_ascii_lowercase();
            if !alphabet.is_empty() {
                let bytes = alphabet.as_bytes();
                let valid_alphabet = bytes.len() == 32
                    && bytes
                        .iter()
                        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
                    && bytes
                        .iter()
                        .enumerate()
                        .all(|(i, c)| !bytes[..i].contains(c));
                if !valid_alphabet {
                    self.error(
                        format!("{path}.alphabet"),
                        "alphabet must be 32 distinct ASCII letters or digits",
                    );
                    valid = false;
                    continue;
                }
            }
            let len_limit = if len_limit == 0 { 255 } else { len_limit };
            let label_limit = if label_limit == 0 { 63 } else { label_limit };
            // Go keeps the low 16 bits of a size.
            let edns0 = edns0 as u16;
            for (j, name) in names.into_iter().enumerate() {
                if let Err(message) = check_domain(&name, len_limit, label_limit, edns0) {
                    self.error(format!("{path}.names[{j}]"), message);
                    valid = false;
                    continue;
                }
                domains.push(XdnsDomain {
                    name,
                    len_limit,
                    label_limit,
                    types: types.clone(),
                    edns0,
                    alphabet: alphabet.clone(),
                });
            }
        }
        valid.then_some(domains)
    }

    /// `types`: record types, each kept to 16 bits as Go converts it. Xray
    /// reads them only at dial, where one it does not know fails every
    /// dial; here it is refused.
    fn xdns_types(&mut self, entry: &Value, path: &str) -> Option<Vec<u16>> {
        let items = match entry.get("types") {
            None | Some(Value::Null) => return Some(Vec::new()),
            Some(Value::Array(items)) => items,
            Some(_) => {
                self.error(path, "xdns types must be an array of numbers");
                return None;
            }
        };
        let mut types = Vec::with_capacity(items.len());
        for (i, item) in items.iter().enumerate() {
            let value = match item {
                Value::Null => Some(0),
                _ => item.as_i64().and_then(|value| i32::try_from(value).ok()),
            };
            match value.map(|value| value as u16) {
                Some(qtype @ (1 | 5 | 16 | 28)) => types.push(qtype),
                Some(_) => {
                    self.error(
                        format!("{path}[{i}]"),
                        "xdns record types are A (1), CNAME (5), TXT (16) and AAAA (28)",
                    );
                    return None;
                }
                None => {
                    self.error(format!("{path}[{i}]"), "must be a 32-bit integer");
                    return None;
                }
            }
        }
        Some(types)
    }

    /// `resolvers`: every address of every entry, as `XDNS.Build` reads
    /// them. `tlsConfig` and `quicConfig` are built for every entry, even a
    /// UDP or TCP one that never uses them.
    fn xdns_resolvers(&mut self, settings: &Value, path: &str) -> Option<Vec<XdnsResolver>> {
        let entries = match settings.get("resolvers") {
            None | Some(Value::Null) => return Some(Vec::new()),
            Some(Value::Array(entries)) => entries,
            Some(_) => {
                self.error(
                    format!("{path}.resolvers"),
                    "xdns resolvers must be an array",
                );
                return None;
            }
        };
        let mut resolvers = Vec::new();
        let mut valid = true;
        for (i, entry) in entries.iter().enumerate() {
            let path = format!("{path}.resolvers[{i}]");
            if !entry.is_object() {
                self.error(path, "an xdns resolver must be an object");
                valid = false;
                continue;
            }
            self.reject_unknown_fields(entry, &path, &surface::XDNS_RESOLVER);
            let worker = match self.go_int32_at(entry, "worker", format!("{path}.worker")) {
                Some(0) => Some(32),
                Some(worker) => Some(worker),
                None => {
                    valid = false;
                    None
                }
            };
            let tls_path = format!("{path}.tlsConfig");
            let tls = match entry.get("tlsConfig") {
                None | Some(Value::Null) => Some(None),
                Some(value) if value.is_object() => {
                    Some(Some(self.parse_tls_object(Some(value), &tls_path)))
                }
                Some(_) => {
                    self.error(&tls_path, "xdns tlsConfig must be an object or null");
                    None
                }
            };
            let quic_path = format!("{path}.quicConfig");
            let quic = match entry.get("quicConfig") {
                None | Some(Value::Null) => Some(None),
                Some(value) if value.is_object() => {
                    match self.parse_quic_params_object(
                        value,
                        &quic_path,
                        StreamNetwork::Raw,
                        false,
                        false,
                    ) {
                        Some(quic) => {
                            if quic.congestion == crate::QuicCongestion::Brutal {
                                self.error(
                                    &quic_path,
                                    "XDNS: \"brutal\" is for Hysteria, use \"force-brutal\", \"bbr\" or \"reno\"",
                                );
                                valid = false;
                            }
                            Some(Some(quic))
                        }
                        None => {
                            valid = false;
                            Some(None)
                        }
                    }
                }
                Some(_) => {
                    self.error(&quic_path, "xdns quicConfig must be an object or null");
                    None
                }
            };
            let Some(addrs) = self.go_string_list_at(entry, "addrs", format!("{path}.addrs"))
            else {
                valid = false;
                continue;
            };
            let (Some(worker), Some(tls), Some(quic)) = (worker, tls, quic) else {
                valid = false;
                continue;
            };
            for (j, addr) in addrs.iter().enumerate() {
                match resolver_address(addr) {
                    Ok((protocol, address)) => resolvers.push(XdnsResolver {
                        protocol,
                        address,
                        worker,
                        tls: tls.clone(),
                        quic: quic.clone(),
                    }),
                    Err(message) => {
                        self.error(format!("{path}.addrs[{j}]"), message);
                        valid = false;
                    }
                }
            }
        }
        valid.then_some(resolvers)
    }
}

/// `NewDomain`'s checks, in its order, with Go's IDNA conversion. A name Go
/// accepts and then cannot pack, which panics Xray's client at its first
/// query, is refused: an empty label or one longer than 63 bytes.
fn check_domain(name: &str, len_limit: i32, label_limit: i32, edns0: u16) -> Result<(), String> {
    if name.contains("..") {
        return Err("invalid domain".into());
    }
    if !(0..=255).contains(&len_limit) {
        return Err("lenLimit must be 0 to 255".into());
    }
    if !(0..=63).contains(&label_limit) {
        return Err("labelLimit must be 0 to 63".into());
    }
    if edns0 != 0 && !(512..=4096).contains(&edns0) {
        return Err("edns0 must be 0 or 512 to 4096".into());
    }
    let ascii = idna_to_ascii(name)?;
    let ascii = ascii.trim_matches('.');
    if ascii.is_empty() {
        return Err("empty domain".into());
    }
    if ascii
        .split('.')
        .any(|label| label.is_empty() || label.len() > 63)
        || ascii.len() + 1 > 255
    {
        return Err("invalid domain".into());
    }
    // The name on the wire, with its trailing dot.
    let length = ascii.len() + 1;
    let len_limit = len_limit as usize;
    let label_limit = label_limit as usize;
    if len_limit < length + 1 {
        return Err("lenLimit is shorter than the domain".into());
    }
    let room = len_limit - length - 1;
    let mut total = room / (label_limit + 1) * label_limit;
    let left = room % (label_limit + 1);
    if left > 1 {
        total += left - 1;
    }
    if total * 5 / 8 < 17 {
        return Err("lenLimit and labelLimit leave a query under 17 bytes".into());
    }
    Ok(())
}

/// Go's `idna.Punycode.ToASCII`: raw punycode processing with label
/// validation but no UTS #46 mapping. Empty labels are left in place; the
/// caller trims and checks them. A label that is ASCII is kept as written;
/// a non-ASCII label is encoded with the `xn--` prefix, and an `xn--` label
/// must decode to non-ASCII text.
fn idna_to_ascii(name: &str) -> Result<String, String> {
    let mut parts: Vec<String> = name.split('.').map(str::to_owned).collect();
    for part in &mut parts {
        if part.is_empty() {
            continue;
        }
        if let Some(encoded) = part.strip_prefix("xn--") {
            let decoded = punycode_decode(encoded)
                .ok_or_else(|| format!("idna: invalid label {encoded:?}"))?;
            if decoded.is_ascii() {
                return Err(format!("idna: invalid label {encoded:?}"));
            }
            *part = decoded;
        }
        if !part.is_ascii() {
            let label = part.clone();
            *part =
                punycode_encode(&label).map_err(|_| format!("idna: invalid label {label:?}"))?;
        }
    }
    Ok(parts.join("."))
}

/// Go's `idna` punycode encoder over a label, with the `xn--` prefix.
fn punycode_encode(label: &str) -> Result<String, ()> {
    const BASE: i64 = 36;
    const TMIN: i64 = 1;
    const TMAX: i64 = 26;
    const INITIAL_BIAS: i64 = 72;
    const INITIAL_N: i64 = 128;
    let mut output = String::new();
    for c in label.chars() {
        if c == '\u{FFFD}' {
            return Err(());
        }
        if c.is_ascii() {
            output.push(c);
        }
    }
    let mut input: Vec<i64> = label.chars().map(|c| c as i64).collect();
    let b = output.len() as i64;
    if b > 0 {
        output.push('-');
    }
    let total = input.len() as i64;
    let mut h = b;
    let mut n = INITIAL_N;
    let mut delta: i64 = 0;
    let mut bias = INITIAL_BIAS;
    while h < total {
        let m = input.iter().copied().filter(|&c| c >= n).min().ok_or(())?;
        delta = delta
            .checked_add((m - n).checked_mul(h + 1).ok_or(())?)
            .ok_or(())?;
        n = m;
        for c in &mut input {
            if *c < n {
                delta = delta.checked_add(1).ok_or(())?;
            } else if *c == n {
                let mut q = delta;
                let mut k = BASE;
                loop {
                    let t = if k <= bias {
                        TMIN
                    } else if k >= bias + TMAX {
                        TMAX
                    } else {
                        k - bias
                    };
                    if q < t {
                        break;
                    }
                    output.push(encode_digit(t + (q - t) % (BASE - t)));
                    q = (q - t) / (BASE - t);
                    k += BASE;
                }
                output.push(encode_digit(q));
                bias = adapt(delta, h + 1, h == b);
                delta = 0;
                h += 1;
            }
        }
        delta = delta.checked_add(1).ok_or(())?;
        n = n.checked_add(1).ok_or(())?;
    }
    Ok(format!("xn--{output}"))
}

fn encode_digit(digit: i64) -> char {
    if digit < 26 {
        (b'a' + digit as u8) as char
    } else {
        (b'0' + (digit - 26) as u8) as char
    }
}

fn adapt(mut delta: i64, num_points: i64, first: bool) -> i64 {
    delta /= if first { 700 } else { 2 };
    delta += delta / num_points;
    let mut k = 0;
    while delta > ((36 - 1) * 26) / 2 {
        delta /= 36 - 1;
        k += 36;
    }
    k + (36 - 1 + 1) * delta / (delta + 38)
}

/// Go's `idna` punycode decoder.
fn punycode_decode(encoded: &str) -> Option<String> {
    const BASE: i32 = 36;
    const TMIN: i32 = 1;
    const TMAX: i32 = 26;
    if encoded.is_empty() {
        return Some(String::new());
    }
    let start = encoded.rfind('-').map_or(0, |i| i + 1);
    if start == 1 {
        return None;
    }
    if start == encoded.len() {
        return Some(encoded[..encoded.len() - 1].to_owned());
    }
    let mut output: Vec<char> = if start == 0 {
        Vec::new()
    } else {
        encoded[..start - 1].chars().collect()
    };
    let madd = |a: i32, b: i32, c: i32| -> Option<i32> {
        let product = i64::from(b) * i64::from(c);
        (product <= i64::from(i32::MAX) - i64::from(a)).then(|| a + product as i32)
    };
    let adapt = |mut delta: i32, points: i32, first: bool| {
        delta /= if first { 700 } else { 2 };
        delta += delta / points;
        let mut k = 0;
        while delta > ((BASE - TMIN) * TMAX) / 2 {
            delta /= BASE - TMIN;
            k += BASE;
        }
        k + (BASE - TMIN + 1) * delta / (delta + 38)
    };
    let bytes = encoded.as_bytes();
    let mut pos = start;
    let (mut i, mut n, mut bias) = (0i32, 128i32, 72i32);
    while pos < bytes.len() {
        let old = i;
        let mut w = 1;
        let mut k = BASE;
        loop {
            let byte = *bytes.get(pos)?;
            let digit = match byte {
                b'0'..=b'9' => i32::from(byte - b'0') + 26,
                b'A'..=b'Z' => i32::from(byte - b'A'),
                b'a'..=b'z' => i32::from(byte - b'a'),
                _ => return None,
            };
            pos += 1;
            i = madd(i, digit, w)?;
            let t = if k <= bias {
                TMIN
            } else if k >= bias + TMAX {
                TMAX
            } else {
                k - bias
            };
            if digit < t {
                break;
            }
            w = madd(0, w, BASE - t)?;
            k += BASE;
        }
        if output.len() >= 256 {
            return None;
        }
        let x = output.len() as i32 + 1;
        bias = adapt(i - old, x, old == 0);
        n = n.wrapping_add(i / x);
        i %= x;
        // A surrogate is no rune Go keeps: its string holds U+FFFD there,
        // which encoding refuses.
        let c = char::from_u32(u32::try_from(n).ok()?)?;
        output.insert(i as usize, c);
        i += 1;
    }
    Some(output.into_iter().collect())
}

/// One `addrs` entry, as `XDNS.Build` parses it with `url.Parse`: `udp://`
/// when it names no scheme, port 53 when it names none. `udp`/`tcp` keep
/// `net.JoinHostPort(u.Hostname(), u.Port())`, names included; `https`
/// keeps `u.String()`.
fn resolver_address(addr: &str) -> Result<(XdnsProtocol, String), String> {
    let url = if addr.contains("://") {
        go_url::parse(addr)?
    } else {
        go_url::parse(&format!("udp://{addr}"))?
    };
    match url.scheme.as_str() {
        "udp" | "tcp" => {
            let protocol = if url.scheme == "udp" {
                XdnsProtocol::Udp
            } else {
                XdnsProtocol::Tcp
            };
            let host = url.hostname();
            let port = match url.port() {
                "" => "53",
                port => port,
            };
            let host = if host.contains(':') && !host.starts_with('[') {
                format!("[{host}]")
            } else {
                host.to_owned()
            };
            Ok((protocol, format!("{host}:{port}")))
        }
        "https" => Ok((XdnsProtocol::Https, url.to_go_string())),
        _ => Err("invalid protocol".to_owned()),
    }
}

#[cfg(test)]
mod tests;

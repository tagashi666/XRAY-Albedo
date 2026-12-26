//! Local CLI tools shared by the `xray-rust` executable.
//!
//! These commands mirror Xray-core's local generators and helpers. They do not
//! touch a running core, a network socket, or the configuration parser except
//! `tls ping`, which performs a single TLS handshake.

use std::{
    fs,
    io::{self, Read, Write},
    time::Duration,
};

use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine as _,
};
use flate2::{read::GzDecoder, write::GzEncoder, Compression};
use ml_dsa::{Keypair as _, MlDsa65, SigningKey};
use rand::{rngs::OsRng, RngCore};
use sha1::{Digest as Sha1Digest, Sha1};
use sha2::Sha256;
use sha3::{
    digest::{ExtendableOutput, Update, XofReader},
    Sha3_512, Shake128, Shake256,
};
use time::{Duration as TimeDuration, OffsetDateTime};
use uuid::Uuid;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};

use crate::CliError;

pub const REFERENCE_XRAY_CORE_VERSION: &str = "v26.12.22";
pub const BASE64_PREFIX: &str = "base64:";
pub const BASE64_GZIP_PREFIX: &str = "base64+gzip:";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Base64Command {
    Encode {
        gzip: bool,
        input: String,
    },
    Decode {
        gzip: bool,
        input: String,
        output: Option<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TlsCommand {
    Cert(TlsCertOptions),
    Hash {
        cert: String,
    },
    Ping {
        domain: String,
        ip: Option<String>,
    },
    Ech {
        server_name: String,
        pem: bool,
        input: Option<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsCertOptions {
    pub domains: Vec<String>,
    pub name: String,
    pub org: String,
    pub is_ca: bool,
    pub json: bool,
    pub file: Option<String>,
    pub expire: Duration,
}

impl Default for TlsCertOptions {
    fn default() -> Self {
        Self {
            domains: Vec::new(),
            name: "Xray Inc".to_owned(),
            org: "Xray Inc".to_owned(),
            is_ca: false,
            json: true,
            file: None,
            expire: Duration::from_secs(90 * 24 * 60 * 60),
        }
    }
}

pub fn version_statement() -> String {
    format!(
        "xray-rust {} (Xray-core {} compatible)\nA compact, fail-closed Xray-compatible client core.",
        env!("CARGO_PKG_VERSION"),
        REFERENCE_XRAY_CORE_VERSION
    )
}

pub fn run_uuid(input: Option<&str>, output: &mut dyn Write) -> Result<(), CliError> {
    let output_text = match input {
        None | Some("") => Uuid::new_v4().to_string(),
        Some(value) if value.len() <= 30 => uuid_v5(value),
        Some(_) => "Input must be within 30 bytes.".to_owned(),
    };
    writeln!(output, "{output_text}").map_err(CliError::io_output)
}

pub(crate) fn uuid_v5(value: &str) -> String {
    let mut hash = Sha1::new();
    Sha1Digest::update(&mut hash, [0_u8; 16]);
    Sha1Digest::update(&mut hash, value.as_bytes());
    let mut bytes = [0_u8; 16];
    bytes.copy_from_slice(&hash.finalize()[..16]);
    bytes[6] = (bytes[6] & 0x0f) | (5 << 4);
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Uuid::from_bytes(bytes).to_string()
}

struct X25519Key {
    private: [u8; 32],
    public: [u8; 32],
    hash32: [u8; 32],
}

fn generate_x25519(input: Option<&str>, standard_encoding: bool) -> Result<X25519Key, CliError> {
    let mut private = [0_u8; 32];
    if let Some(encoded) = input {
        let decoded = if standard_encoding {
            STANDARD.decode(encoded)
        } else {
            URL_SAFE_NO_PAD.decode(encoded)
        }
        .map_err(|_| CliError::Tool("Invalid length of X25519 private key.".to_owned()))?;
        if decoded.len() != 32 {
            return Err(CliError::Tool(
                "Invalid length of X25519 private key.".to_owned(),
            ));
        }
        private.copy_from_slice(&decoded);
    } else {
        OsRng.fill_bytes(&mut private);
    }
    private[0] &= 248;
    private[31] &= 127;
    private[31] |= 64;
    let secret = StaticSecret::from(private);
    let public = X25519PublicKey::from(&secret);
    let hash32 = *blake3::hash(public.as_bytes()).as_bytes();
    Ok(X25519Key {
        private,
        public: *public.as_bytes(),
        hash32,
    })
}

pub fn run_x25519(
    input: Option<&str>,
    standard_encoding: bool,
    output: &mut dyn Write,
) -> Result<(), CliError> {
    let key = generate_x25519(input, standard_encoding)?;
    let encode = |bytes: &[u8]| {
        if standard_encoding {
            STANDARD.encode(bytes)
        } else {
            URL_SAFE_NO_PAD.encode(bytes)
        }
    };
    writeln!(output, "PrivateKey: {}", encode(&key.private)).map_err(CliError::io_output)?;
    writeln!(output, "Password (PublicKey): {}", encode(&key.public))
        .map_err(CliError::io_output)?;
    writeln!(output, "Hash32: {}", encode(&key.hash32)).map_err(CliError::io_output)?;
    Ok(())
}

pub fn run_wg(input: Option<&str>, output: &mut dyn Write) -> Result<(), CliError> {
    // Xray-core's `wg` command calls Curve25519Genkey(true), so it always uses
    // standard Base64 and the same output labels as `x25519`.
    let key = generate_x25519(input, true)?;
    writeln!(output, "PrivateKey: {}", STANDARD.encode(key.private))
        .map_err(CliError::io_output)?;
    writeln!(
        output,
        "Password (PublicKey): {}",
        STANDARD.encode(key.public)
    )
    .map_err(CliError::io_output)?;
    writeln!(output, "Hash32: {}", STANDARD.encode(key.hash32)).map_err(CliError::io_output)?;
    Ok(())
}

fn decode_raw_url_32(value: &str) -> Option<[u8; 32]> {
    let decoded = URL_SAFE_NO_PAD.decode(value).ok()?;
    decoded.try_into().ok()
}

pub fn run_mldsa65(input: Option<&str>, output: &mut dyn Write) -> Result<(), CliError> {
    let seed = match input.filter(|value| !value.is_empty()) {
        Some(value) => decode_raw_url_32(value)
            .ok_or_else(|| CliError::Tool("Invalid length of ML-DSA-65 seed.".to_owned()))?,
        None => {
            let mut seed = [0_u8; 32];
            OsRng.fill_bytes(&mut seed);
            seed
        }
    };
    let key = SigningKey::<MlDsa65>::from_seed(&seed.into());
    let verifying_key = key.verifying_key().encode();
    writeln!(output, "Seed: {}", URL_SAFE_NO_PAD.encode(seed)).map_err(CliError::io_output)?;
    writeln!(
        output,
        "Verify: {}",
        URL_SAFE_NO_PAD.encode(verifying_key.as_slice())
    )
    .map_err(CliError::io_output)?;
    Ok(())
}

// ---- ML-KEM-768 key generation (FIPS 203) ---------------------------------
//
// Go's crypto/mlkem accepts a 64-byte `d || z` seed when generating a
// decapsulation key. The CLI only prints the resulting encapsulation key and
// BLAKE3 hash, so this follows FIPS 203 K-PKE.KeyGen/ML-KEM.KeyGen for the
// public half (d -> (rho, sigma), A, s, e, t) instead of needing a separate
// seedable ML-KEM crate.

const MLKEM_Q: u32 = 3329;
const MLKEM_N: usize = 256;
const MLKEM_K: usize = 3;

const MLKEM_ZETAS: [u16; 128] = [
    1, 1729, 2580, 3289, 2642, 630, 1897, 848, 1062, 1919, 193, 797, 2786, 3260, 569, 1746, 296,
    2447, 1339, 1476, 3046, 56, 2240, 1333, 1426, 2094, 535, 2882, 2393, 2879, 1974, 821, 289, 331,
    3253, 1756, 1197, 2304, 2277, 2055, 650, 1977, 2513, 632, 2865, 33, 1320, 1915, 2319, 1435,
    807, 452, 1438, 2868, 1534, 2402, 2647, 2617, 1481, 648, 2474, 3110, 1227, 910, 17, 2761, 583,
    2649, 1637, 723, 2288, 1100, 1409, 2662, 3281, 233, 756, 2156, 3015, 3050, 1703, 1651, 2789,
    1789, 1847, 952, 1461, 2687, 939, 2308, 2437, 2388, 733, 2337, 268, 641, 1584, 2298, 2037,
    3220, 375, 2549, 2090, 1645, 1063, 319, 2773, 757, 2099, 561, 2466, 2594, 2804, 1092, 403,
    1026, 1143, 2150, 2775, 886, 1722, 1212, 1874, 1029, 2110, 2935, 885, 2154,
];

const MLKEM_GAMMAS: [u16; 128] = [
    17, 3312, 2761, 568, 583, 2746, 2649, 680, 1637, 1692, 723, 2606, 2288, 1041, 1100, 2229, 1409,
    1920, 2662, 667, 3281, 48, 233, 3096, 756, 2573, 2156, 1173, 3015, 314, 3050, 279, 1703, 1626,
    1651, 1678, 2789, 540, 1789, 1540, 1847, 1482, 952, 2377, 1461, 1868, 2687, 642, 939, 2390,
    2308, 1021, 2437, 892, 2388, 941, 733, 2596, 2337, 992, 268, 3061, 641, 2688, 1584, 1745, 2298,
    1031, 2037, 1292, 3220, 109, 375, 2954, 2549, 780, 2090, 1239, 1645, 1684, 1063, 2266, 319,
    3010, 2773, 556, 757, 2572, 2099, 1230, 561, 2768, 2466, 863, 2594, 735, 2804, 525, 1092, 2237,
    403, 2926, 1026, 2303, 1143, 2186, 2150, 1179, 2775, 554, 886, 2443, 1722, 1607, 1212, 2117,
    1874, 1455, 1029, 2300, 2110, 1219, 2935, 394, 885, 2444, 2154, 1175,
];

fn field_add(a: u16, b: u16) -> u16 {
    ((u32::from(a) + u32::from(b)) % MLKEM_Q) as u16
}

fn field_sub(a: u16, b: u16) -> u16 {
    ((u32::from(a) + MLKEM_Q - u32::from(b)) % MLKEM_Q) as u16
}

fn field_mul(a: u16, b: u16) -> u16 {
    ((u32::from(a) * u32::from(b)) % MLKEM_Q) as u16
}

fn sample_ntt(rho: &[u8; 32], j: u8, i: u8) -> Result<[u16; MLKEM_N], CliError> {
    let mut shake = Shake128::default();
    shake.update(rho);
    shake.update(&[j, i]);
    let mut reader = shake.finalize_xof();
    let mut out = [0_u16; MLKEM_N];
    let mut index = 0;
    let mut buffer = [0_u8; 3];
    while index < MLKEM_N {
        reader.read(&mut buffer);
        let d1 = u16::from(buffer[0]) | (u16::from(buffer[1] & 0x0f) << 8);
        let d2 = (u16::from(buffer[1]) >> 4) | (u16::from(buffer[2]) << 4);
        if d1 < MLKEM_Q as u16 {
            out[index] = d1;
            index += 1;
        }
        if index < MLKEM_N && d2 < MLKEM_Q as u16 {
            out[index] = d2;
            index += 1;
        }
    }
    Ok(out)
}

fn sample_cbd(sigma: &[u8; 32], coefficient: u8) -> Result<[u16; MLKEM_N], CliError> {
    let mut shake = Shake256::default();
    shake.update(sigma);
    shake.update(&[coefficient]);
    let mut reader = shake.finalize_xof();
    let mut bytes = [0_u8; 128];
    reader.read(&mut bytes);
    let mut out = [0_u16; MLKEM_N];
    let mut index = 0;
    for chunk in bytes {
        let b = chunk;
        let b7 = (b >> 7) & 1;
        let b6 = (b >> 6) & 1;
        let b5 = (b >> 5) & 1;
        let b4 = (b >> 4) & 1;
        let b3 = (b >> 3) & 1;
        let b2 = (b >> 2) & 1;
        let b1 = (b >> 1) & 1;
        let b0 = b & 1;
        out[index] = field_sub(u16::from(b0 + b1), u16::from(b2 + b3));
        out[index + 1] = field_sub(u16::from(b4 + b5), u16::from(b6 + b7));
        index += 2;
    }
    Ok(out)
}

fn ntt(f: &mut [u16; MLKEM_N]) {
    let mut k = 1_usize;
    let mut len = 128_usize;
    while len >= 2 {
        let mut start = 0_usize;
        while start < MLKEM_N {
            let zeta = MLKEM_ZETAS[k];
            k += 1;
            for j in 0..len {
                let t = field_mul(zeta, f[start + len + j]);
                f[start + len + j] = field_sub(f[start + j], t);
                f[start + j] = field_add(f[start + j], t);
            }
            start += 2 * len;
        }
        len /= 2;
    }
}

fn ntt_mul(f: &[u16; MLKEM_N], g: &[u16; MLKEM_N]) -> [u16; MLKEM_N] {
    let mut out = [0_u16; MLKEM_N];
    let mut index = 0;
    while index < MLKEM_N {
        let a0 = f[index];
        let a1 = f[index + 1];
        let b0 = g[index];
        let b1 = g[index + 1];
        let a1b1 = field_mul(a1, b1);
        let gamma = MLKEM_GAMMAS[index / 2];
        let p1 = field_mul(a0, b0);
        let p2 = field_mul(a1b1, gamma);
        out[index] = field_add(p1, p2);
        out[index + 1] = field_add(field_mul(a0, b1), field_mul(a1, b0));
        index += 2;
    }
    out
}

fn poly_add(a: &[u16; MLKEM_N], b: &[u16; MLKEM_N]) -> [u16; MLKEM_N] {
    let mut out = [0_u16; MLKEM_N];
    for index in 0..MLKEM_N {
        out[index] = field_add(a[index], b[index]);
    }
    out
}

fn encode_poly12(poly: &[u16; MLKEM_N], out: &mut Vec<u8>) {
    for chunk in poly.chunks_exact(2) {
        let x = u32::from(chunk[0]) | (u32::from(chunk[1]) << 12);
        out.push(x as u8);
        out.push((x >> 8) as u8);
        out.push((x >> 16) as u8);
    }
}

fn gen_mlkem768_public_from_seed(seed: &[u8; 64]) -> Result<[u8; 1184], CliError> {
    let mut g = Sha3_512::new();
    sha3::digest::Digest::update(&mut g, &seed[..32]);
    sha3::digest::Digest::update(&mut g, [MLKEM_K as u8]);
    let expanded = sha3::digest::Digest::finalize(g);
    let mut rho = [0_u8; 32];
    let mut sigma = [0_u8; 32];
    rho.copy_from_slice(&expanded[..32]);
    sigma.copy_from_slice(&expanded[32..]);

    let mut a = [[[0_u16; MLKEM_N]; MLKEM_K]; MLKEM_K];
    for (i, row) in a.iter_mut().enumerate() {
        for (j, poly) in row.iter_mut().enumerate() {
            *poly = sample_ntt(&rho, j as u8, i as u8)?;
        }
    }

    let mut s = [[0_u16; MLKEM_N]; MLKEM_K];
    let mut e = [[0_u16; MLKEM_N]; MLKEM_K];
    let mut n = 0_u8;
    for poly in &mut s {
        let mut sampled = sample_cbd(&sigma, n)?;
        n += 1;
        ntt(&mut sampled);
        *poly = sampled;
    }
    for poly in &mut e {
        let mut sampled = sample_cbd(&sigma, n)?;
        n += 1;
        ntt(&mut sampled);
        *poly = sampled;
    }

    let mut t = [[0_u16; MLKEM_N]; MLKEM_K];
    for (i, t_poly) in t.iter_mut().enumerate() {
        *t_poly = e[i];
        for j in 0..MLKEM_K {
            let product = ntt_mul(&a[i][j], &s[j]);
            *t_poly = poly_add(t_poly, &product);
        }
    }

    let mut public = Vec::with_capacity(1184);
    for poly in &t {
        encode_poly12(poly, &mut public);
    }
    public.extend_from_slice(&rho);
    public
        .try_into()
        .map_err(|_| CliError::Tool("ML-KEM-768 public key length".to_owned()))
}

struct MlKem768Key {
    seed: [u8; 64],
    public: [u8; 1184],
    hash: [u8; 32],
}

fn gen_mlkem768(input: Option<&str>) -> Result<MlKem768Key, CliError> {
    let seed = match input.filter(|value| !value.is_empty()) {
        Some(value) => {
            let decoded = URL_SAFE_NO_PAD
                .decode(value)
                .map_err(|_| CliError::Tool("Invalid length of ML-KEM-768 seed.".to_owned()))?;
            decoded.try_into().map_err(|_: Vec<u8>| {
                CliError::Tool("Invalid length of ML-KEM-768 seed.".to_owned())
            })?
        }
        None => {
            let mut seed = [0_u8; 64];
            OsRng.fill_bytes(&mut seed);
            seed
        }
    };
    let public = gen_mlkem768_public_from_seed(&seed)?;
    let hash = *blake3::hash(&public).as_bytes();
    Ok(MlKem768Key { seed, public, hash })
}

pub fn run_mlkem768(input: Option<&str>, output: &mut dyn Write) -> Result<(), CliError> {
    let key = gen_mlkem768(input)?;
    writeln!(output, "Seed: {}", URL_SAFE_NO_PAD.encode(key.seed)).map_err(CliError::io_output)?;
    writeln!(output, "Client: {}", URL_SAFE_NO_PAD.encode(key.public))
        .map_err(CliError::io_output)?;
    writeln!(output, "Hash32: {}", URL_SAFE_NO_PAD.encode(key.hash))
        .map_err(CliError::io_output)?;
    Ok(())
}

pub fn run_vlessenc(output: &mut dyn Write) -> Result<(), CliError> {
    let x25519 = generate_x25519(None, false)?;
    let mlkem = gen_mlkem768(None)?;

    let x25519_decryption = format!(
        "mlkem768x25519plus.native.600s.{}",
        URL_SAFE_NO_PAD.encode(x25519.private)
    );
    let x25519_encryption = format!(
        "mlkem768x25519plus.native.0rtt.{}",
        URL_SAFE_NO_PAD.encode(x25519.public)
    );
    let pq_decryption = format!(
        "mlkem768x25519plus.native.600s.{}",
        URL_SAFE_NO_PAD.encode(mlkem.seed)
    );
    let pq_encryption = format!(
        "mlkem768x25519plus.native.0rtt.{}",
        URL_SAFE_NO_PAD.encode(mlkem.public)
    );

    writeln!(
        output,
        "Choose one Authentication to use, do not mix them. Ephemeral key exchange is Post-Quantum safe anyway."
    )
    .map_err(CliError::io_output)?;
    writeln!(output).map_err(CliError::io_output)?;
    writeln!(output, "Authentication: X25519, not Post-Quantum").map_err(CliError::io_output)?;
    writeln!(output, "\"decryption\": \"{x25519_decryption}\"").map_err(CliError::io_output)?;
    writeln!(output, "\"encryption\": \"{x25519_encryption}\"").map_err(CliError::io_output)?;
    writeln!(output).map_err(CliError::io_output)?;
    writeln!(output, "Authentication: ML-KEM-768, Post-Quantum").map_err(CliError::io_output)?;
    writeln!(output, "\"decryption\": \"{pq_decryption}\"").map_err(CliError::io_output)?;
    writeln!(output, "\"encryption\": \"{pq_encryption}\"").map_err(CliError::io_output)?;
    Ok(())
}

pub fn run_base64(command: &Base64Command, output: &mut dyn Write) -> Result<(), CliError> {
    match command {
        Base64Command::Encode { gzip, input } => {
            let data = read_input(input)?;
            let encoded = if *gzip {
                let mut encoder = GzEncoder::new(Vec::new(), Compression::best());
                encoder
                    .write_all(&data)
                    .map_err(|error| CliError::Tool(format!("failed to encode gzip: {error}")))?;
                let compressed = encoder
                    .finish()
                    .map_err(|error| CliError::Tool(format!("failed to encode gzip: {error}")))?;
                format!("{BASE64_GZIP_PREFIX}{}", STANDARD.encode(compressed))
            } else {
                format!("{BASE64_PREFIX}{}", STANDARD.encode(&data))
            };
            writeln!(output, "{encoded}").map_err(CliError::io_output)?;
        }
        Base64Command::Decode {
            gzip,
            input,
            output: output_file,
        } => {
            let mut value = if input == "-" || input == "stdin:" {
                read_input(input)?
            } else {
                input.as_bytes().to_vec()
            };
            while value.last().is_some_and(|byte| byte.is_ascii_whitespace()) {
                value.pop();
            }
            let mut value = String::from_utf8(value)
                .map_err(|_| CliError::Tool("failed to decode input: invalid UTF-8".to_owned()))?;
            value = value.trim().to_owned();
            if *gzip && !value.starts_with(BASE64_GZIP_PREFIX) {
                value = format!(
                    "{BASE64_GZIP_PREFIX}{}",
                    value.strip_prefix(BASE64_PREFIX).unwrap_or(&value)
                );
            }
            let (compressed, payload) = if let Some(rest) = value.strip_prefix(BASE64_GZIP_PREFIX) {
                (true, rest)
            } else if let Some(rest) = value.strip_prefix(BASE64_PREFIX) {
                (false, rest)
            } else {
                (false, value.as_str())
            };
            let decoded = STANDARD
                .decode(payload.trim())
                .map_err(|error| CliError::Tool(format!("failed to decode input: {error}")))?;
            let data = if compressed {
                let mut decoder = GzDecoder::new(decoded.as_slice());
                let mut out = Vec::new();
                decoder.read_to_end(&mut out).map_err(|error| {
                    CliError::Tool(format!("failed to decompress gzip: {error}"))
                })?;
                out
            } else {
                decoded
            };
            match output_file.as_deref() {
                Some("-") | None => {
                    output.write_all(&data).map_err(CliError::io_output)?;
                }
                Some(path) => {
                    fs::write(path, &data).map_err(|error| {
                        CliError::Tool(format!("failed to write decoded output: {error}"))
                    })?;
                }
            }
        }
    }
    Ok(())
}

fn read_input(input: &str) -> Result<Vec<u8>, CliError> {
    if input == "-" || input == "stdin:" {
        let mut data = Vec::new();
        io::stdin()
            .read_to_end(&mut data)
            .map_err(|error| CliError::Tool(format!("failed to read input: {error}")))?;
        Ok(data)
    } else {
        fs::read(input).map_err(|error| CliError::Tool(format!("failed to read input: {error}")))
    }
}

// ---- TLS helpers -----------------------------------------------------------

fn pem_lines(label: &str, der: &[u8]) -> Vec<String> {
    let mut lines = vec![format!("-----BEGIN {label}-----")];
    let encoded = STANDARD.encode(der);
    for chunk in encoded.as_bytes().chunks(64) {
        lines.push(String::from_utf8_lossy(chunk).into_owned());
    }
    lines.push(format!("-----END {label}-----"));
    lines
}

pub fn run_tls(command: &TlsCommand, output: &mut dyn Write) -> Result<(), CliError> {
    match command {
        TlsCommand::Cert(options) => tls_cert(options, output),
        TlsCommand::Hash { cert } => tls_hash(cert, output),
        TlsCommand::Ping { domain, ip } => tls_ping(domain, ip.as_deref(), output),
        TlsCommand::Ech {
            server_name,
            pem,
            input,
        } => tls_ech(server_name, *pem, input.as_deref(), output),
    }
}

fn tls_cert(options: &TlsCertOptions, output: &mut dyn Write) -> Result<(), CliError> {
    use rcgen::{
        BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose,
        IsCa, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256,
    };

    let mut params = CertificateParams::new(options.domains.clone())
        .map_err(|error| CliError::Tool(format!("failed to generate TLS certificate: {error}")))?;
    let mut name = DistinguishedName::new();
    name.push(DnType::OrganizationName, options.org.clone());
    name.push(DnType::CommonName, options.name.clone());
    params.distinguished_name = name;
    let now = OffsetDateTime::now_utc();
    params.not_before = now - TimeDuration::hours(1);
    let expire_seconds = i64::try_from(options.expire.as_secs()).unwrap_or(90 * 24 * 60 * 60);
    params.not_after = now + TimeDuration::seconds(expire_seconds);
    if options.is_ca {
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyEncipherment,
            KeyUsagePurpose::KeyCertSign,
        ];
    } else {
        params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyEncipherment,
        ];
    }
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];

    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
        .map_err(|error| CliError::Tool(format!("failed to generate TLS certificate: {error}")))?;
    let certificate = params
        .self_signed(&key)
        .map_err(|error| CliError::Tool(format!("failed to generate TLS certificate: {error}")))?;
    let cert_lines = pem_lines("CERTIFICATE", certificate.der());
    // Xray's cert helper labels every key this way, including its ECDSA P-256
    // PKCS#8 key; keeping the label makes generated JSON directly comparable.
    let key_lines = pem_lines("RSA PRIVATE KEY", &key.serialize_der());

    if options.json {
        let document = serde_json::json!({
            "certificate": cert_lines,
            "key": key_lines,
        });
        let rendered = serde_json::to_string_pretty(&document).map_err(|error| {
            CliError::Tool(format!("failed to format certificate JSON: {error}"))
        })?;
        writeln!(output, "{rendered}").map_err(CliError::io_output)?;
    }
    if let Some(file) = &options.file {
        let cert_path = format!("{file}.crt");
        let key_path = format!("{file}.key");
        fs::write(&cert_path, format!("{}\n", cert_lines.join("\n")))
            .map_err(|error| CliError::Tool(format!("failed to save file: {error}")))?;
        fs::write(&key_path, format!("{}\n", key_lines.join("\n")))
            .map_err(|error| CliError::Tool(format!("failed to save file: {error}")))?;
    }
    Ok(())
}

fn decode_pem_certificates(input: &[u8]) -> Vec<Vec<u8>> {
    let text = match std::str::from_utf8(input) {
        Ok(text) => text,
        Err(_) => return Vec::new(),
    };
    let mut certs = Vec::new();
    let mut rest = text;
    while let Some(begin) = rest.find("-----BEGIN ") {
        rest = &rest[begin..];
        let Some(relative_end) = rest[11..].find("-----") else {
            break;
        };
        let header_end = 11 + relative_end + 5;
        let header = &rest[..header_end];
        let Some(after_header) = rest.get(header_end..) else {
            break;
        };
        let label = header
            .strip_prefix("-----BEGIN ")
            .and_then(|value| value.strip_suffix("-----"))
            .unwrap_or("");
        let end_marker = format!("-----END {label}-----");
        let Some(end) = after_header.find(&end_marker) else {
            break;
        };
        let body = &after_header[..end];
        if label == "CERTIFICATE" {
            let compact: Vec<u8> = body
                .bytes()
                .filter(|byte| !byte.is_ascii_whitespace())
                .collect();
            if let Ok(decoded) = STANDARD.decode(&compact) {
                certs.push(decoded);
            }
        }
        rest = &after_header[end + end_marker.len()..];
    }
    certs
}

fn common_name(der: &[u8]) -> Result<String, CliError> {
    use x509_parser::prelude::{FromDer, X509Certificate};
    let (_, cert) = X509Certificate::from_der(der)
        .map_err(|error| CliError::Tool(format!("Unable to decode certificate: {error}")))?;
    let common_name = cert
        .subject()
        .iter_common_name()
        .next()
        .and_then(|attribute| attribute.as_str().ok())
        .unwrap_or("")
        .to_owned();
    Ok(common_name)
}

fn tls_hash(path: &str, output: &mut dyn Write) -> Result<(), CliError> {
    let bytes = fs::read(path).map_err(|error| CliError::Tool(format!("open {path}: {error}")))?;
    let certs = if bytes.windows(5).any(|window| window == b"BEGIN") {
        decode_pem_certificates(&bytes)
    } else {
        let mut rest = bytes.as_slice();
        let mut certs = Vec::new();
        while !rest.is_empty() {
            use x509_parser::prelude::FromDer;
            match x509_parser::prelude::X509Certificate::from_der(rest) {
                Ok((remaining, _)) => {
                    let consumed = rest.len() - remaining.len();
                    certs.push(rest[..consumed].to_vec());
                    rest = remaining;
                }
                Err(_) => break,
            }
        }
        certs
    };
    if certs.is_empty() {
        return Err(CliError::Tool("No certificates found".to_owned()));
    }
    let rows = certs
        .iter()
        .enumerate()
        .map(|(index, cert)| {
            let hash = hex_lower(&Sha256::digest(cert));
            if index == 0 {
                Ok(("Leaf SHA256:".to_owned(), hash))
            } else {
                Ok((format!("CA <{}> SHA256:", common_name(cert)?), hash))
            }
        })
        .collect::<Result<Vec<_>, CliError>>()?;
    let width = rows.iter().map(|(label, _)| label.len()).max().unwrap_or(0);
    for (label, hash) in rows {
        writeln!(output, "{label:<width$}  {hash}").map_err(CliError::io_output)?;
    }
    Ok(())
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[usize::from(byte >> 4)] as char);
        out.push(HEX[usize::from(byte & 0x0f)] as char);
    }
    out
}

fn push_u16(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_be_bytes());
}

fn ech_config(server_name: &str, public_key: &[u8; 32]) -> Result<Vec<u8>, CliError> {
    if server_name.len() > usize::from(u8::MAX) {
        return Err(CliError::Tool("serverName is too long".to_owned()));
    }
    let mut body = Vec::new();
    body.push(0); // config_id
    push_u16(&mut body, 0x0020); // DHKEM(X25519, HKDF-SHA256)
    push_u16(&mut body, public_key.len() as u16);
    body.extend_from_slice(public_key);
    let suites: [(u16, u16); 9] = [
        (1, 1),
        (1, 2),
        (1, 3),
        (2, 1),
        (2, 2),
        (2, 3),
        (3, 1),
        (3, 2),
        (3, 3),
    ];
    push_u16(&mut body, (suites.len() * 4) as u16);
    for (kdf, aead) in suites {
        push_u16(&mut body, kdf);
        push_u16(&mut body, aead);
    }
    body.push(0); // maximum_name_length
    body.push(server_name.len() as u8);
    body.extend_from_slice(server_name.as_bytes());
    push_u16(&mut body, 0); // extensions
    let mut config = Vec::new();
    push_u16(&mut config, 0xfe0d);
    push_u16(&mut config, body.len() as u16);
    config.extend_from_slice(&body);
    Ok(config)
}

fn parse_ech_keys(input: &str) -> Result<Vec<Vec<u8>>, CliError> {
    let data = STANDARD
        .decode(input)
        .map_err(|error| CliError::Tool(format!("Failed to decode ECHServerKeys: {error}")))?;
    let mut rest = data.as_slice();
    let mut configs = Vec::new();
    while !rest.is_empty() {
        if rest.len() < 2 {
            return Err(CliError::Tool(
                "Failed to decode ECHServerKeys: invalid length".to_owned(),
            ));
        }
        let key_len = u16::from_be_bytes([rest[0], rest[1]]) as usize;
        if rest.len() < 2 + key_len + 2 {
            return Err(CliError::Tool(
                "Failed to decode ECHServerKeys: invalid length".to_owned(),
            ));
        }
        let config_len = u16::from_be_bytes([rest[2 + key_len], rest[3 + key_len]]) as usize;
        let total = 2 + key_len + 2 + config_len;
        if rest.len() < total {
            return Err(CliError::Tool(
                "Failed to decode ECHServerKeys: invalid length".to_owned(),
            ));
        }
        let config = rest[2 + key_len + 2..total].to_vec();
        configs.push(config);
        rest = &rest[total..];
    }
    if configs.is_empty() {
        return Err(CliError::Tool(
            "Failed to decode ECHServerKeys: empty key set".to_owned(),
        ));
    }
    Ok(configs)
}

fn tls_ech(
    server_name: &str,
    pem_output: bool,
    input: Option<&str>,
    output: &mut dyn Write,
) -> Result<(), CliError> {
    let (config_buffer, key_buffer) = if let Some(input) = input.filter(|value| !value.is_empty()) {
        let configs = parse_ech_keys(input)?;
        let mut config_buffer = Vec::new();
        for config in configs {
            push_u16(&mut config_buffer, config.len() as u16);
            config_buffer.extend_from_slice(&config);
        }
        (config_buffer, input.as_bytes().to_vec())
    } else {
        let mut private = [0_u8; 32];
        OsRng.fill_bytes(&mut private);
        let secret = StaticSecret::from(private);
        let public = X25519PublicKey::from(&secret);
        let config = ech_config(server_name, public.as_bytes())?;
        let mut config_buffer = Vec::new();
        push_u16(&mut config_buffer, config.len() as u16);
        config_buffer.extend_from_slice(&config);
        let mut key_buffer = Vec::new();
        push_u16(&mut key_buffer, private.len() as u16);
        key_buffer.extend_from_slice(&private);
        push_u16(&mut key_buffer, config.len() as u16);
        key_buffer.extend_from_slice(&config);
        (config_buffer, key_buffer)
    };
    if pem_output {
        for (label, data) in [
            ("ECH CONFIGS", config_buffer.as_slice()),
            ("ECH KEYS", key_buffer.as_slice()),
        ] {
            let lines = pem_lines(label, data);
            for line in lines {
                writeln!(output, "{line}").map_err(CliError::io_output)?;
            }
        }
    } else {
        writeln!(output, "ECH config list: ").map_err(CliError::io_output)?;
        writeln!(output, "{}", STANDARD.encode(config_buffer)).map_err(CliError::io_output)?;
        writeln!(output, "ECH server keys: ").map_err(CliError::io_output)?;
        writeln!(output, "{}", STANDARD.encode(key_buffer)).map_err(CliError::io_output)?;
    }
    Ok(())
}

fn tls_ping(domain: &str, ip: Option<&str>, output: &mut dyn Write) -> Result<(), CliError> {
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
    use rustls::{
        ClientConfig, ClientConnection, DigitallySignedStruct, Error as RustlsError, RootCertStore,
        SignatureScheme, StreamOwned,
    };
    use std::net::{TcpStream, ToSocketAddrs};
    use std::sync::{Arc, Mutex};

    struct CapturingVerifier {
        provider: rustls::crypto::CryptoProvider,
        insecure: bool,
        seen: Arc<Mutex<Vec<Vec<u8>>>>,
    }
    impl std::fmt::Debug for CapturingVerifier {
        fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.debug_struct("CapturingVerifier").finish()
        }
    }
    impl ServerCertVerifier for CapturingVerifier {
        fn verify_server_cert(
            &self,
            end_entity: &CertificateDer<'_>,
            intermediates: &[CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp: &[u8],
            now: UnixTime,
        ) -> Result<ServerCertVerified, RustlsError> {
            let chain = std::iter::once(end_entity)
                .chain(intermediates.iter())
                .map(|cert| cert.as_ref().to_vec())
                .collect::<Vec<_>>();
            *self
                .seen
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()) = chain;
            if self.insecure {
                Ok(ServerCertVerified::assertion())
            } else {
                let mut roots = RootCertStore::empty();
                roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
                let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
                    Arc::new(roots),
                    Arc::new(self.provider.clone()),
                )
                .build()
                .map_err(|_| RustlsError::General("failed to build verifier".into()))?;
                verifier.verify_server_cert(end_entity, intermediates, _server_name, _ocsp, now)
            }
        }
        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, RustlsError> {
            rustls::crypto::verify_tls12_signature(
                message,
                cert,
                dss,
                &self.provider.signature_verification_algorithms,
            )
        }
        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, RustlsError> {
            rustls::crypto::verify_tls13_signature(
                message,
                cert,
                dss,
                &self.provider.signature_verification_algorithms,
            )
        }
        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            self.provider
                .signature_verification_algorithms
                .supported_schemes()
        }
    }

    let (host, port) = split_host_port(domain, 443)?;
    let connect_ip = match ip {
        Some(value) => value
            .parse::<std::net::IpAddr>()
            .map_err(|_| CliError::Tool(format!("invalid IP: {value}")))?,
        None => (host.as_str(), port)
            .to_socket_addrs()
            .ok()
            .and_then(|mut addresses| addresses.next())
            .map(|address| address.ip())
            .ok_or_else(|| CliError::Tool(format!("Failed to resolve IP: {host}")))?,
    };
    writeln!(output, "TLS ping: {domain}").map_err(CliError::io_output)?;
    writeln!(output, "Using IP: {connect_ip}:{port}").map_err(CliError::io_output)?;
    writeln!(output, "-------------------").map_err(CliError::io_output)?;
    writeln!(output, "Pinging without SNI").map_err(CliError::io_output)?;
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    for with_sni in [false, true] {
        if with_sni {
            writeln!(output, "-------------------").map_err(CliError::io_output)?;
            writeln!(output, "Pinging with SNI").map_err(CliError::io_output)?;
        }
        let seen = Arc::new(Mutex::new(Vec::new()));
        let verifier = Arc::new(CapturingVerifier {
            provider: provider.clone(),
            insecure: !with_sni,
            seen: Arc::clone(&seen),
        });
        let config = ClientConfig::builder_with_provider(Arc::new(provider.clone()))
            .with_safe_default_protocol_versions()
            .map_err(|error| CliError::Tool(format!("TLS ping failed: {error}")))?
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth();
        let server_name = if with_sni {
            ServerName::try_from(host.clone())
                .map_err(|_| CliError::Tool(format!("invalid server name: {host}")))?
        } else {
            ServerName::IpAddress(connect_ip.into())
        };
        let connection = ClientConnection::new(Arc::new(config), server_name)
            .map_err(|error| CliError::Tool(format!("TLS ping failed: {error}")))?;
        let socket = TcpStream::connect((connect_ip, port))
            .map_err(|error| CliError::Tool(format!("Failed to dial tcp: {error}")))?;
        let mut stream = StreamOwned::new(connection, socket);
        match stream.conn.complete_io(&mut stream.sock) {
            Ok(_) => {}
            Err(error) => {
                writeln!(output, "Handshake failure: {error}").map_err(CliError::io_output)?;
                continue;
            }
        }
        writeln!(output, "Handshake succeeded").map_err(CliError::io_output)?;
        let version = match stream.conn.protocol_version() {
            Some(rustls::ProtocolVersion::TLSv1_3) => "TLS 1.3",
            Some(rustls::ProtocolVersion::TLSv1_2) => "TLS 1.2",
            _ => "unknown",
        };
        writeln!(output, "TLS Version:  {version}").map_err(CliError::io_output)?;
        let chain = seen
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        if !chain.is_empty() {
            let total = chain.iter().map(Vec::len).sum::<usize>();
            writeln!(
                output,
                "Certificate chain's total length:  {total} (certs count: {})",
                chain.len()
            )
            .map_err(CliError::io_output)?;
            for (index, cert) in chain.iter().enumerate() {
                let hash = hex_lower(&Sha256::digest(cert));
                if index == 0 {
                    writeln!(output, "Cert's leaf SHA256:  {hash}").map_err(CliError::io_output)?;
                } else {
                    let name = common_name(cert).unwrap_or_default();
                    writeln!(output, "Cert's CA <{name}> SHA256:  {hash}")
                        .map_err(CliError::io_output)?;
                }
            }
        }
        stream.conn.send_close_notify();
        let _ = stream.conn.complete_io(&mut stream.sock);
    }
    writeln!(output, "-------------------").map_err(CliError::io_output)?;
    writeln!(output, "TLS ping finished").map_err(CliError::io_output)?;
    Ok(())
}

fn split_host_port(value: &str, default_port: u16) -> Result<(String, u16), CliError> {
    if let Some((host, port)) = value.rsplit_once(':') {
        if !host.contains(':') {
            if let Ok(port) = port.parse::<u16>() {
                return Ok((host.to_owned(), port));
            }
        }
    }
    Ok((value.to_owned(), default_port))
}

pub fn parse_go_duration(value: &str) -> Result<Duration, CliError> {
    if value.is_empty() {
        return Ok(Duration::ZERO);
    }
    let mut total = 0_f64;
    let mut rest = value;
    let mut parsed_any = false;
    while !rest.is_empty() {
        let digits = rest
            .find(|character: char| !character.is_ascii_digit() && character != '.')
            .ok_or_else(|| CliError::Tool(format!("invalid duration: {value}")))?;
        let number: f64 = rest[..digits]
            .parse()
            .map_err(|_| CliError::Tool(format!("invalid duration: {value}")))?;
        rest = &rest[digits..];
        let units = ["ns", "us", "µs", "ms", "s", "m", "h"];
        let unit = units
            .iter()
            .find(|unit| rest.starts_with(**unit))
            .ok_or_else(|| CliError::Tool(format!("invalid duration: {value}")))?;
        rest = &rest[unit.len()..];
        let factor = match *unit {
            "ns" => 1e-9,
            "us" | "µs" => 1e-6,
            "ms" => 1e-3,
            "s" => 1.0,
            "m" => 60.0,
            "h" => 3600.0,
            _ => unreachable!(),
        };
        total += number * factor;
        parsed_any = true;
    }
    if !parsed_any || total.is_nan() || total < 0.0 {
        return Err(CliError::Tool(format!("invalid duration: {value}")));
    }
    Duration::try_from_secs_f64(total)
        .map_err(|_| CliError::Tool(format!("invalid duration: {value}")))
}

pub fn parse_bool_flag(value: &str) -> Result<bool, CliError> {
    match value {
        "true" | "1" | "t" | "T" | "TRUE" | "True" => Ok(true),
        "false" | "0" | "f" | "F" | "FALSE" | "False" => Ok(false),
        _ => Err(CliError::Tool(format!("invalid boolean value: {value}"))),
    }
}

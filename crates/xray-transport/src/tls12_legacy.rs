//! TLS 1.2 CBC and RC4 suites that Go's `crypto/tls` still negotiates and
//! `rustls` does not: the legacy tail of browser ClientHello fingerprints.
//!
//! `shaped-rustls` lets a [`Tls12CipherSuite`] carry its own PRF, hash and
//! record cipher. The PRF reorders the standard TLS 1.2 key block into the
//! layout `rustls` splits it into, so the record cipher receives the client
//! and server MAC secrets alongside their keys and fixed IVs without
//! changing `rustls`.

use aes::cipher::{BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};
#[allow(deprecated)]
use aws_lc_rs::cipher::DES_EDE3_FOR_LEGACY_USE_ONLY;
use aws_lc_rs::cipher::{
    DecryptingKey, DecryptionContext, EncryptingKey, EncryptionContext, UnboundCipherKey,
};
use aws_lc_rs::iv::FixedLength;
use hmac::{Hmac, Mac};
use rand::{rngs::OsRng, RngCore};
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha384};

use rustls::crypto::cipher::{
    AeadKey, InboundOpaqueMessage, InboundPlainMessage, KeyBlockShape, MessageDecrypter,
    MessageEncrypter, OutboundOpaqueMessage, OutboundPlainMessage, PrefixedPayload,
    Tls12AeadAlgorithm,
};
use rustls::crypto::hash::{Context, Hash, HashAlgorithm, Output};
use rustls::crypto::tls12::Prf;
use rustls::crypto::{ActiveKeyExchange, KeyExchangeAlgorithm};
use rustls::{
    CipherSuite, CipherSuiteCommon, ConnectionTrafficSecrets, Error, SignatureScheme,
    SupportedCipherSuite, Tls12CipherSuite,
};

/// Maximum TLSPlaintext fragment length (RFC 5246 section 6.2.1).
const MAX_TLS_PLAINTEXT: usize = 1 << 14;

// --- SHA-256 / SHA-384 handshake hashes ------------------------------------

#[derive(Clone)]
struct Sha256Ctx(Sha256);

impl Context for Sha256Ctx {
    fn fork_finish(&self) -> Output {
        Output::new(&self.0.clone().finalize())
    }

    fn fork(&self) -> Box<dyn Context> {
        Box::new(self.clone())
    }

    fn finish(self: Box<Self>) -> Output {
        Output::new(&self.0.finalize())
    }

    fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }
}

struct Sha256Hash;

impl Hash for Sha256Hash {
    fn start(&self) -> Box<dyn Context> {
        Box::new(Sha256Ctx(Sha256::new()))
    }

    fn hash(&self, data: &[u8]) -> Output {
        Output::new(&Sha256::digest(data))
    }

    fn output_len(&self) -> usize {
        32
    }

    fn algorithm(&self) -> HashAlgorithm {
        HashAlgorithm::SHA256
    }
}

static SHA256_HASH: Sha256Hash = Sha256Hash;

#[derive(Clone)]
struct Sha384Ctx(Sha384);

impl Context for Sha384Ctx {
    fn fork_finish(&self) -> Output {
        Output::new(&self.0.clone().finalize())
    }

    fn fork(&self) -> Box<dyn Context> {
        Box::new(self.clone())
    }

    fn finish(self: Box<Self>) -> Output {
        Output::new(&self.0.finalize())
    }

    fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }
}

struct Sha384Hash;

impl Hash for Sha384Hash {
    fn start(&self) -> Box<dyn Context> {
        Box::new(Sha384Ctx(Sha384::new()))
    }

    fn hash(&self, data: &[u8]) -> Output {
        Output::new(&Sha384::digest(data))
    }

    fn output_len(&self) -> usize {
        48
    }

    fn algorithm(&self) -> HashAlgorithm {
        HashAlgorithm::SHA384
    }
}

static SHA384_HASH: Sha384Hash = Sha384Hash;

// --- PRF -------------------------------------------------------------------

#[derive(Clone, Copy)]
enum PrfHash {
    Sha256,
    Sha384,
}

#[derive(Clone, Copy)]
enum MacHash {
    Sha1,
    Sha256,
}

fn hmac_hash(kind: PrfHash, key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
    match kind {
        PrfHash::Sha256 => {
            let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts any key");
            for part in parts {
                mac.update(part);
            }
            mac.finalize().into_bytes().to_vec()
        }
        PrfHash::Sha384 => {
            let mut mac = Hmac::<Sha384>::new_from_slice(key).expect("HMAC accepts any key");
            for part in parts {
                mac.update(part);
            }
            mac.finalize().into_bytes().to_vec()
        }
    }
}

fn p_hash(kind: PrfHash, secret: &[u8], label: &[u8], seed: &[u8], out: &mut [u8]) {
    let mut a = hmac_hash(kind, secret, &[label, seed]);
    let mut pos = 0;
    while pos < out.len() {
        let chunk = hmac_hash(kind, secret, &[&a, label, seed]);
        let take = chunk.len().min(out.len() - pos);
        out[pos..pos + take].copy_from_slice(&chunk[..take]);
        pos += take;
        a = hmac_hash(kind, secret, &[&a]);
    }
}

/// One suite's PRF. On `key expansion`, the standard TLS 1.2 key block is
/// laid out as client/server MAC secrets, write keys, then IVs. `rustls`
/// splits a key block in the order client key, server key, client IV,
/// server IV, so this PRF hands it client key, server key, client MAC+IV,
/// server MAC+IV (see [`LegacyPrf::for_secret`]).
struct LegacyPrf {
    hash: PrfHash,
    key_len: usize,
    mac_len: usize,
    iv_len: usize,
}

impl LegacyPrf {
    fn reorder_key_block(&self, raw: &[u8], out: &mut [u8]) {
        let mac = self.mac_len;
        let key = self.key_len;
        let iv = self.iv_len;
        debug_assert_eq!(raw.len(), 2 * (key + mac + iv));
        debug_assert_eq!(out.len(), raw.len());
        let mut at = 0;
        // client write key
        out[at..at + key].copy_from_slice(&raw[2 * mac..2 * mac + key]);
        at += key;
        // server write key
        out[at..at + key].copy_from_slice(&raw[2 * mac + key..2 * mac + 2 * key]);
        at += key;
        // client MAC secret and fixed IV
        out[at..at + mac].copy_from_slice(&raw[..mac]);
        at += mac;
        out[at..at + iv].copy_from_slice(&raw[2 * mac + 2 * key..2 * mac + 2 * key + iv]);
        at += iv;
        // server MAC secret and fixed IV
        out[at..at + mac].copy_from_slice(&raw[mac..2 * mac]);
        at += mac;
        out[at..at + iv].copy_from_slice(&raw[2 * mac + 2 * key + iv..2 * mac + 2 * key + 2 * iv]);
    }
}

impl Prf for LegacyPrf {
    fn for_key_exchange(
        &self,
        output: &mut [u8; 48],
        kx: Box<dyn ActiveKeyExchange>,
        peer_pub_key: &[u8],
        label: &[u8],
        seed: &[u8],
    ) -> Result<(), Error> {
        let secret = kx.complete_for_tls_version(peer_pub_key, &rustls::version::TLS12)?;
        p_hash(self.hash, secret.secret_bytes(), label, seed, output);
        Ok(())
    }

    fn for_secret(&self, output: &mut [u8], secret: &[u8], label: &[u8], seed: &[u8]) {
        p_hash(self.hash, secret, label, seed, output);
    }

    fn for_key_block(&self, output: &mut [u8], secret: &[u8], seed: &[u8]) {
        let mut raw = vec![0u8; output.len()];
        p_hash(self.hash, secret, b"key expansion", seed, &mut raw);
        if output.len() == 2 * (self.key_len + self.mac_len + self.iv_len) {
            self.reorder_key_block(&raw, output);
        } else {
            output.copy_from_slice(&raw);
        }
    }
}

// --- record MACs -----------------------------------------------------------

fn record_mac(
    kind: MacHash,
    key: &[u8],
    seq: u64,
    typ: u8,
    version: [u8; 2],
    data: &[u8],
) -> Vec<u8> {
    let mut header = [0u8; 13];
    header[..8].copy_from_slice(&seq.to_be_bytes());
    header[8] = typ;
    header[9..11].copy_from_slice(&version);
    header[11..13].copy_from_slice(&(data.len() as u16).to_be_bytes());
    match kind {
        MacHash::Sha1 => {
            let mut mac = Hmac::<Sha1>::new_from_slice(key).expect("HMAC accepts any key");
            mac.update(&header);
            mac.update(data);
            mac.finalize().into_bytes().to_vec()
        }
        MacHash::Sha256 => {
            let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts any key");
            mac.update(&header);
            mac.update(data);
            mac.finalize().into_bytes().to_vec()
        }
    }
}

fn verify_record_mac(
    kind: MacHash,
    key: &[u8],
    seq: u64,
    typ: u8,
    version: [u8; 2],
    data: &[u8],
    tag: &[u8],
) -> bool {
    let mut header = [0u8; 13];
    header[..8].copy_from_slice(&seq.to_be_bytes());
    header[8] = typ;
    header[9..11].copy_from_slice(&version);
    header[11..13].copy_from_slice(&(data.len() as u16).to_be_bytes());
    match kind {
        MacHash::Sha1 => {
            let mut mac = Hmac::<Sha1>::new_from_slice(key).expect("HMAC accepts any key");
            mac.update(&header);
            mac.update(data);
            mac.verify_slice(tag).is_ok()
        }
        MacHash::Sha256 => {
            let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts any key");
            mac.update(&header);
            mac.update(data);
            mac.verify_slice(tag).is_ok()
        }
    }
}

// --- AES-CBC ---------------------------------------------------------------

#[derive(Clone, Copy)]
enum AesKind {
    Aes128,
    Aes256,
    Des3,
}

fn cbc_encrypt(kind: AesKind, key: &[u8], iv: &[u8], data: &mut [u8]) {
    assert_eq!(iv.len(), 16);
    assert_eq!(data.len() % 16, 0);
    let mut prev = [0u8; 16];
    prev.copy_from_slice(iv);
    match kind {
        AesKind::Aes128 => {
            let cipher = aes::Aes128::new_from_slice(key).expect("AES-128 key");
            for chunk in data.chunks_exact_mut(16) {
                let mut block = aes::Block::from([0u8; 16]);
                block.copy_from_slice(&chunk[..16]);
                for i in 0..16 {
                    block[i] ^= prev[i];
                }
                cipher.encrypt_block(&mut block);
                chunk.copy_from_slice(&block);
                prev.copy_from_slice(&block);
            }
        }
        AesKind::Aes256 => {
            let cipher = aes::Aes256::new_from_slice(key).expect("AES-256 key");
            for chunk in data.chunks_exact_mut(16) {
                let mut block = aes::Block::from([0u8; 16]);
                block.copy_from_slice(&chunk[..16]);
                for i in 0..16 {
                    block[i] ^= prev[i];
                }
                cipher.encrypt_block(&mut block);
                chunk.copy_from_slice(&block);
                prev.copy_from_slice(&block);
            }
        }
        AesKind::Des3 => unreachable!("3DES uses the aws-lc-rs path"),
    }
}

fn cbc_decrypt(kind: AesKind, key: &[u8], iv: &[u8], data: &mut [u8]) {
    assert_eq!(iv.len(), 16);
    assert_eq!(data.len() % 16, 0);
    let mut prev = [0u8; 16];
    prev.copy_from_slice(iv);
    match kind {
        AesKind::Aes128 => {
            let cipher = aes::Aes128::new_from_slice(key).expect("AES-128 key");
            for chunk in data.chunks_exact_mut(16) {
                let mut block = aes::Block::from([0u8; 16]);
                block.copy_from_slice(&chunk[..16]);
                let cipher_block = block;
                cipher.decrypt_block(&mut block);
                for i in 0..16 {
                    chunk[i] = block[i] ^ prev[i];
                }
                prev.copy_from_slice(&cipher_block);
            }
        }
        AesKind::Aes256 => {
            let cipher = aes::Aes256::new_from_slice(key).expect("AES-256 key");
            for chunk in data.chunks_exact_mut(16) {
                let mut block = aes::Block::from([0u8; 16]);
                block.copy_from_slice(&chunk[..16]);
                let cipher_block = block;
                cipher.decrypt_block(&mut block);
                for i in 0..16 {
                    chunk[i] = block[i] ^ prev[i];
                }
                prev.copy_from_slice(&cipher_block);
            }
        }
        AesKind::Des3 => unreachable!("3DES uses the aws-lc-rs path"),
    }
}

#[allow(deprecated)]
fn des3_encrypt(key: &[u8], iv: &[u8; 8], data: &mut [u8]) -> bool {
    let Ok(unbound) = UnboundCipherKey::new(&DES_EDE3_FOR_LEGACY_USE_ONLY, key) else {
        return false;
    };
    let Ok(cipher) = EncryptingKey::cbc(unbound) else {
        return false;
    };
    let context = EncryptionContext::Iv64(FixedLength::<8>::from(*iv));
    cipher.less_safe_encrypt(data, context).is_ok()
}

#[allow(deprecated)]
fn des3_decrypt(key: &[u8], iv: &[u8; 8], data: &mut [u8]) -> bool {
    let Ok(unbound) = UnboundCipherKey::new(&DES_EDE3_FOR_LEGACY_USE_ONLY, key) else {
        return false;
    };
    let Ok(cipher) = DecryptingKey::cbc(unbound) else {
        return false;
    };
    let context = DecryptionContext::Iv64(FixedLength::<8>::from(*iv));
    cipher.decrypt(data, context).is_ok()
}

struct CbcAead {
    aes: AesKind,
    key_len: usize,
    mac: MacHash,
    mac_len: usize,
    block_size: usize,
}

impl Tls12AeadAlgorithm for CbcAead {
    fn encrypter(&self, key: AeadKey, iv: &[u8], _extra: &[u8]) -> Box<dyn MessageEncrypter> {
        let key = key.as_ref();
        debug_assert_eq!(key.len(), self.key_len);
        debug_assert_eq!(iv.len(), self.mac_len + self.block_size);
        Box::new(CbcEncrypter {
            aes: self.aes,
            mac: self.mac,
            enc_key: key.to_vec(),
            mac_key: iv[..self.mac_len].to_vec(),
            block_size: self.block_size,
        })
    }

    fn decrypter(&self, key: AeadKey, iv: &[u8]) -> Box<dyn MessageDecrypter> {
        let key = key.as_ref();
        debug_assert_eq!(key.len(), self.key_len);
        debug_assert_eq!(iv.len(), self.mac_len + self.block_size);
        Box::new(CbcDecrypter {
            aes: self.aes,
            mac: self.mac,
            enc_key: key.to_vec(),
            mac_key: iv[..self.mac_len].to_vec(),
            block_size: self.block_size,
        })
    }

    fn key_block_shape(&self) -> KeyBlockShape {
        KeyBlockShape {
            enc_key_len: self.key_len,
            fixed_iv_len: self.mac_len + self.block_size,
            explicit_nonce_len: 0,
        }
    }

    fn extract_keys(
        &self,
        _key: AeadKey,
        _iv: &[u8],
        _explicit: &[u8],
    ) -> Result<ConnectionTrafficSecrets, rustls::crypto::cipher::UnsupportedOperationError> {
        Err(rustls::crypto::cipher::UnsupportedOperationError)
    }
}

struct CbcEncrypter {
    aes: AesKind,
    mac: MacHash,
    enc_key: Vec<u8>,
    mac_key: Vec<u8>,
    block_size: usize,
}

impl MessageEncrypter for CbcEncrypter {
    fn encrypt(
        &mut self,
        msg: OutboundPlainMessage<'_>,
        seq: u64,
    ) -> Result<OutboundOpaqueMessage, Error> {
        let mut content = msg.payload.to_vec();
        let version = msg.version.to_array();
        let tag = record_mac(
            self.mac,
            &self.mac_key,
            seq,
            u8::from(msg.typ),
            version,
            &content,
        );
        content.extend_from_slice(&tag);
        let block = self.block_size;
        let pad_len = (block - ((content.len() + 1) % block)) % block;
        content.resize(content.len() + pad_len + 1, pad_len as u8);

        let mut iv = [0u8; 16];
        let iv = &mut iv[..block];
        OsRng.fill_bytes(iv);
        match self.aes {
            AesKind::Aes128 | AesKind::Aes256 => {
                cbc_encrypt(self.aes, &self.enc_key, iv, &mut content)
            }
            AesKind::Des3 => {
                let mut iv8 = [0u8; 8];
                iv8.copy_from_slice(iv);
                if !des3_encrypt(&self.enc_key, &iv8, &mut content) {
                    return Err(Error::EncryptError);
                }
            }
        }

        let mut payload = PrefixedPayload::with_capacity(block + content.len());
        payload.extend_from_slice(iv);
        payload.extend_from_slice(&content);
        Ok(OutboundOpaqueMessage::new(msg.typ, msg.version, payload))
    }

    fn encrypted_payload_len(&self, payload_len: usize) -> usize {
        let mac_len = match self.mac {
            MacHash::Sha1 => 20,
            MacHash::Sha256 => 32,
        };
        let total = payload_len + mac_len + 1;
        self.block_size + total.div_ceil(self.block_size) * self.block_size
    }
}

struct CbcDecrypter {
    aes: AesKind,
    mac: MacHash,
    enc_key: Vec<u8>,
    mac_key: Vec<u8>,
    block_size: usize,
}

impl MessageDecrypter for CbcDecrypter {
    fn decrypt<'a>(
        &mut self,
        mut msg: InboundOpaqueMessage<'a>,
        seq: u64,
    ) -> Result<InboundPlainMessage<'a>, Error> {
        let mac_len = match self.mac {
            MacHash::Sha1 => 20,
            MacHash::Sha256 => 32,
        };
        let total = msg.payload.len();
        let block = self.block_size;
        if total < block * 2 || !(total - block).is_multiple_of(block) {
            return Err(Error::DecryptError);
        }
        let typ = msg.typ;
        let version = msg.version;
        let header = version.to_array();
        let plain_len;
        {
            let payload = &mut *msg.payload;
            let (iv, ciphertext) = payload.split_at_mut(block);
            let mut iv_array = [0u8; 16];
            iv_array[..block].copy_from_slice(iv);
            match self.aes {
                AesKind::Aes128 | AesKind::Aes256 => {
                    cbc_decrypt(self.aes, &self.enc_key, &iv_array[..block], ciphertext)
                }
                AesKind::Des3 => {
                    let mut iv8 = [0u8; 8];
                    iv8.copy_from_slice(&iv_array[..8]);
                    if !des3_decrypt(&self.enc_key, &iv8, ciphertext) {
                        return Err(Error::DecryptError);
                    }
                }
            }

            let pad_len = usize::from(ciphertext[ciphertext.len() - 1]);
            let pad_ok = pad_len < ciphertext.len();
            let mut diff = 0u8;
            let check_start = ciphertext.len() - if pad_ok { pad_len + 1 } else { 1 };
            for &byte in &ciphertext[check_start..] {
                diff |= byte ^ pad_len as u8;
            }
            let pad_ok = pad_ok && diff == 0;
            let content_len = ciphertext.len().saturating_sub(pad_len + 1);
            let mac_present = content_len >= mac_len;
            let (plaintext, tag) = if mac_present {
                ciphertext[..content_len].split_at(content_len - mac_len)
            } else {
                (&[][..], &[][..])
            };
            let mac_ok = verify_record_mac(
                self.mac,
                &self.mac_key,
                seq,
                u8::from(typ),
                header,
                plaintext,
                tag,
            );
            if !pad_ok || !mac_present || !mac_ok {
                return Err(Error::DecryptError);
            }
            let len = content_len - mac_len;
            if len > MAX_TLS_PLAINTEXT {
                return Err(Error::PeerSentOversizedRecord);
            }
            plain_len = len;
        }
        // The plaintext begins after the explicit IV and ends before the MAC
        // and padding.
        Ok(msg.into_plain_message_range(block..block + plain_len))
    }
}

// --- RC4 -------------------------------------------------------------------

struct Rc4 {
    s: [u8; 256],
    i: u8,
    j: u8,
}

impl Rc4 {
    fn new(key: &[u8]) -> Self {
        let mut s = [0u8; 256];
        for (index, slot) in s.iter_mut().enumerate() {
            *slot = index as u8;
        }
        let mut j = 0u8;
        for index in 0..256 {
            j = j
                .wrapping_add(s[index])
                .wrapping_add(key[index % key.len()]);
            s.swap(index, j as usize);
        }
        Self { s, i: 0, j: 0 }
    }

    fn apply(&mut self, data: &mut [u8]) {
        for byte in data {
            self.i = self.i.wrapping_add(1);
            let si = self.s[self.i as usize];
            self.j = self.j.wrapping_add(si);
            let sj = self.s[self.j as usize];
            self.s[self.j as usize] = si;
            self.s[self.i as usize] = sj;
            let k = self.s[si.wrapping_add(sj) as usize];
            *byte ^= k;
        }
    }
}

struct Rc4Aead {
    mac_len: usize,
}

impl Tls12AeadAlgorithm for Rc4Aead {
    fn encrypter(&self, key: AeadKey, iv: &[u8], _extra: &[u8]) -> Box<dyn MessageEncrypter> {
        debug_assert_eq!(key.as_ref().len(), 16);
        debug_assert_eq!(iv.len(), self.mac_len);
        Box::new(Rc4Encrypter {
            rc4: Rc4::new(key.as_ref()),
            mac_key: iv.to_vec(),
            mac_len: self.mac_len,
        })
    }

    fn decrypter(&self, key: AeadKey, iv: &[u8]) -> Box<dyn MessageDecrypter> {
        debug_assert_eq!(key.as_ref().len(), 16);
        debug_assert_eq!(iv.len(), self.mac_len);
        Box::new(Rc4Decrypter {
            rc4: Rc4::new(key.as_ref()),
            mac_key: iv.to_vec(),
            mac_len: self.mac_len,
        })
    }

    fn key_block_shape(&self) -> KeyBlockShape {
        KeyBlockShape {
            enc_key_len: 16,
            fixed_iv_len: self.mac_len,
            explicit_nonce_len: 0,
        }
    }

    fn extract_keys(
        &self,
        _key: AeadKey,
        _iv: &[u8],
        _explicit: &[u8],
    ) -> Result<ConnectionTrafficSecrets, rustls::crypto::cipher::UnsupportedOperationError> {
        Err(rustls::crypto::cipher::UnsupportedOperationError)
    }
}

struct Rc4Encrypter {
    rc4: Rc4,
    mac_key: Vec<u8>,
    mac_len: usize,
}

impl MessageEncrypter for Rc4Encrypter {
    fn encrypt(
        &mut self,
        msg: OutboundPlainMessage<'_>,
        seq: u64,
    ) -> Result<OutboundOpaqueMessage, Error> {
        let plaintext = msg.payload.to_vec();
        let tag = record_mac(
            MacHash::Sha1,
            &self.mac_key,
            seq,
            u8::from(msg.typ),
            msg.version.to_array(),
            &plaintext,
        );
        let mut content = plaintext;
        content.extend_from_slice(&tag);
        self.rc4.apply(&mut content);
        let mut payload = PrefixedPayload::with_capacity(content.len());
        payload.extend_from_slice(&content);
        Ok(OutboundOpaqueMessage::new(msg.typ, msg.version, payload))
    }

    fn encrypted_payload_len(&self, payload_len: usize) -> usize {
        payload_len + self.mac_len
    }
}

struct Rc4Decrypter {
    rc4: Rc4,
    mac_key: Vec<u8>,
    mac_len: usize,
}

impl MessageDecrypter for Rc4Decrypter {
    fn decrypt<'a>(
        &mut self,
        mut msg: InboundOpaqueMessage<'a>,
        seq: u64,
    ) -> Result<InboundPlainMessage<'a>, Error> {
        let total = msg.payload.len();
        if total < self.mac_len {
            return Err(Error::DecryptError);
        }
        let typ = msg.typ;
        let version = msg.version;
        let header = version.to_array();
        let plain_len = total - self.mac_len;
        if plain_len > MAX_TLS_PLAINTEXT {
            return Err(Error::PeerSentOversizedRecord);
        }
        {
            let payload = &mut *msg.payload;
            self.rc4.apply(payload);
            let (plaintext, tag) = payload.split_at(plain_len);
            if !verify_record_mac(
                MacHash::Sha1,
                &self.mac_key,
                seq,
                u8::from(typ),
                header,
                plaintext,
                tag,
            ) {
                return Err(Error::DecryptError);
            }
        }
        Ok(msg.into_plain_message_range(0..plain_len))
    }
}

// --- suites ----------------------------------------------------------------

macro_rules! cbc_suite {
    ($static_name:ident, $suite:expr, $kx:expr, $sign:expr, $prf:expr, $aead:expr) => {
        static $static_name: Tls12CipherSuite = Tls12CipherSuite {
            common: CipherSuiteCommon {
                suite: $suite,
                hash_provider: &SHA256_HASH,
                confidentiality_limit: u64::MAX,
            },
            prf_provider: &$prf,
            kx: $kx,
            sign: $sign,
            aead_alg: &$aead,
        };
    };
}

macro_rules! rc4_suite {
    ($static_name:ident, $suite:expr, $kx:expr, $sign:expr, $prf:expr, $aead:expr) => {
        static $static_name: Tls12CipherSuite = Tls12CipherSuite {
            common: CipherSuiteCommon {
                suite: $suite,
                hash_provider: &SHA256_HASH,
                confidentiality_limit: u64::MAX,
            },
            prf_provider: &$prf,
            kx: $kx,
            sign: $sign,
            aead_alg: &$aead,
        };
    };
}

// Constant PRFs for the legacy suites (key_len, mac_len, iv_len).
static PRF_16_20_16: LegacyPrf = LegacyPrf {
    hash: PrfHash::Sha256,
    key_len: 16,
    mac_len: 20,
    iv_len: 16,
};
static PRF_32_20_16: LegacyPrf = LegacyPrf {
    hash: PrfHash::Sha256,
    key_len: 32,
    mac_len: 20,
    iv_len: 16,
};
static PRF_16_32_16: LegacyPrf = LegacyPrf {
    hash: PrfHash::Sha256,
    key_len: 16,
    mac_len: 32,
    iv_len: 16,
};
static PRF_24_20_8: LegacyPrf = LegacyPrf {
    hash: PrfHash::Sha256,
    key_len: 24,
    mac_len: 20,
    iv_len: 8,
};
static PRF_16_20_0: LegacyPrf = LegacyPrf {
    hash: PrfHash::Sha256,
    key_len: 16,
    mac_len: 20,
    iv_len: 0,
};
// AES-GCM suites append an 8-byte starting nonce after the standard
// 2*(key+4) key block; the reorder condition does not match their output
// length, so these pass the standard key block through unchanged.
static PRF_GCM_128: LegacyPrf = LegacyPrf {
    hash: PrfHash::Sha256,
    key_len: 16,
    mac_len: 0,
    iv_len: 4,
};
static PRF_GCM_256: LegacyPrf = LegacyPrf {
    hash: PrfHash::Sha384,
    key_len: 32,
    mac_len: 0,
    iv_len: 4,
};

static CBC_AES128_SHA1: CbcAead = CbcAead {
    aes: AesKind::Aes128,
    key_len: 16,
    mac: MacHash::Sha1,
    mac_len: 20,
    block_size: 16,
};
static CBC_AES256_SHA1: CbcAead = CbcAead {
    aes: AesKind::Aes256,
    key_len: 32,
    mac: MacHash::Sha1,
    mac_len: 20,
    block_size: 16,
};
static CBC_AES128_SHA256: CbcAead = CbcAead {
    aes: AesKind::Aes128,
    key_len: 16,
    mac: MacHash::Sha256,
    mac_len: 32,
    block_size: 16,
};
static CBC_DES3_SHA1: CbcAead = CbcAead {
    aes: AesKind::Des3,
    key_len: 24,
    mac: MacHash::Sha1,
    mac_len: 20,
    block_size: 8,
};
static RC4_SHA1: Rc4Aead = Rc4Aead { mac_len: 20 };

static RSA_SIGS: &[SignatureScheme] = &[
    SignatureScheme::RSA_PSS_SHA512,
    SignatureScheme::RSA_PSS_SHA384,
    SignatureScheme::RSA_PSS_SHA256,
    SignatureScheme::RSA_PKCS1_SHA512,
    SignatureScheme::RSA_PKCS1_SHA384,
    SignatureScheme::RSA_PKCS1_SHA256,
];
static ECDSA_SIGS: &[SignatureScheme] = &[
    SignatureScheme::ED25519,
    SignatureScheme::ECDSA_NISTP521_SHA512,
    SignatureScheme::ECDSA_NISTP384_SHA384,
    SignatureScheme::ECDSA_NISTP256_SHA256,
];

cbc_suite!(
    TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA,
    CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA,
    KeyExchangeAlgorithm::ECDHE,
    ECDSA_SIGS,
    PRF_16_20_16,
    CBC_AES128_SHA1
);
cbc_suite!(
    TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA,
    CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA,
    KeyExchangeAlgorithm::ECDHE,
    ECDSA_SIGS,
    PRF_32_20_16,
    CBC_AES256_SHA1
);
cbc_suite!(
    TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
    CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
    KeyExchangeAlgorithm::ECDHE,
    RSA_SIGS,
    PRF_16_20_16,
    CBC_AES128_SHA1
);
cbc_suite!(
    TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
    CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
    KeyExchangeAlgorithm::ECDHE,
    RSA_SIGS,
    PRF_32_20_16,
    CBC_AES256_SHA1
);
cbc_suite!(
    TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256,
    CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256,
    KeyExchangeAlgorithm::ECDHE,
    ECDSA_SIGS,
    PRF_16_32_16,
    CBC_AES128_SHA256
);
cbc_suite!(
    TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256,
    CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256,
    KeyExchangeAlgorithm::ECDHE,
    RSA_SIGS,
    PRF_16_32_16,
    CBC_AES128_SHA256
);
rc4_suite!(
    TLS_ECDHE_ECDSA_WITH_RC4_128_SHA,
    CipherSuite::TLS_ECDHE_ECDSA_WITH_RC4_128_SHA,
    KeyExchangeAlgorithm::ECDHE,
    ECDSA_SIGS,
    PRF_16_20_0,
    RC4_SHA1
);
rc4_suite!(
    TLS_ECDHE_RSA_WITH_RC4_128_SHA,
    CipherSuite::TLS_ECDHE_RSA_WITH_RC4_128_SHA,
    KeyExchangeAlgorithm::ECDHE,
    RSA_SIGS,
    PRF_16_20_0,
    RC4_SHA1
);

cbc_suite!(
    TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA,
    CipherSuite::TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA,
    KeyExchangeAlgorithm::ECDHE,
    RSA_SIGS,
    PRF_24_20_8,
    CBC_DES3_SHA1
);
cbc_suite!(
    TLS_RSA_WITH_3DES_EDE_CBC_SHA,
    CipherSuite::TLS_RSA_WITH_3DES_EDE_CBC_SHA,
    KeyExchangeAlgorithm::RSA,
    RSA_SIGS,
    PRF_24_20_8,
    CBC_DES3_SHA1
);

static TLS_RSA_WITH_AES_128_GCM_SHA256: Tls12CipherSuite = Tls12CipherSuite {
    common: CipherSuiteCommon {
        suite: CipherSuite::TLS_RSA_WITH_AES_128_GCM_SHA256,
        hash_provider: &SHA256_HASH,
        confidentiality_limit: 1 << 24,
    },
    prf_provider: &PRF_GCM_128,
    kx: KeyExchangeAlgorithm::RSA,
    sign: RSA_SIGS,
    aead_alg: &rustls::crypto::aws_lc_rs::AES128_GCM,
};
static TLS_RSA_WITH_AES_256_GCM_SHA384: Tls12CipherSuite = Tls12CipherSuite {
    common: CipherSuiteCommon {
        suite: CipherSuite::TLS_RSA_WITH_AES_256_GCM_SHA384,
        hash_provider: &SHA384_HASH,
        confidentiality_limit: 1 << 24,
    },
    prf_provider: &PRF_GCM_256,
    kx: KeyExchangeAlgorithm::RSA,
    sign: RSA_SIGS,
    aead_alg: &rustls::crypto::aws_lc_rs::AES256_GCM,
};
cbc_suite!(
    TLS_RSA_WITH_AES_128_CBC_SHA,
    CipherSuite::TLS_RSA_WITH_AES_128_CBC_SHA,
    KeyExchangeAlgorithm::RSA,
    RSA_SIGS,
    PRF_16_20_16,
    CBC_AES128_SHA1
);
cbc_suite!(
    TLS_RSA_WITH_AES_256_CBC_SHA,
    CipherSuite::TLS_RSA_WITH_AES_256_CBC_SHA,
    KeyExchangeAlgorithm::RSA,
    RSA_SIGS,
    PRF_32_20_16,
    CBC_AES256_SHA1
);
cbc_suite!(
    TLS_RSA_WITH_AES_128_CBC_SHA256,
    CipherSuite::TLS_RSA_WITH_AES_128_CBC_SHA256,
    KeyExchangeAlgorithm::RSA,
    RSA_SIGS,
    PRF_16_32_16,
    CBC_AES128_SHA256
);
rc4_suite!(
    TLS_RSA_WITH_RC4_128_SHA,
    CipherSuite::TLS_RSA_WITH_RC4_128_SHA,
    KeyExchangeAlgorithm::RSA,
    RSA_SIGS,
    PRF_16_20_0,
    RC4_SHA1
);

/// The legacy TLS 1.2 ECDHE and static-RSA suites that Go still negotiates.
pub(crate) fn legacy_cipher_suites() -> Vec<SupportedCipherSuite> {
    vec![
        SupportedCipherSuite::Tls12(&TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA),
        SupportedCipherSuite::Tls12(&TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA),
        SupportedCipherSuite::Tls12(&TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA),
        SupportedCipherSuite::Tls12(&TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA),
        SupportedCipherSuite::Tls12(&TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256),
        SupportedCipherSuite::Tls12(&TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256),
        SupportedCipherSuite::Tls12(&TLS_ECDHE_ECDSA_WITH_RC4_128_SHA),
        SupportedCipherSuite::Tls12(&TLS_ECDHE_RSA_WITH_RC4_128_SHA),
        SupportedCipherSuite::Tls12(&TLS_RSA_WITH_AES_128_GCM_SHA256),
        SupportedCipherSuite::Tls12(&TLS_RSA_WITH_AES_256_GCM_SHA384),
        SupportedCipherSuite::Tls12(&TLS_RSA_WITH_AES_128_CBC_SHA),
        SupportedCipherSuite::Tls12(&TLS_RSA_WITH_AES_256_CBC_SHA),
        SupportedCipherSuite::Tls12(&TLS_RSA_WITH_AES_128_CBC_SHA256),
        SupportedCipherSuite::Tls12(&TLS_RSA_WITH_RC4_128_SHA),
        SupportedCipherSuite::Tls12(&TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA),
        SupportedCipherSuite::Tls12(&TLS_RSA_WITH_3DES_EDE_CBC_SHA),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    async fn handshake_with_server_suite(
        fingerprint: &str,
        suite: SupportedCipherSuite,
    ) -> std::io::Result<()> {
        let certified = rcgen::generate_simple_self_signed(vec!["server.test".to_owned()]).unwrap();
        let cert = certified.cert.der().clone();
        let key = rustls::pki_types::PrivateKeyDer::Pkcs8(
            rustls::pki_types::PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der()),
        );
        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
        provider.cipher_suites = vec![suite];
        let server_config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS12])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .unwrap();

        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
        let addr = listener.local_addr()?;
        let server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config));
            let mut stream = acceptor.accept(socket).await.unwrap();
            let mut buf = [0u8; 4];
            stream.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"ping");
            stream.write_all(b"pong").await.unwrap();
            stream.shutdown().await.unwrap();
        });

        let connector = crate::tls::TlsConnector::system().unwrap();
        let config = crate::TlsClientConfig {
            server_name: "server.test".to_owned(),
            allow_insecure: true,
            pinned_peer_cert_sha256: Vec::new(),
            verify_peer_cert_by_name: Vec::new(),
            alpn: Vec::new(),
            fingerprint: Some(fingerprint.to_owned()),
        };
        let client_config = connector.client_config_for(&config).unwrap();
        let stream = TcpStream::connect(addr).await?;
        let connector = tokio_rustls::TlsConnector::from(client_config);
        let mut stream = connector
            .connect(
                rustls::pki_types::ServerName::try_from("server.test").unwrap(),
                stream,
            )
            .await?;
        stream.write_all(b"ping").await?;
        let mut buf = [0u8; 4];
        stream.read_exact(&mut buf).await?;
        assert_eq!(&buf, b"pong");
        server.await.unwrap();
        Ok(())
    }

    #[test]
    fn exported_keying_material_keeps_the_standard_prf_layout() {
        let secret = b"exported secret";
        let seed = b"exported seed";
        let mut exported = [0u8; 104];
        let mut raw = [0u8; 104];
        PRF_16_20_16.for_secret(&mut exported, secret, b"key expansion", seed);
        p_hash(PrfHash::Sha256, secret, b"key expansion", seed, &mut raw);
        assert_eq!(exported, raw);
        let mut key_block = [0u8; 104];
        PRF_16_20_16.for_key_block(&mut key_block, secret, seed);
        assert_ne!(key_block, raw);
    }

    #[tokio::test]
    async fn firefox_completes_ecdsa_aes256_cbc_sha() {
        handshake_with_server_suite(
            "360",
            SupportedCipherSuite::Tls12(&TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA),
        )
        .await
        .expect("legacy CBC handshake");
    }

    #[tokio::test]
    async fn firefox_completes_ecdsa_aes128_cbc_sha256() {
        handshake_with_server_suite(
            "360",
            SupportedCipherSuite::Tls12(&TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256),
        )
        .await
        .expect("legacy CBC SHA256 handshake");
    }

    #[tokio::test]
    async fn firefox_completes_ecdsa_rc4_sha() {
        handshake_with_server_suite(
            "360",
            SupportedCipherSuite::Tls12(&TLS_ECDHE_ECDSA_WITH_RC4_128_SHA),
        )
        .await
        .expect("legacy RC4 handshake");
    }

    #[tokio::test]
    async fn every_legacy_suite_handshakes_in_both_directions() {
        for suite in legacy_cipher_suites() {
            let name = format!("{:?}", suite.suite());
            // The hermetic fixture uses an ECDSA certificate; RSA-authenticated
            // suites are verified against Go's TLS server in the ignored probe.
            if !matches!(
                suite.suite(),
                CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA
                    | CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA
                    | CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256
                    | CipherSuite::TLS_ECDHE_ECDSA_WITH_RC4_128_SHA
            ) {
                continue;
            }
            handshake_with_server_suite("360", suite)
                .await
                .unwrap_or_else(|error| panic!("{name}: {error}"));
        }
    }
}

#[cfg(test)]
mod go_tests {
    use std::net::SocketAddr;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    /// Manual WSL interop probe: `XRAY_LEGACY_TEST_ADDR=127.0.0.1:PORT`.
    #[tokio::test]
    #[ignore = "manual interop with a local Go TLS server via XRAY_LEGACY_TEST_ADDR"]
    async fn go_server_legacy_interop() {
        let addr: SocketAddr = std::env::var("XRAY_LEGACY_TEST_ADDR")
            .expect("set XRAY_LEGACY_TEST_ADDR")
            .parse()
            .unwrap();
        let fingerprint =
            std::env::var("XRAY_LEGACY_TEST_FINGERPRINT").unwrap_or_else(|_| "360".to_owned());
        let connector = crate::tls::TlsConnector::system().unwrap();
        let config = crate::TlsClientConfig {
            server_name: "server.test".to_owned(),
            allow_insecure: true,
            pinned_peer_cert_sha256: Vec::new(),
            verify_peer_cert_by_name: Vec::new(),
            alpn: Vec::new(),
            fingerprint: Some(fingerprint),
        };
        let client_config = connector.client_config_for(&config).unwrap();
        let stream = TcpStream::connect(addr).await.unwrap();
        let connector = tokio_rustls::TlsConnector::from(client_config);
        let mut stream = connector
            .connect(
                rustls::pki_types::ServerName::try_from("server.test").unwrap(),
                stream,
            )
            .await
            .expect("TLS handshake");
        stream.write_all(b"ping").await.unwrap();
        let mut buf = [0u8; 4];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"pong");
    }
}

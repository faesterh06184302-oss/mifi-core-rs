// Minimal TLS 1.3 client with XTLS REALITY client authentication.
//
// Scope (tailored to the mifi device / VLESS+REALITY nodes):
//   * TLS 1.3 only, cipher suites TLS_AES_128_GCM_SHA256 (0x1301) and
//     TLS_AES_256_GCM_SHA384 (0x1302); no session tickets, no PSK, no client certs.
//   * Key exchange: X25519MLKEM768 (hybrid, required by current REALITY servers)
//     and plain X25519, sharing one ephemeral X25519 key pair.
//   * REALITY authentication: session_id = AEAD(auth_key, nonce=hello.random[20..32],
//     aad=ClientHello) of [version(3) | 0 | timestamp(4) | short_id(8)];
//     auth_key = HKDF-SHA256(salt=hello.random[..20], ikm=X25519(eph, server_static_pk),
//     info="REALITY", 32). The server proves possession of the node key by replacing
//     the certificate signature with HMAC-SHA512(auth_key, cert_ed25519_pubkey).
//   * Reads one TLS record at a time from the socket so that XTLS Vision's switch
//     to raw (unencrypted-by-outer-TLS) downlink bytes never over-reads.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes128Gcm, Aes256Gcm};
use anyhow::{anyhow, bail, Context, Result};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use ml_kem::array::Array;
use ml_kem::kem::Decapsulate;
use ml_kem::{Ciphertext, EncodedSizeUser, KemCore, MlKem768};
use rand::RngCore;
use sha2::{Digest, Sha256, Sha384};
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use x25519_dalek::{PublicKey, StaticSecret};

const CS_AES_128_GCM_SHA256: u16 = 0x1301;
const CS_AES_256_GCM_SHA384: u16 = 0x1302;
const GROUP_X25519: u16 = 0x001d;
const GROUP_X25519_MLKEM768: u16 = 0x11ec;

const MAX_CIPHERTEXT_RECORD: usize = 16384 + 256;
const MAX_PLAINTEXT_RECORD: usize = 16384;
const MAX_HANDSHAKE_MSG: usize = 1 << 20;

/// Client-side REALITY parameters for one node.
#[derive(Clone)]
pub struct RealityParams {
    pub sni: String,
    pub public_key: [u8; 32],
    pub short_id: Vec<u8>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum HashAlg {
    Sha256,
    Sha384,
}

impl HashAlg {
    fn out_len(self) -> usize {
        match self {
            HashAlg::Sha256 => 32,
            HashAlg::Sha384 => 48,
        }
    }
    fn digest(self, data: &[u8]) -> Vec<u8> {
        match self {
            HashAlg::Sha256 => Sha256::digest(data).to_vec(),
            HashAlg::Sha384 => Sha384::digest(data).to_vec(),
        }
    }
}

enum AeadKey {
    A128(Aes128Gcm),
    A256(Aes256Gcm),
}

impl AeadKey {
    fn new(suite: u16, key: &[u8]) -> Result<Self> {
        let err = |_| anyhow!("invalid AES-GCM key length");
        match suite {
            CS_AES_128_GCM_SHA256 => Ok(AeadKey::A128(Aes128Gcm::new_from_slice(key).map_err(err)?)),
            CS_AES_256_GCM_SHA384 => Ok(AeadKey::A256(Aes256Gcm::new_from_slice(key).map_err(err)?)),
            other => bail!("unsupported cipher suite {other:#06x}"),
        }
    }
    fn seal(&self, nonce: &[u8; 12], aad: &[u8], pt: &[u8]) -> Result<Vec<u8>> {
        let p = Payload { msg: pt, aad };
        match self {
            AeadKey::A128(c) => c.encrypt(nonce.into(), p).map_err(|_| anyhow!("AES-GCM seal failed")),
            AeadKey::A256(c) => c.encrypt(nonce.into(), p).map_err(|_| anyhow!("AES-GCM seal failed")),
        }
    }
    fn open(&self, nonce: &[u8; 12], aad: &[u8], ct: &[u8]) -> Result<Vec<u8>> {
        let p = Payload { msg: ct, aad };
        match self {
            AeadKey::A128(c) => c.decrypt(nonce.into(), p).map_err(|_| anyhow!("AES-GCM open failed (bad tag)")),
            AeadKey::A256(c) => c.decrypt(nonce.into(), p).map_err(|_| anyhow!("AES-GCM open failed (bad tag)")),
        }
    }
}

fn hmac_hash(h: HashAlg, key: &[u8], data: &[u8]) -> Vec<u8> {
    match h {
        HashAlg::Sha256 => {
            let mut m = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("hmac key");
            m.update(data);
            m.finalize().into_bytes().to_vec()
        }
        HashAlg::Sha384 => {
            let mut m = <Hmac<Sha384> as Mac>::new_from_slice(key).expect("hmac key");
            m.update(data);
            m.finalize().into_bytes().to_vec()
        }
    }
}

fn hkdf_extract(h: HashAlg, salt: &[u8], ikm: &[u8]) -> Vec<u8> {
    hmac_hash(h, salt, ikm)
}

fn hkdf_expand(h: HashAlg, prk: &[u8], info: &[u8], len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len + h.out_len());
    let mut t: Vec<u8> = Vec::new();
    let mut counter: u8 = 1;
    while out.len() < len {
        let mut input = Vec::with_capacity(t.len() + info.len() + 1);
        input.extend_from_slice(&t);
        input.extend_from_slice(info);
        input.push(counter);
        t = hmac_hash(h, prk, &input);
        out.extend_from_slice(&t);
        counter = counter.wrapping_add(1);
    }
    out.truncate(len);
    out
}

/// TLS 1.3 HkdfLabel.
fn expand_label(h: HashAlg, secret: &[u8], label: &[u8], context: &[u8], len: usize) -> Vec<u8> {
    if label.len() + 6 > 255 || context.len() > 255 {
        // Happens only with broken call sites.
        return Vec::new();
    }
    let mut info = Vec::with_capacity(2 + 1 + 6 + label.len() + 1 + context.len());
    info.extend_from_slice(&(len as u16).to_be_bytes());
    info.push((6 + label.len()) as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(context.len() as u8);
    info.extend_from_slice(context);
    hkdf_expand(h, secret, &info, len)
}

fn finished_mac(h: HashAlg, base_secret: &[u8], transcript_hash: &[u8]) -> Vec<u8> {
    let finished_key = expand_label(h, base_secret, b"finished", b"", h.out_len());
    hmac_hash(h, &finished_key, transcript_hash)
}

fn nonce_xor(iv: &[u8; 12], seq: u64) -> [u8; 12] {
    let mut n = *iv;
    let s = seq.to_be_bytes();
    for i in 0..8 {
        n[4 + i] ^= s[i];
    }
    n
}

fn put_u16(v: &mut Vec<u8>, x: u16) {
    v.extend_from_slice(&x.to_be_bytes());
}

fn push_ext(v: &mut Vec<u8>, typ: u16, data: &[u8]) {
    put_u16(v, typ);
    put_u16(v, data.len() as u16);
    v.extend_from_slice(data);
}

fn u24(b: &[u8]) -> usize {
    ((b[0] as usize) << 16) | ((b[1] as usize) << 8) | b[2] as usize
}

fn push_u24(v: &mut Vec<u8>, x: usize) {
    v.push((x >> 16) as u8);
    v.push((x >> 8) as u8);
    v.push(x as u8);
}

const XRAY_CLIENT_VERSION: [u8; 3] = [26, 12, 22];

struct ClientHello {
    msg: Vec<u8>,
    random: [u8; 32],
    session_id_off: usize,
}

/// Build a Chrome-like TLS 1.3 ClientHello with X25519MLKEM768 + X25519 key shares.
/// `session_id` is left zeroed; the REALITY AEAD ciphertext is patched in later.
fn build_client_hello(sni: &str, x25519_pub: &[u8; 32], mlkem_ek: &[u8]) -> ClientHello {
    let mut random = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut random);

    let mut body = Vec::with_capacity(1800);
    put_u16(&mut body, 0x0303); // legacy_version
    body.extend_from_slice(&random);
    body.push(32); // legacy_session_id length
    let session_id_body_off = body.len();
    body.extend_from_slice(&[0u8; 32]);
    // cipher_suites
    put_u16(&mut body, 4);
    put_u16(&mut body, CS_AES_128_GCM_SHA256);
    put_u16(&mut body, CS_AES_256_GCM_SHA384);
    // legacy_compression_methods
    body.push(1);
    body.push(0);

    let mut exts = Vec::with_capacity(1600);
    // server_name
    {
        let host = sni.as_bytes();
        let mut d = Vec::with_capacity(host.len() + 5);
        put_u16(&mut d, (host.len() + 3) as u16);
        d.push(0);
        put_u16(&mut d, host.len() as u16);
        d.extend_from_slice(host);
        push_ext(&mut exts, 0x0000, &d);
    }
    // supported_groups: X25519MLKEM768, X25519, secp256r1
    {
        let mut d = Vec::new();
        put_u16(&mut d, 6);
        put_u16(&mut d, GROUP_X25519_MLKEM768);
        put_u16(&mut d, GROUP_X25519);
        put_u16(&mut d, 0x0017);
        push_ext(&mut exts, 0x000a, &d);
    }
    // signature_algorithms
    {
        let algs: [u16; 9] = [0x0807, 0x0403, 0x0503, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601];
        let mut d = Vec::new();
        put_u16(&mut d, (algs.len() * 2) as u16);
        for a in algs {
            put_u16(&mut d, a);
        }
        push_ext(&mut exts, 0x000d, &d);
    }
    // supported_versions: TLS 1.3
    push_ext(&mut exts, 0x002b, &[0x02, 0x03, 0x04]);
    // key_share: hybrid first, then plain X25519 with the same key
    {
        let mut entries = Vec::with_capacity(1300);
        put_u16(&mut entries, GROUP_X25519_MLKEM768);
        put_u16(&mut entries, (mlkem_ek.len() + 32) as u16);
        entries.extend_from_slice(mlkem_ek);
        entries.extend_from_slice(x25519_pub);
        put_u16(&mut entries, GROUP_X25519);
        put_u16(&mut entries, 32);
        entries.extend_from_slice(x25519_pub);
        let mut d = Vec::new();
        put_u16(&mut d, entries.len() as u16);
        d.extend_from_slice(&entries);
        push_ext(&mut exts, 0x0033, &d);
    }
    // psk_key_exchange_modes: psk_dhe_ke
    push_ext(&mut exts, 0x002d, &[0x01, 0x01]);
    // session_ticket (empty, browser-like)
    push_ext(&mut exts, 0x0023, &[]);
    // ALPN: h2, http/1.1
    {
        let protos: [&[u8]; 2] = [b"h2", b"http/1.1"];
        let list_len: usize = protos.iter().map(|p| p.len() + 1).sum();
        let mut d = Vec::new();
        put_u16(&mut d, list_len as u16);
        for p in protos {
            d.push(p.len() as u8);
            d.extend_from_slice(p);
        }
        push_ext(&mut exts, 0x0010, &d);
    }
    // record_size_limit
    push_ext(&mut exts, 0x001c, &[0x40, 0x01]);
    // extended_master_secret (empty)
    push_ext(&mut exts, 0x0017, &[]);

    put_u16(&mut body, exts.len() as u16);
    body.extend_from_slice(&exts);

    let mut msg = Vec::with_capacity(4 + body.len());
    msg.push(0x01); // client_hello
    push_u24(&mut msg, body.len());
    msg.extend_from_slice(&body);
    ClientHello { msg, random, session_id_off: 4 + session_id_body_off }
}

/// Compute the REALITY session_id for `hello` (in place) and return the auth key.
fn apply_reality_auth(hello: &mut [u8], session_id_off: usize, random: &[u8; 32], eph: &StaticSecret, params: &RealityParams) -> Result<[u8; 32]> {
    let server_pub = PublicKey::from(params.public_key);
    let shared = eph.diffie_hellman(&server_pub);
    let hk = Hkdf::<Sha256>::new(Some(&random[..20]), shared.as_bytes());
    let mut auth_key = [0u8; 32];
    hk.expand(b"REALITY", &mut auth_key).map_err(|_| anyhow!("REALITY hkdf expand"))?;

    let mut pt = [0u8; 16];
    pt[0..3].copy_from_slice(&XRAY_CLIENT_VERSION);
    pt[3] = 0;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as u32)
        .unwrap_or(0);
    pt[4..8].copy_from_slice(&now.to_be_bytes());
    let sid_len = params.short_id.len().min(8);
    pt[8..8 + sid_len].copy_from_slice(&params.short_id[..sid_len]);

    let nonce: [u8; 12] = random[20..32].try_into().unwrap();
    let gcm = Aes256Gcm::new_from_slice(&auth_key).map_err(|_| anyhow!("bad auth key"))?;
    // AAD is the ClientHello message with the zeroed session_id placeholder.
    let ct = gcm
        .encrypt((&nonce).into(), Payload { msg: &pt, aad: &hello[..] })
        .map_err(|_| anyhow!("REALITY session id encrypt failed"))?;
    if ct.len() != 32 {
        bail!("unexpected REALITY session id length {}", ct.len());
    }
    hello[session_id_off..session_id_off + 32].copy_from_slice(&ct);
    Ok(auth_key)
}

/// Minimal DER helper: read one TLV at `off`, return (tag, content slice).
fn der_next<'a>(data: &'a [u8], off: &mut usize) -> Result<(u8, &'a [u8])> {
    if *off + 2 > data.len() {
        bail!("der truncated");
    }
    let tag = data[*off];
    let mut p = *off + 1;
    let first = data[p];
    p += 1;
    let len: usize = if first & 0x80 == 0 {
        first as usize
    } else {
        let n = (first & 0x7f) as usize;
        if n == 0 || n > 3 || p + n > data.len() {
            bail!("der bad length");
        }
        let mut l = 0usize;
        for _ in 0..n {
            l = (l << 8) | data[p] as usize;
            p += 1;
        }
        l
    };
    if p + len > data.len() {
        bail!("der truncated content");
    }
    *off = p + len;
    Ok((tag, &data[p..p + len]))
}

/// Extract (ed25519 public key, signature bytes) from a DER certificate's
/// SubjectPublicKeyInfo and signatureValue.
fn cert_ed25519_pub_and_sig(cert: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
    let mut off = 0usize;
    let (tag, outer) = der_next(cert, &mut off)?;
    if tag != 0x30 {
        bail!("cert: not a SEQUENCE");
    }
    let mut o = 0usize;
    let (t_tbs, tbs) = der_next(outer, &mut o)?;
    if t_tbs != 0x30 {
        bail!("cert: tbs not a SEQUENCE");
    }
    let (_t_alg, _alg) = der_next(outer, &mut o)?;
    let (t_sig, sig) = der_next(outer, &mut o)?;
    if t_sig != 0x03 || sig.is_empty() {
        bail!("cert: signatureValue missing");
    }
    let sig_bytes = sig[1..].to_vec(); // skip unused-bit count byte
    // Walk TBSCertificate children to find SubjectPublicKeyInfo.
    let mut p = 0usize;
    let (mut tag, mut content) = der_next(tbs, &mut p)?;
    if tag == 0xa0 {
        // [0] EXPLICIT version
        let (t2, c2) = der_next(tbs, &mut p)?;
        tag = t2;
        content = c2;
    }
    let _serial = content;
    // after serial: signature, issuer, validity, subject, subjectPublicKeyInfo
    for _ in 0..4 {
        let _ = der_next(tbs, &mut p)?;
    }
    let (t_spki, spki) = der_next(tbs, &mut p)?;
    if t_spki != 0x30 {
        bail!("cert: SPKI not a SEQUENCE");
    }
    let mut s = 0usize;
    let (_t_alg2, _alg2) = der_next(spki, &mut s)?;
    let (t_pub, pub_bs) = der_next(spki, &mut s)?;
    if t_pub != 0x03 || pub_bs.is_empty() {
        bail!("cert: subjectPublicKey missing");
    }
    let pub_bytes = pub_bs[1..].to_vec(); // skip unused-bit count
    Ok((pub_bytes, sig_bytes))
}

fn verify_reality_cert(auth_key: &[u8; 32], certs: &[Vec<u8>]) -> Result<()> {
    let cert = certs.first().ok_or_else(|| anyhow!("server sent no certificate"))?;
    let (pub_key, sig) = cert_ed25519_pub_and_sig(cert).with_context(|| "parse server certificate")?;
    if pub_key.len() != 32 || sig.len() != 64 {
        bail!(
            "REALITY authentication failed: server presented an ordinary certificate              (check reality-opts public-key / short-id / servername, or the node is unreachable)"
        );
    }
    let mut m = <Hmac<sha2::Sha512> as Mac>::new_from_slice(auth_key).expect("hmac key");
    m.update(&pub_key);
    let expected = m.finalize().into_bytes();
    if expected.as_slice() != sig.as_slice() {
        bail!("REALITY authentication failed: certificate signature does not match the node key");
    }
    Ok(())
}

struct ServerHello {
    cipher: u16,
    group: u16,
    key_share: Vec<u8>,
}

fn parse_server_hello(msg: &[u8]) -> Result<ServerHello> {
    if msg.len() < 4 || msg[0] != 0x02 {
        bail!("not a ServerHello");
    }
    let len = u24(&msg[1..4]);
    if 4 + len > msg.len() {
        bail!("truncated ServerHello");
    }
    let b = &msg[4..4 + len];
    if b.len() < 2 + 32 + 1 {
        bail!("short ServerHello");
    }
    // HRR check
    if &b[2..34] == &[0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91, 0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c] {
        bail!("HelloRetryRequest is not supported");
    }
    let sid_len = b[34] as usize;
    let mut p = 35 + sid_len;
    if p + 3 > b.len() {
        bail!("truncated ServerHello body");
    }
    let cipher = u16::from_be_bytes([b[p], b[p + 1]]);
    p += 2;
    if b[p] != 0 {
        bail!("bad compression method");
    }
    p += 1;
    if p + 2 > b.len() {
        bail!("no extensions in ServerHello");
    }
    let ext_len = u16::from_be_bytes([b[p], b[p + 1]]) as usize;
    p += 2;
    if p + ext_len > b.len() {
        bail!("truncated ServerHello extensions");
    }
    let exts = &b[p..p + ext_len];
    let mut q = 0usize;
    let mut group = 0u16;
    let mut key_share: Option<Vec<u8>> = None;
    let mut tls13 = false;
    while q + 4 <= exts.len() {
        let typ = u16::from_be_bytes([exts[q], exts[q + 1]]);
        let l = u16::from_be_bytes([exts[q + 2], exts[q + 3]]) as usize;
        q += 4;
        if q + l > exts.len() {
            bail!("truncated ServerHello extension");
        }
        let d = &exts[q..q + l];
        q += l;
        match typ {
            0x002b => {
                if d.len() == 2 && d == [0x03, 0x04] {
                    tls13 = true;
                } else {
                    bail!("server did not select TLS 1.3");
                }
            }
            0x0033 => {
                if d.len() < 4 {
                    bail!("short key_share in ServerHello");
                }
                group = u16::from_be_bytes([d[0], d[1]]);
                let kl = u16::from_be_bytes([d[2], d[3]]) as usize;
                if 4 + kl > d.len() {
                    bail!("truncated key_share in ServerHello");
                }
                key_share = Some(d[4..4 + kl].to_vec());
            }
            _ => {}
        }
    }
    if !tls13 {
        bail!("server did not negotiate TLS 1.3");
    }
    let key_share = key_share.ok_or_else(|| anyhow!("ServerHello has no key_share"))?;
    Ok(ServerHello { cipher, group, key_share })
}

/// Parse a TLS 1.3 Certificate handshake message; returns DER certificates.
/// struct Certificate { opaque certificate_request_context<0..2^8-1>;
///                      CertificateEntry certificate_list<0..2^24-1>; }
fn parse_certificates(msg: &[u8]) -> Result<Vec<Vec<u8>>> {
    if msg.len() < 4 + 4 || msg[0] != 0x0b {
        bail!("not a Certificate message");
    }
    let body = &msg[4..];
    let ctx_len = body[0] as usize;
    let lp = 1 + ctx_len;
    if lp + 3 > body.len() {
        bail!("truncated certificate_list length");
    }
    let list_len = u24(&body[lp..lp + 3]);
    let mut p = lp + 3;
    let end = p.checked_add(list_len).ok_or_else(|| anyhow!("certificate list overflow"))?;
    if end > body.len() {
        bail!("truncated certificate list");
    }
    let mut out = Vec::new();
    while p < end {
        if p + 3 > end {
            bail!("truncated certificate entry length");
        }
        let cl = u24(&body[p..p + 3]);
        p += 3;
        if p + cl > end {
            bail!("truncated certificate entry");
        }
        out.push(body[p..p + cl].to_vec());
        p += cl;
        // per-entry extensions<0..2^16-1>
        if p + 2 > end {
            bail!("truncated certificate entry extensions length");
        }
        let el = u16::from_be_bytes([body[p], body[p + 1]]) as usize;
        p += 2;
        if p + el > end {
            bail!("truncated certificate entry extensions");
        }
        p += el;
    }
    Ok(out)
}

/// Strip TLSInnerPlaintext trailing zero padding and trailing inner content type.
fn strip_inner(pt: &[u8]) -> Result<(u8, &[u8])> {
    let mut end = pt.len();
    while end > 0 && pt[end - 1] == 0 {
        end -= 1;
    }
    if end == 0 {
        bail!("empty TLSInnerPlaintext");
    }
    Ok((pt[end - 1], &pt[..end - 1]))
}

async fn read_raw_record(sock: &mut TcpStream) -> Result<([u8; 5], Vec<u8>)> {
    let mut hdr = [0u8; 5];
    sock.read_exact(&mut hdr).await.context("read TLS record header")?;
    let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
    if len > MAX_CIPHERTEXT_RECORD {
        bail!("TLS record too large: {len}");
    }
    let mut body = vec![0u8; len];
    sock.read_exact(&mut body).await.context("read TLS record body")?;
    Ok((hdr, body))
}

async fn write_plain_record(sock: &mut TcpStream, typ: u8, version: [u8; 2], body: &[u8]) -> Result<()> {
    let mut rec = Vec::with_capacity(5 + body.len());
    rec.push(typ);
    rec.extend_from_slice(&version);
    put_u16(&mut rec, body.len() as u16);
    rec.extend_from_slice(body);
    sock.write_all(&rec).await?;
    sock.flush().await?;
    Ok(())
}

/// A TLS 1.3 connection (post-handshake) over TCP.
pub struct Tls13Stream {
    sock: TcpStream,
    read_key: AeadKey,
    read_iv: [u8; 12],
    read_seq: u64,
    write_key: AeadKey,
    write_iv: [u8; 12],
    write_seq: u64,
    splice_flag: Arc<AtomicBool>,
    write_raw_flag: Arc<AtomicBool>,
    spliced: bool,
    plain: Vec<u8>,
    plain_off: usize,
    hdr: [u8; 5],
    hdr_filled: usize,
    rec_len: usize,
    rec_buf: Vec<u8>,
    rec_filled: usize,
    out_pending: Vec<u8>,
    out_pos: usize,
    out_user_len: usize,
}

impl Tls13Stream {
    /// Shared flag: when set, reads bypass the outer TLS layer (XTLS Vision splice).
    pub fn splice_flag(&self) -> Arc<AtomicBool> {
        self.splice_flag.clone()
    }

    /// Shared flag: when set, writes bypass the outer TLS layer (XTLS Vision
    /// uplink splice: after the client's CMD_PADDING_DIRECT frame the server
    /// reads raw inner-TLS records from the TCP connection).
    pub fn write_raw_flag(&self) -> Arc<AtomicBool> {
        self.write_raw_flag.clone()
    }

    fn make_record(&mut self, inner_type: u8, content: &[u8]) -> Result<Vec<u8>> {
        let pt_len = content.len() + 1;
        let ct_len = pt_len + 16;
        let mut hdr = [0x17u8, 0x03, 0x03, 0, 0];
        hdr[3] = (ct_len >> 8) as u8;
        hdr[4] = ct_len as u8;
        let mut pt = Vec::with_capacity(pt_len);
        pt.extend_from_slice(content);
        pt.push(inner_type);
        let nonce = nonce_xor(&self.write_iv, self.write_seq);
        self.write_seq = self.write_seq.wrapping_add(1);
        let ct = self.write_key.seal(&nonce, &hdr, &pt)?;
        let mut out = Vec::with_capacity(5 + ct.len());
        out.extend_from_slice(&hdr);
        out.extend_from_slice(&ct);
        Ok(out)
    }
}

fn poll_drain_out(this: &mut Tls13Stream, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
    while this.out_pos < this.out_pending.len() {
        match Pin::new(&mut this.sock).poll_write(cx, &this.out_pending[this.out_pos..]) {
            Poll::Ready(Ok(0)) => return Poll::Ready(Err(io::Error::new(io::ErrorKind::WriteZero, "tls write zero"))),
            Poll::Ready(Ok(n)) => this.out_pos += n,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => return Poll::Pending,
        }
    }
    Poll::Ready(Ok(()))
}

impl AsyncRead for Tls13Stream {
    fn poll_read(self: Pin<&mut Self>, cx: &mut TaskContext<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if this.plain_off < this.plain.len() {
                let avail = this.plain.len() - this.plain_off;
                let n = avail.min(buf.remaining());
                buf.put_slice(&this.plain[this.plain_off..this.plain_off + n]);
                this.plain_off += n;
                if this.plain_off >= this.plain.len() {
                    this.plain.clear();
                    this.plain_off = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if !this.spliced && this.splice_flag.load(Ordering::Acquire) {
                // XTLS Vision: the server left the outer TLS layer; from now on
                // read raw bytes straight from the socket.
                this.spliced = true;
                this.hdr_filled = 0;
                this.rec_len = 0;
                this.rec_filled = 0;
            }
            if this.spliced {
                return Pin::new(&mut this.sock).poll_read(cx, buf);
            }
            // Read exactly one TLS record (header then body) with no over-read.
            if this.rec_len == 0 {
                while this.hdr_filled < 5 {
                    let mut rb = ReadBuf::new(&mut this.hdr[this.hdr_filled..]);
                    match Pin::new(&mut this.sock).poll_read(cx, &mut rb) {
                        Poll::Ready(Ok(())) => {
                            let n = rb.filled().len();
                            if n == 0 {
                                return Poll::Ready(Ok(())); // clean EOF
                            }
                            this.hdr_filled += n;
                        }
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Pending => return Poll::Pending,
                    }
                }
                let typ = this.hdr[0];
                let l = u16::from_be_bytes([this.hdr[3], this.hdr[4]]) as usize;
                if typ == 0x14 {
                    // compatibility ChangeCipherSpec
                    this.hdr_filled = 0;
                    continue;
                }
                if typ != 0x17 || l < 17 || l > MAX_CIPHERTEXT_RECORD {
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, format!("unexpected TLS record type {typ:#x} len {l}"))));
                }
                this.rec_len = l;
                this.rec_buf.clear();
                this.rec_buf.resize(l, 0);
                this.rec_filled = 0;
            }
            while this.rec_filled < this.rec_len {
                let mut rb = ReadBuf::new(&mut this.rec_buf[this.rec_filled..]);
                match Pin::new(&mut this.sock).poll_read(cx, &mut rb) {
                    Poll::Ready(Ok(())) => {
                        let n = rb.filled().len();
                        if n == 0 {
                            return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                        }
                        this.rec_filled += n;
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => return Poll::Pending,
                }
            }
            let hdr = this.hdr;
            let nonce = nonce_xor(&this.read_iv, this.read_seq);
            this.read_seq = this.read_seq.wrapping_add(1);
            // Decrypt in place from rec_buf and keep its capacity for the next
            // record (previously a fresh ~16 KB Vec was allocated per record).
            let pt = match this.read_key.open(&nonce, &hdr, &this.rec_buf) {
                Ok(p) => p,
                Err(e) => return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, format!("TLS decrypt: {e:#}")))),
            };
            this.hdr_filled = 0;
            this.rec_len = 0;
            this.rec_filled = 0;
            this.rec_buf.clear();
            let (inner_type, content) = match strip_inner(&pt) {
                Ok(v) => v,
                Err(e) => return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, format!("{e:#}")))),
            };
            match inner_type {
                0x17 => {
                    this.plain.extend_from_slice(content);
                }
                0x16 => { /* post-handshake message (NewSessionTicket); ignored */ }
                0x15 => {
                    // alert: treat as EOF
                    return Poll::Ready(Ok(()));
                }
                _ => { /* ignore unknown inner types */ }
            }
            let _ = MAX_PLAINTEXT_RECORD;
        }
    }
}

impl AsyncWrite for Tls13Stream {
    fn poll_write(self: Pin<&mut Self>, cx: &mut TaskContext<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.write_raw_flag.load(Ordering::Acquire) && this.out_pos >= this.out_pending.len() && this.out_pending.is_empty() {
            // XTLS Vision uplink splice: raw writes straight to the TCP socket.
            return Pin::new(&mut this.sock).poll_write(cx, buf);
        }
        loop {
            if this.out_pos < this.out_pending.len() || !this.out_pending.is_empty() {
                match poll_drain_out(this, cx) {
                    Poll::Ready(Ok(())) => {
                        let a = this.out_user_len;
                        this.out_pending.clear();
                        this.out_pos = 0;
                        this.out_user_len = 0;
                        return Poll::Ready(Ok(a));
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => return Poll::Pending,
                }
            }
            if buf.is_empty() {
                return Poll::Ready(Ok(0));
            }
            let take = buf.len().min(MAX_PLAINTEXT_RECORD);
            let rec = match this.make_record(0x17, &buf[..take]) {
                Ok(r) => r,
                Err(e) => return Poll::Ready(Err(io::Error::other(format!("{e:#}")))),
            };
            this.out_pending = rec;
            this.out_pos = 0;
            this.out_user_len = take;
            // loop around to send it
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.write_raw_flag.load(Ordering::Acquire) && this.out_pending.is_empty() {
            return Pin::new(&mut this.sock).poll_flush(cx);
        }
        match poll_drain_out(this, cx) {
            Poll::Ready(Ok(())) => {
                this.out_pending.clear();
                this.out_pos = 0;
                this.out_user_len = 0;
                Pin::new(&mut this.sock).poll_flush(cx)
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.write_raw_flag.load(Ordering::Acquire) && this.out_pending.is_empty() {
            return Pin::new(&mut this.sock).poll_shutdown(cx);
        }
        match poll_drain_out(this, cx) {
            Poll::Ready(Ok(())) => {
                this.out_pending.clear();
                this.out_pos = 0;
                this.out_user_len = 0;
                Pin::new(&mut this.sock).poll_shutdown(cx)
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }
}

/// Perform the REALITY TLS 1.3 handshake over `sock`. On success `sock` must
/// not have been written to or read from before.
pub async fn reality_connect(mut sock: TcpStream, params: &RealityParams) -> Result<Tls13Stream> {
    if params.short_id.len() > 8 {
        bail!("REALITY short-id too long");
    }
    if params.sni.is_empty() {
        bail!("REALITY requires servername (SNI)");
    }
    // One ephemeral X25519 key pair is used for REALITY auth and both key shares.
    let (eph, eph_pub, ml_dk, ek_bytes) = {
        let mut rng = rand::thread_rng();
        let eph = StaticSecret::random_from_rng(&mut rng);
        let eph_pub = PublicKey::from(&eph);
        let (ml_dk, ml_ek) = MlKem768::generate(&mut rng);
        (eph, eph_pub, ml_dk, ml_ek.as_bytes().to_vec())
    };
    if ek_bytes.len() != 1184 {
        bail!("unexpected ML-KEM-768 encapsulation key length {}", ek_bytes.len());
    }
    let hello = build_client_hello(&params.sni, eph_pub.as_bytes(), ek_bytes.as_slice());
    let mut ch = hello.msg;
    let auth_key = apply_reality_auth(&mut ch, hello.session_id_off, &hello.random, &eph, params)?;
    // Send ClientHello as a plaintext handshake record.
    write_plain_record(&mut sock, 0x16, [0x03, 0x01], &ch).await?;
    let mut transcript: Vec<u8> = ch;

    // Read ServerHello (skip any compatibility CCS records).
    let mut pending_hs: Vec<u8> = Vec::new();
    let sh_msg: Vec<u8> = loop {
        let (hdr, body) = read_raw_record(&mut sock).await?;
        if hdr[0] == 0x14 {
            continue;
        }
        if hdr[0] != 0x16 {
            bail!("expected ServerHello, got record type {:#x}", hdr[0]);
        }
        pending_hs.extend_from_slice(&body);
        if pending_hs.len() < 4 {
            bail!("short ServerHello");
        }
        let l = u24(&pending_hs[1..4]) + 4;
        if pending_hs.len() < l {
            bail!("truncated ServerHello record");
        }
        let msg: Vec<u8> = pending_hs.drain(..l).collect();
        break msg;
    };
    transcript.extend_from_slice(&sh_msg);
    let sh = parse_server_hello(&sh_msg)?;

    // Complete key exchange.
    let dhe: Vec<u8> = match sh.group {
        GROUP_X25519_MLKEM768 => {
            if sh.key_share.len() < 32 + 32 {
                bail!("short X25519MLKEM768 key exchange");
            }
            let split = sh.key_share.len() - 32;
            let (ct_bytes, peer_x) = sh.key_share.split_at(split);
            let ct_arr: Ciphertext<MlKem768> = Array::try_from(ct_bytes).map_err(|_| anyhow!("bad ML-KEM ciphertext length {}", ct_bytes.len()))?;
            let ss_ml = ml_dk.decapsulate(&ct_arr).map_err(|_| anyhow!("ML-KEM-768 decapsulation failed"))?;
            let peer = <[u8; 32]>::try_from(peer_x).map_err(|_| anyhow!("bad x25519 key share"))?;
            let ss_x = eph.diffie_hellman(&PublicKey::from(peer));
            let mut v = Vec::with_capacity(ss_ml.len() + 32);
            v.extend_from_slice(ss_ml.as_slice());
            v.extend_from_slice(ss_x.as_bytes());
            v
        }
        GROUP_X25519 => {
            let peer = <[u8; 32]>::try_from(sh.key_share.as_slice()).map_err(|_| anyhow!("bad x25519 key share"))?;
            let ss_x = eph.diffie_hellman(&PublicKey::from(peer));
            ss_x.as_bytes().to_vec()
        }
        other => bail!("unsupported key exchange group {other:#06x}"),
    };

    let h = match sh.cipher {
        CS_AES_128_GCM_SHA256 => HashAlg::Sha256,
        CS_AES_256_GCM_SHA384 => HashAlg::Sha384,
        other => bail!("unsupported cipher suite {other:#06x}"),
    };
    let hash_len = h.out_len();
    let key_len = if sh.cipher == CS_AES_128_GCM_SHA256 { 16 } else { 32 };

    // TLS 1.3 key schedule.
    let empty_hash = h.digest(b"");
    let zeros = vec![0u8; hash_len];
    // RFC 8446 7.1: HKDF-Extract(0, 0) uses Hash.length zero bytes as IKM.
    let early_secret = hkdf_extract(h, &zeros, &zeros);
    let derived1 = expand_label(h, &early_secret, b"derived", &empty_hash, hash_len);
    let handshake_secret = hkdf_extract(h, &derived1, &dhe);
    let th_sh = h.digest(&transcript);
    let c_hs = expand_label(h, &handshake_secret, b"c hs traffic", &th_sh, hash_len);
    let s_hs = expand_label(h, &handshake_secret, b"s hs traffic", &th_sh, hash_len);

    let c_hs_key = expand_label(h, &c_hs, b"key", b"", key_len);
    let c_hs_iv: [u8; 12] = expand_label(h, &c_hs, b"iv", b"", 12).try_into().map_err(|_| anyhow!("iv"))?;
    let s_hs_key = expand_label(h, &s_hs, b"key", b"", key_len);
    let s_hs_iv: [u8; 12] = expand_label(h, &s_hs, b"iv", b"", 12).try_into().map_err(|_| anyhow!("iv"))?;

    let rd_key = AeadKey::new(sh.cipher, &s_hs_key)?;
    let mut rd_seq: u64 = 0;

    // Server flight: EncryptedExtensions, Certificate, CertificateVerify, Finished.
    let mut certs: Vec<Vec<u8>> = Vec::new();
    let mut server_finished = false;
    while !server_finished {
        if pending_hs.len() >= 4 {
            let l = u24(&pending_hs[1..4]) + 4;
            if pending_hs.len() >= l {
                bail!("unexpected plaintext handshake message after ServerHello");
            }
        }
        let (hdr, body) = read_raw_record(&mut sock).await?;
        if hdr[0] == 0x14 {
            continue;
        }
        if hdr[0] != 0x17 {
            bail!("unexpected record type {:#x} during server flight", hdr[0]);
        }
        let nonce = nonce_xor(&s_hs_iv, rd_seq);
        rd_seq += 1;
        let pt = rd_key
            .open(&nonce, &hdr, &body)
            .with_context(|| "decrypt server handshake record")?;
        let (inner_type, content) = strip_inner(&pt)?;
        match inner_type {
            0x16 => pending_hs.extend_from_slice(content),
            other => bail!("unexpected inner content type {other:#x} in server flight"),
        }
        loop {
            if pending_hs.len() < 4 {
                break;
            }
            let msg_len = u24(&pending_hs[1..4]);
            if msg_len > MAX_HANDSHAKE_MSG {
                bail!("handshake message too large");
            }
            if pending_hs.len() < 4 + msg_len {
                break;
            }
            let msg: Vec<u8> = pending_hs.drain(..4 + msg_len).collect();
            match msg[0] {
                0x08 => {
                    // EncryptedExtensions
                    transcript.extend_from_slice(&msg);
                }
                0x0b => {
                    transcript.extend_from_slice(&msg);
                    certs = parse_certificates(&msg)?;
                }
                0x0f => {
                    // CertificateVerify: authenticity of the node key is proven by
                    // the REALITY certificate signature check below.
                    transcript.extend_from_slice(&msg);
                }
                0x14 => {
                    let th = h.digest(&transcript);
                    let expected = finished_mac(h, &s_hs, &th);
                    if msg.len() != 4 + hash_len || expected.as_slice() != &msg[4..] {
                        bail!("server Finished verify_data mismatch");
                    }
                    transcript.extend_from_slice(&msg);
                    server_finished = true;
                }
                0x04 => { /* NewSessionTicket, unlikely here */ }
                other => {
                    bail!("unexpected handshake message type {other:#x} in server flight");
                }
            }
        }
    }

    // REALITY: authenticate the server (cert signature = HMAC-SHA512(auth_key, ed25519 pub)).
    verify_reality_cert(&auth_key, &certs).with_context(|| "REALITY server verification")?;

    // Application traffic secrets (transcript through server Finished).
    let derived2 = expand_label(h, &handshake_secret, b"derived", &empty_hash, hash_len);
    let master = hkdf_extract(h, &derived2, &zeros);
    let th_sf = h.digest(&transcript);
    let c_ap = expand_label(h, &master, b"c ap traffic", &th_sf, hash_len);
    let s_ap = expand_label(h, &master, b"s ap traffic", &th_sf, hash_len);
    let c_ap_key = expand_label(h, &c_ap, b"key", b"", key_len);
    let c_ap_iv: [u8; 12] = expand_label(h, &c_ap, b"iv", b"", 12).try_into().map_err(|_| anyhow!("iv"))?;
    let s_ap_key = expand_label(h, &s_ap, b"key", b"", key_len);
    let s_ap_iv: [u8; 12] = expand_label(h, &s_ap, b"iv", b"", 12).try_into().map_err(|_| anyhow!("iv"))?;

    // Client Finished under the client handshake key.
    let th_cf = h.digest(&transcript);
    let cf_verify = finished_mac(h, &c_hs, &th_cf);
    let mut cf_msg = Vec::with_capacity(4 + hash_len);
    cf_msg.push(0x14);
    push_u24(&mut cf_msg, hash_len);
    cf_msg.extend_from_slice(&cf_verify);
    let c_hs_aead = AeadKey::new(sh.cipher, &c_hs_key)?;
    let wr_seq_hs: u64 = 0;
    let rec = {
        let mut pt = cf_msg;
        pt.push(0x16);
        let ct_len = pt.len() + 16;
        let mut hdr = [0x17u8, 0x03, 0x03, 0, 0];
        hdr[3] = (ct_len >> 8) as u8;
        hdr[4] = ct_len as u8;
        let nonce = nonce_xor(&c_hs_iv, wr_seq_hs);
        let ct = c_hs_aead.seal(&nonce, &hdr, &pt)?;
        let mut out = Vec::with_capacity(5 + ct.len());
        out.extend_from_slice(&hdr);
        out.extend_from_slice(&ct);
        out
    };
    sock.write_all(&rec).await?;
    sock.flush().await?;

    Ok(Tls13Stream {
        sock,
        read_key: AeadKey::new(sh.cipher, &s_ap_key)?,
        read_iv: s_ap_iv,
        read_seq: 0,
        write_key: AeadKey::new(sh.cipher, &c_ap_key)?,
        write_iv: c_ap_iv,
        write_seq: 0,
        splice_flag: Arc::new(AtomicBool::new(false)),
        write_raw_flag: Arc::new(AtomicBool::new(false)),
        spliced: false,
        plain: Vec::new(),
        plain_off: 0,
        hdr: [0; 5],
        hdr_filled: 0,
        rec_len: 0,
        rec_buf: Vec::new(),
        rec_filled: 0,
        out_pending: Vec::new(),
        out_pos: 0,
        out_user_len: 0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hkdf_rfc5869_case1() {
        // RFC 5869 Test Case 1 (HKDF-SHA256)
        let ikm = [0x0bu8; 22];
        let salt: Vec<u8> = (0x00u8..=0x0c).collect();
        let info: Vec<u8> = (0xf0u8..=0xf9).collect();
        let prk = hkdf_extract(HashAlg::Sha256, &salt, &ikm);
        assert_eq!(hex(&prk), "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5");
        let okm = hkdf_expand(HashAlg::Sha256, &prk, &info, 42);
        assert_eq!(hex(&okm), "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865");
    }

    #[test]
    fn tls13_early_secret_rfc8448() {
        let h = HashAlg::Sha256;
        let zeros = vec![0u8; 32];
        let es = hkdf_extract(h, &zeros, &zeros);
        assert_eq!(hex(&es), "33ad0a1c607ec03b09e6cd9893680ce210adf300aa1f2660e1b22e10f170f92a");
        let derived = expand_label(h, &es, b"derived", &h.digest(b""), 32);
        assert_eq!(hex(&derived), "6f2615a108c702c5678f54fc9dbab69716c076189c48250cebeac3576c3611ba");
    }

    #[test]
    fn expand_label_layout() {
        // Verify HkdfLabel structure: length(2) || label_len(1) || "tls13 "+label || ctx_len(1) || ctx
        let h = HashAlg::Sha256;
        let out = expand_label(h, b"secret", b"key", b"", 16);
        // Compare with manual HKDF-Expand of the hand-built info.
        let info = [0x00, 0x10, 0x09, b't', b'l', b's', b'1', b'3', b' ', b'k', b'e', b'y', 0x00];
        assert_eq!(out, hkdf_expand(h, b"secret", &info, 16));
    }

    #[test]
    fn client_hello_shape() {
        let pubk = [7u8; 32];
        let ek = vec![3u8; 1184];
        let ch = build_client_hello("example.com", &pubk, &ek);
        assert_eq!(ch.msg[0], 0x01);
        assert_eq!(ch.session_id_off, 39);
        let body_len = u24(&ch.msg[1..4]);
        assert_eq!(ch.msg.len(), 4 + body_len);
        assert_eq!(&ch.msg[ch.session_id_off..ch.session_id_off + 32], &[0u8; 32]);
        // random offset = 4 (hdr) + 2 (version) = 6
        assert_eq!(&ch.msg[6..38], &ch.random);
        // SNI present
        let sni = b"example.com";
        let pos = ch.msg.windows(sni.len()).position(|w| w == sni).expect("SNI in hello");
        assert!(pos > 0);
        // hybrid key share (1216 bytes) present
        assert!(ch.msg.windows(4).any(|w| w == [0x11, 0xec, 0x04, 0xc0]));
        // plain x25519 share present
        assert!(ch.msg.windows(6).any(|w| w == [0x00, 0x1d, 0x00, 0x20, 0x07, 0x07]));
    }

    #[test]
    fn reality_session_id_roundtrip() {
        use x25519_dalek::PublicKey as Pk;
        // Fake server static key; client computes, server would decrypt.
        let server_sk = StaticSecret::random_from_rng(rand::thread_rng());
        let server_pk = Pk::from(&server_sk);
        let params = RealityParams { sni: "example.com".into(), public_key: *server_pk.as_bytes(), short_id: vec![0xab, 0xcd] };
        let eph = StaticSecret::random_from_rng(rand::thread_rng());
        let eph_pk = Pk::from(&eph);
        let ek = vec![9u8; 1184];
        let ch = build_client_hello(&params.sni, eph_pk.as_bytes(), &ek);
        let mut msg = ch.msg.clone();
        let auth_key = apply_reality_auth(&mut msg, ch.session_id_off, &ch.random, &eph, &params).unwrap();
        // Server side: ECDH with its static key and the client's X25519 share.
        // Find the X25519 share (last one, group 0x001d, 32 bytes).
        let mut client_pub: Option<[u8; 32]> = None;
        for w in 0..msg.len() - 6 {
            if msg[w..w + 4] == [0x00, 0x1d, 0x00, 0x20] {
                client_pub = Some(msg[w + 4..w + 36].try_into().unwrap());
            }
        }
        let client_pub = client_pub.expect("x25519 share");
        let shared = server_sk.diffie_hellman(&Pk::from(client_pub));
        let hk = Hkdf::<Sha256>::new(Some(&ch.random[..20]), shared.as_bytes());
        let mut srv_auth_key = [0u8; 32];
        hk.expand(b"REALITY", &mut srv_auth_key).unwrap();
        assert_eq!(auth_key, srv_auth_key);
        // Rebuild the AAD ClientHello with zeroed session id (as the server sees `original`).
        let mut orig = msg.clone();
        orig[ch.session_id_off..ch.session_id_off + 32].copy_from_slice(&[0u8; 32]);
        let ct = msg[ch.session_id_off..ch.session_id_off + 32].to_vec();
        let gcm = Aes256Gcm::new_from_slice(&srv_auth_key).unwrap();
        let nonce: [u8; 12] = ch.random[20..32].try_into().unwrap();
        let pt = gcm.decrypt((&nonce).into(), Payload { msg: &ct, aad: &orig }).expect("server decrypt");
        assert_eq!(pt.len(), 16);
        assert_eq!(&pt[0..3], &XRAY_CLIENT_VERSION);
        assert_eq!(&pt[8..10], &[0xab, 0xcd]);
        assert_eq!(&pt[10..16], &[0u8; 6]);
    }

    #[test]
    fn nonce_and_strip() {
        let iv = [1u8; 12];
        let n = nonce_xor(&iv, 1);
        assert_eq!(n[11], 0);
        assert_eq!(n[0], 1);
        let pt = [1u8, 2, 3, 0x17, 0, 0, 0];
        let (t, c) = strip_inner(&pt).unwrap();
        assert_eq!(t, 0x17);
        assert_eq!(c, &[1u8, 2, 3]);
        assert!(strip_inner(&[0, 0, 0]).is_err());
    }

    #[test]
    fn certificate_message_layout() {
        let cert = vec![0x30u8, 0x02, 0x05, 0x05];
        let mut body = Vec::new();
        body.push(0u8); // empty certificate_request_context
        let mut entries = Vec::new();
        entries.extend_from_slice(&[(cert.len() >> 16) as u8, (cert.len() >> 8) as u8, cert.len() as u8]);
        entries.extend_from_slice(&cert);
        entries.extend_from_slice(&[0u8, 0u8]); // empty extensions
        body.push((entries.len() >> 16) as u8);
        body.push((entries.len() >> 8) as u8);
        body.push(entries.len() as u8);
        body.extend_from_slice(&entries);
        let mut msg = vec![0x0bu8, 0, 0, 0];
        msg[1] = (body.len() >> 16) as u8;
        msg[2] = (body.len() >> 8) as u8;
        msg[3] = body.len() as u8;
        msg.extend_from_slice(&body);
        let certs = parse_certificates(&msg).unwrap();
        assert_eq!(certs, vec![cert]);
    }

    #[test]
    fn der_parser_handles_cert() {
        // Hand-build a tiny fake certificate with an ed25519 SPKI and a 64-byte sig.
        let pubkey = [0x42u8; 32];
        let sig = [0x99u8; 64];
        let mut spki = Vec::new();
        let alg = [0x30u8, 5, 0x06, 3, 0x2b, 0x65, 0x70];
        spki.extend_from_slice(&alg);
        let mut pub_bs = vec![0x03, 0x21, 0x00];
        pub_bs.extend_from_slice(&pubkey);
        spki.extend_from_slice(&pub_bs);
        let mut spki_tlv = vec![0x30, spki.len() as u8];
        spki_tlv.extend_from_slice(&spki);

        let mut tbs = Vec::new();
        // [0] version with v3 (2)
        tbs.extend_from_slice(&[0xa0, 0x03, 0x02, 0x01, 0x02]);
        tbs.extend_from_slice(&[0x02, 0x01, 0x01]); // serial
        tbs.extend_from_slice(&[0x30, 0x00]); // signature alg (empty)
        tbs.extend_from_slice(&[0x30, 0x00]); // issuer
        tbs.extend_from_slice(&[0x30, 0x00]); // validity
        tbs.extend_from_slice(&[0x30, 0x00]); // subject
        tbs.extend_from_slice(&spki_tlv);
        let mut tbs_tlv = vec![0x30, 0x82, (tbs.len() >> 8) as u8, tbs.len() as u8];
        tbs_tlv.extend_from_slice(&tbs);

        let mut cert = Vec::new();
        cert.extend_from_slice(&[0x30, 0x00, 0x30, 0x00]); // placeholder outer
        let mut inner = Vec::new();
        inner.extend_from_slice(&tbs_tlv);
        inner.extend_from_slice(&[0x30, 0x00]); // sig alg
        inner.push(0x03);
        inner.push((sig.len() + 1) as u8);
        inner.push(0x00);
        inner.extend_from_slice(&sig);
        let mut outer = vec![0x30, 0x82, (inner.len() >> 8) as u8, inner.len() as u8];
        outer.extend_from_slice(&inner);

        let (p, s) = cert_ed25519_pub_and_sig(&outer).unwrap();
        assert_eq!(p, pubkey);
        assert_eq!(s, sig);
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }
}

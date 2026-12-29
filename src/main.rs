// mifi-core-rs: device-tailored Rust rewrite of a mihomo-compatible proxy core (subset).
// v0.2: config subset, fake-ip DNS, SOCKS5 + REDIRECT inbounds, rule engine with
// mrs rule-providers, DIRECT/SOCKS5/VLESS+REALITY+XTLS Vision outbounds, minimal
// external-controller API.
mod config;
mod mrs;
mod rules;
mod tls13;
mod vless;

use anyhow::{anyhow, bail, Context, Result};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Mutex;

use config::Config;

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrd};

/// Thin counting allocator: lets `MIFI_MEMSTATS=1` report live/peak heap bytes
/// (independent of libc allocator behaviour). Two relaxed atomics per alloc.
struct CountingAlloc;
static HEAP_CUR: AtomicUsize = AtomicUsize::new(0);
static HEAP_PEAK: AtomicUsize = AtomicUsize::new(0);

fn heap_add(n: usize) {
    let cur = HEAP_CUR.fetch_add(n, AtomicOrd::Relaxed) + n;
    HEAP_PEAK.fetch_max(cur, AtomicOrd::Relaxed);
}
fn heap_sub(n: usize) {
    HEAP_CUR.fetch_sub(n, AtomicOrd::Relaxed);
}

unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let p = System.alloc(l);
        if !p.is_null() {
            heap_add(l.size());
        }
        p
    }
    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
        let p = System.alloc_zeroed(l);
        if !p.is_null() {
            heap_add(l.size());
        }
        p
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        System.dealloc(p, l);
        heap_sub(l.size());
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, new: usize) -> *mut u8 {
        let q = System.realloc(p, l, new);
        if !q.is_null() {
            if new >= l.size() {
                heap_add(new - l.size());
            } else {
                heap_sub(l.size() - new);
            }
        }
        q
    }
}

#[global_allocator]
static GLOBAL_ALLOC: CountingAlloc = CountingAlloc;

fn heap_report(tag: &str) {
    if std::env::var_os("MIFI_MEMSTATS").is_some() {
        eprintln!(
            "[memstats] heap {tag}: live={} kB peak={} kB",
            HEAP_CUR.load(AtomicOrd::Relaxed) / 1024,
            HEAP_PEAK.load(AtomicOrd::Relaxed) / 1024
        );
    }
}

const VERSION: &str = "v0.2.5-mifi-rs";

/// Any bidirectional byte stream we can splice (TcpStream, TLS, Vision...).
pub trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncStream for T {}
type BoxStream = Box<dyn AsyncStream>;

struct FakeIp {
    start: u32,
    end: u32,
    next: u32,
    // One shared Arc<str> per domain, referenced from both maps (halves the
    // string memory compared with two String copies per mapping).
    by_ip: HashMap<Ipv4Addr, Arc<str>>,
    by_domain: HashMap<Arc<str>, Ipv4Addr>,
}

impl FakeIp {
    fn new(range: &str) -> Self {
        let (base, bits) = rules::parse_cidr(range).unwrap_or((0xC6120001, 16));
        let mask = if bits >= 32 { u32::MAX } else { !((1u32 << (32 - bits)) - 1) };
        let start = (base & mask).wrapping_add(2);
        let end = (base & mask) | (!mask);
        FakeIp { start, end, next: start, by_ip: HashMap::new(), by_domain: HashMap::new() }
    }
    /// Cap on remembered fake-ip mappings. On overflow evict one arbitrary
    /// old entry (instead of clearing everything, which would strand every
    /// client that still has a cached fake IP).
    const MAX_ENTRIES: usize = 2048;
    fn alloc(&mut self, domain: &str) -> Ipv4Addr {
        let lower = domain.to_ascii_lowercase();
        if let Some(ip) = self.by_domain.get(lower.as_str()) {
            return *ip;
        }
        if self.by_domain.len() >= Self::MAX_ENTRIES {
            if let Some((k, _)) = self.by_domain.iter().next() {
                let k: Arc<str> = k.clone();
                if let Some(old_ip) = self.by_domain.remove(&k) {
                    self.by_ip.remove(&old_ip);
                }
            }
        }
        let ip = Ipv4Addr::from(self.next);
        self.next = if self.next >= self.end { self.start } else { self.next + 1 };
        let key: Arc<str> = Arc::from(lower);
        self.by_ip.insert(ip, key.clone());
        self.by_domain.insert(key, ip);
        ip
    }
    fn domain_of(&self, ip: Ipv4Addr) -> Option<String> {
        self.by_ip.get(&ip).map(|s| s.to_string())
    }
    fn len(&self) -> usize {
        self.by_domain.len()
    }
}

struct State {
    cfg: Config,
    #[allow(dead_code)]
    dir: PathBuf,
    selected: Mutex<HashMap<String, String>>,
    fake: Mutex<FakeIp>,
    rules: Vec<rules::Rule>,
    sets: HashMap<String, rules::RuleSet>,
    /// VLESS/REALITY node parameters parsed once at startup (the raw YAML
    /// `extra` maps are dropped afterwards to keep the RSS low on 64 MB).
    vless: HashMap<String, VlessParams>,
}

fn is_fake_filtered(d: &str, pats: &[String]) -> bool {
    let d = d.to_ascii_lowercase();
    for p in pats {
        let p = p.to_ascii_lowercase();
        let pat = p.trim_start_matches("+.").trim_start_matches('.');
        if pat.contains('*') || pat.contains('?') {
            if rules::wildcard_match(pat, &d) {
                return true;
            }
        }
        if let Some(rest) = p.strip_prefix("+.") {
            if d == rest || d.ends_with(&format!(".{rest}")) {
                return true;
            }
        } else if d == pat {
            return true;
        }
    }
    false
}

async fn resolve_policy(st: &Arc<State>, policy: &str) -> String {
    let mut name = policy.to_string();
    for _ in 0..10 {
        let g = st.cfg.proxy_groups.iter().find(|g| g.name == name);
        let Some(g) = g else { break };
        let sel = st.selected.lock().await.get(&name).cloned();
        let chosen = if let Some(s) = sel {
            if s == name { break; }
            s
        } else if let Some(first) = g.proxies.first() {
            first.clone()
        } else {
            "REJECT".to_string()
        };
        name = chosen;
    }
    name
}

/// Cap kernel socket buffers. On this 64 MB box the default TCP buffer
/// autotuning lets a handful of downloads balloon skb memory until the kernel
/// OOM killer shoots the proxy. SO_*BUF values are doubled by the kernel, so
/// 64 KB here means a fixed 128 KB buffer per direction (still ~0.5-1 MB/s
/// per stream, but memory stays bounded no matter how fast the peer sends).
fn tune_socket(s: &TcpStream, rcv: i32, snd: i32) {
    use std::os::unix::io::AsRawFd;
    let fd = s.as_raw_fd();
    unsafe {
        let v = rcv as libc::c_int;
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVBUF,
            &v as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        let v = snd as libc::c_int;
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_SNDBUF,
            &v as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }
    let _ = s.set_nodelay(true);
}

async fn dial_direct(host: Option<&str>, ip: Option<Ipv4Addr>, port: u16) -> Result<TcpStream> {
    let addr = if let Some(ip) = ip {
        SocketAddr::new(IpAddr::V4(ip), port)
    } else if let Some(h) = host {
        let mut it = tokio::net::lookup_host((h, port)).await?.filter(|a| a.is_ipv4());
        it.next().ok_or_else(|| anyhow!("no ipv4 for {h}"))?
    } else {
        return Err(anyhow!("no target"));
    };
    let s = TcpStream::connect(addr).await.context("direct connect")?;
    tune_socket(&s, 262144, 131072);
    Ok(s)
}

async fn dial_socks5(proxy_host: &str, proxy_port: u16, host: Option<&str>, ip: Option<Ipv4Addr>, port: u16) -> Result<TcpStream> {
    let mut s = TcpStream::connect((proxy_host, proxy_port)).await.context("socks5 connect")?;
    tune_socket(&s, 524288, 131072);
    s.write_all(&[5, 1, 0]).await?;
    let mut r = [0u8; 2];
    s.read_exact(&mut r).await?;
    if r != [5, 0] {
        return Err(anyhow!("socks5 auth rejected"));
    }
    let mut req = vec![5u8, 1, 0];
    if let Some(h) = host {
        let b = h.as_bytes();
        if b.len() > 255 {
            return Err(anyhow!("host too long"));
        }
        req.push(3);
        req.push(b.len() as u8);
        req.extend_from_slice(b);
    } else if let Some(ip) = ip {
        req.push(1);
        req.extend_from_slice(&ip.octets());
    } else {
        return Err(anyhow!("no target"));
    }
    req.extend_from_slice(&port.to_be_bytes());
    s.write_all(&req).await?;
    let mut hdr = [0u8; 4];
    s.read_exact(&mut hdr).await?;
    if hdr[0] != 5 {
        return Err(anyhow!("bad socks5 reply"));
    }
    match hdr[3] {
        1 => {
            let mut a = [0u8; 6];
            s.read_exact(&mut a).await?;
        }
        3 => {
            let mut l = [0u8; 1];
            s.read_exact(&mut l).await?;
            let mut t = vec![0u8; l[0] as usize + 2];
            s.read_exact(&mut t).await?;
        }
        4 => {
            let mut a = [0u8; 18];
            s.read_exact(&mut a).await?;
        }
        _ => {}
    }
    if hdr[1] != 0 {
        return Err(anyhow!("socks5 connect failed code {}", hdr[1]));
    }
    Ok(s)
}

/// Parsed VLESS + REALITY node parameters.
struct VlessParams {
    reality: tls13::RealityParams,
    uuid: [u8; 16],
    flow: Option<String>,
    server: String,
    port: u16,
}

fn yaml_str(v: &HashMap<String, serde_yaml::Value>, key: &str) -> Option<String> {
    v.get(key).and_then(|x| x.as_str()).map(|s| s.to_string())
}

fn parse_vless(p: &config::Proxy) -> Result<VlessParams> {
    let server = p.server.clone().filter(|s| !s.is_empty()).ok_or_else(|| anyhow!("vless: missing server"))?;
    let port = p.port.ok_or_else(|| anyhow!("vless: missing port"))?;
    let uuid_s = yaml_str(&p.extra, "uuid").ok_or_else(|| anyhow!("vless: missing uuid"))?;
    let uuid = vless::parse_uuid(uuid_s.trim()).ok_or_else(|| anyhow!("vless: invalid uuid"))?;
    let flow = yaml_str(&p.extra, "flow");
    let tls_on = p.extra.get("tls").and_then(|x| x.as_bool()).unwrap_or(true);
    if !tls_on {
        bail!("vless without tls is not supported");
    }
    let network = yaml_str(&p.extra, "network").unwrap_or_else(|| "tcp".to_string());
    if network != "tcp" {
        bail!("vless network '{network}' is not supported (only tcp/vision)");
    }
    let sni = yaml_str(&p.extra, "servername").unwrap_or_else(|| server.clone());
    let ro = p.extra.get("reality-opts").ok_or_else(|| anyhow!("vless: only REALITY (reality-opts) is supported"))?;
    let pk_s = ro.get("public-key").and_then(|x| x.as_str()).ok_or_else(|| anyhow!("reality-opts: missing public-key"))?;
    let pk_raw = base64::Engine::decode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, pk_s.trim())
        .or_else(|_| base64::Engine::decode(&base64::engine::general_purpose::STANDARD, pk_s.trim()))
        .context("reality-opts: public-key is not valid base64")?;
    let public_key: [u8; 32] = pk_raw.as_slice().try_into().map_err(|_| anyhow!("reality-opts: public-key must decode to 32 bytes"))?;
    let sid_s = ro.get("short-id").and_then(|x| x.as_str()).unwrap_or("");
    let short_id = decode_hex(sid_s.trim())?;
    if short_id.len() > 8 {
        bail!("reality-opts: short-id longer than 8 bytes");
    }
    Ok(VlessParams {
        reality: tls13::RealityParams { sni, public_key, short_id },
        uuid,
        flow,
        server,
        port,
    })
}

fn decode_hex(s: &str) -> Result<Vec<u8>> {
    if s.len() % 2 != 0 {
        bail!("invalid hex string (odd length)");
    }
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(s.len() / 2);
    for i in (0..s.len()).step_by(2) {
        let hi = (b[i] as char).to_digit(16).ok_or_else(|| anyhow!("invalid hex digit"))?;
        let lo = (b[i + 1] as char).to_digit(16).ok_or_else(|| anyhow!("invalid hex digit"))?;
        out.push((hi * 16 + lo) as u8);
    }
    Ok(out)
}

fn build_dns_a_query(name: &str, id: u16) -> Option<Vec<u8>> {
    let mut q = Vec::with_capacity(64);
    q.extend_from_slice(&id.to_be_bytes());
    q.extend_from_slice(&[0x01, 0x00]);
    q.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    q.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    for label in name.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.push(0);
    q.extend_from_slice(&1u16.to_be_bytes()); // QTYPE A
    q.extend_from_slice(&1u16.to_be_bytes()); // QCLASS IN
    Some(q)
}

fn skip_dns_name(buf: &[u8], mut off: usize) -> Option<usize> {
    loop {
        let l = *buf.get(off)?;
        if l == 0 {
            return Some(off + 1);
        }
        if l & 0xc0 == 0xc0 {
            return Some(off + 2);
        }
        if l & 0xc0 != 0 {
            return None;
        }
        off += 1 + l as usize;
        if off > buf.len() {
            return None;
        }
    }
}

/// Parse an A-record response; returns (transaction id, IPv4 addresses).
fn parse_dns_a(resp: &[u8]) -> Option<(u16, Vec<Ipv4Addr>)> {
    if resp.len() < 12 {
        return None;
    }
    let id = u16::from_be_bytes([resp[0], resp[1]]);
    let qd = u16::from_be_bytes([resp[4], resp[5]]) as usize;
    let an = u16::from_be_bytes([resp[6], resp[7]]) as usize;
    let mut off = 12usize;
    for _ in 0..qd {
        off = skip_dns_name(resp, off)?;
        off += 4;
        if off > resp.len() {
            return None;
        }
    }
    let mut out = Vec::new();
    for _ in 0..an {
        off = skip_dns_name(resp, off)?;
        if off + 10 > resp.len() {
            return None;
        }
        let typ = u16::from_be_bytes([resp[off], resp[off + 1]]);
        let rdlen = u16::from_be_bytes([resp[off + 8], resp[off + 9]]) as usize;
        let rdata = off + 10;
        if rdata + rdlen > resp.len() {
            return None;
        }
        if typ == 1 && rdlen == 4 {
            out.push(Ipv4Addr::new(resp[rdata], resp[rdata + 1], resp[rdata + 2], resp[rdata + 3]));
        }
        off = rdata + rdlen;
    }
    Some((id, out))
}

fn is_fake_ip(ip: Ipv4Addr) -> bool {
    let u = u32::from(ip);
    (0xC6120000..=0xC612FFFF).contains(&u) // 198.18.0.0/16
}

async fn dns_query_a(server: &str, host: &str, id: u16) -> Option<Ipv4Addr> {
    let server = server.trim();
    let addr: SocketAddr = if let Ok(sa) = server.parse::<SocketAddr>() {
        sa
    } else if let Ok(ip) = server.parse::<IpAddr>() {
        SocketAddr::new(ip, 53)
    } else {
        return None;
    };
    let q = build_dns_a_query(host, id)?;
    let sock = UdpSocket::bind("0.0.0.0:0").await.ok()?;
    sock.send_to(&q, addr).await.ok()?;
    let mut buf = vec![0u8; 1024];
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(2500);
    loop {
        let remain = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remain.is_zero() {
            return None;
        }
        match tokio::time::timeout(remain, sock.recv(&mut buf)).await {
            Ok(Ok(n)) => {
                if let Some((rid, ips)) = parse_dns_a(&buf[..n]) {
                    if rid == id {
                        return ips.into_iter().find(|ip| !is_fake_ip(*ip));
                    }
                }
            }
            _ => return None,
        }
    }
}

/// Resolve the proxy server's real address. Bypasses the local fake-ip DNS by
/// querying the configured direct/default/proxy nameservers over plain UDP.
async fn resolve_server_ip(st: &Arc<State>, host: &str) -> Result<IpAddr> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(ip);
    }
    let mut servers: Vec<String> = Vec::new();
    if let Some(d) = &st.cfg.dns {
        for s in d
            .proxy_server_nameserver
            .iter()
            .chain(d.default_nameserver.iter())
            .chain(d.direct_nameserver.iter())
            .chain(d.nameserver.iter())
        {
            let h = s.split('#').next().unwrap_or("").trim().trim_start_matches("udp://").to_string();
            // Skip DoH/DoT URLs: plain UDP only (device cannot reach DoH directly).
            if h.is_empty() || h.contains("://") || servers.contains(&h) {
                continue;
            }
            servers.push(h);
        }
    }
    for s in ["223.5.5.5", "119.29.29.29"] {
        if !servers.iter().any(|x| x == s) {
            servers.push(s.to_string());
        }
    }
    let id: u16 = rand::random();
    for s in &servers {
        if let Some(ip) = dns_query_a(s, host, id).await {
            return Ok(IpAddr::V4(ip));
        }
    }
    // Last resort: system resolver (may be fake-ip on the device; rejected above).
    if let Ok(mut it) = tokio::net::lookup_host((host, 0)).await {
        while let Some(a) = it.next() {
            match a.ip() {
                IpAddr::V4(v) if is_fake_ip(v) => continue,
                ip => return Ok(ip),
            }
        }
    }
    Err(anyhow!("cannot resolve proxy server '{host}' (tried {} nameservers)", servers.len()))
}

async fn dial_vless(st: &Arc<State>, vp: &VlessParams, name: &str, target_host: Option<&str>, target_ip: Option<Ipv4Addr>, target_port: u16) -> Result<BoxStream> {
    let sip = resolve_server_ip(st, &vp.server).await.with_context(|| format!("resolve server for '{name}'"))?;
    let saddr = SocketAddr::new(sip, vp.port);
    let tcp = match std::env::var("MIFI_OUTBOUND_BIND") {
        Ok(b) => {
            let sock = tokio::net::TcpSocket::new_v4()?;
            sock.bind(b.parse().with_context(|| format!("bad MIFI_OUTBOUND_BIND '{b}'"))?)?;
            sock.connect(saddr).await.with_context(|| format!("connect '{name}' {}:{}", vp.server, vp.port))?
        }
        Err(_) => TcpStream::connect(saddr).await.with_context(|| format!("connect '{name}' {}:{}", vp.server, vp.port))?,
    };
    tune_socket(&tcp, 524288, 131072);
    let tls = tls13::reality_connect(tcp, &vp.reality).await.with_context(|| format!("REALITY handshake to '{name}'"))?;
    let flag = tls.splice_flag();
    let wflag = tls.write_raw_flag();
    // Prefer the domain for the VLESS target address so the exit node resolves it.
    let vstream = vless::VlessVisionStream::new(tls, vp.uuid, vp.flow.as_deref(), target_host, target_ip, target_port, flag, wflag);
    Ok(Box::new(vstream) as BoxStream)
}

async fn dial_outbound(st: &Arc<State>, policy: &str, host: Option<&str>, ip: Option<Ipv4Addr>, port: u16) -> Result<Option<BoxStream>> {
    let name = resolve_policy(st, policy).await;
    if name == "REJECT" {
        return Ok(None);
    }
    if name == "DIRECT" {
        return Ok(Some(Box::new(dial_direct(host, ip, port).await?) as BoxStream));
    }
    if let Some(p) = st.cfg.proxies.iter().find(|p| p.name == name) {
        match p.ptype.as_str() {
            "socks5" => {
                let srv = p.server.clone().unwrap_or_default();
                let prt = p.port.unwrap_or(0);
                return Ok(Some(Box::new(dial_socks5(&srv, prt, host, ip, port).await?) as BoxStream));
            }
            "vless" => {
                let vp = st.vless.get(&name).ok_or_else(|| anyhow!("proxy '{name}' not parsed"))?;
                return Ok(Some(dial_vless(st, vp, &name, host, ip, port).await?));
            }
            other => return Err(anyhow!("proxy '{name}': protocol {other} not implemented")),
        }
    }
    Err(anyhow!("unknown proxy {name}"))
}

async fn route_and_dial(st: &Arc<State>, host: Option<String>, ip: Option<Ipv4Addr>, port: u16) -> Result<Option<BoxStream>, anyhow::Error> {
    let domain = match (&host, ip) {
        (Some(h), _) => Some(h.clone()),
        (None, Some(ip)) => st.fake.lock().await.domain_of(ip),
        _ => None,
    };
    let policy = rules::evaluate(&st.rules, &st.sets, domain.as_deref(), ip);
    eprintln!("[route] {}:{} -> rule policy {policy} (domain={:?})", host.clone().unwrap_or_else(|| ip.map(|x| x.to_string()).unwrap_or_default()), port, domain);
    dial_outbound(st, &policy, domain.as_deref().or(host.as_deref()), ip, port).await
}

async fn read_target(s: &mut TcpStream, atyp: u8) -> Result<(Option<String>, Option<Ipv4Addr>)> {
    match atyp {
        1 => {
            let mut b = [0u8; 4];
            s.read_exact(&mut b).await?;
            Ok((None, Some(Ipv4Addr::new(b[0], b[1], b[2], b[3]))))
        }
        3 => {
            let mut l = [0u8; 1];
            s.read_exact(&mut l).await?;
            let mut d = vec![0u8; l[0] as usize];
            s.read_exact(&mut d).await?;
            Ok((Some(String::from_utf8_lossy(&d).into_owned()), None))
        }
        4 => {
            let mut b = [0u8; 16];
            s.read_exact(&mut b).await?;
            Ok((None, None))
        }
        _ => Err(anyhow!("bad atyp")),
    }
}

async fn handle_socks(mut s: TcpStream, st: Arc<State>) {
    tune_socket(&s, 131072, 524288);
    let mut g = [0u8; 2];
    if s.read_exact(&mut g).await.is_err() || g[0] != 5 {
        return;
    }
    let mut methods = vec![0u8; g[1] as usize];
    if s.read_exact(&mut methods).await.is_err() {
        return;
    }
    if s.write_all(&[5, 0]).await.is_err() {
        return;
    }
    let mut h = [0u8; 4];
    if s.read_exact(&mut h).await.is_err() {
        return;
    }
    if h[0] != 5 || h[1] != 1 {
        return;
    }
    let (host, ip) = match read_target(&mut s, h[3]).await {
        Ok(v) => v,
        Err(_) => return,
    };
    let mut pb = [0u8; 2];
    if s.read_exact(&mut pb).await.is_err() {
        return;
    }
    let port = u16::from_be_bytes(pb);
    let target_desc = host.clone().unwrap_or_else(|| ip.map(|x| x.to_string()).unwrap_or_default());
    match route_and_dial(&st, host, ip, port).await {
        Ok(Some(mut out)) => {
            if s.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await.is_err() {
                return;
            }
            if let Err(e) = tokio::io::copy_bidirectional(&mut s, &mut out).await {
                eprintln!("[relay] copy ended: {e}");
            }
        }
        Ok(None) => {
            let _ = s.write_all(&[5, 1, 0, 1, 0, 0, 0, 0, 0, 0]).await;
        }
        Err(e) => {
            eprintln!("[socks] {target_desc}:{port} dial failed: {e:#}");
            let _ = s.write_all(&[5, 1, 0, 1, 0, 0, 0, 0, 0, 0]).await;
        }
    }
}

#[cfg(target_os = "linux")]
fn original_dst(s: &TcpStream) -> Result<SocketAddr> {
    use std::os::unix::io::AsRawFd;
    let fd = s.as_raw_fd();
    unsafe {
        let mut addr: libc::sockaddr_in = std::mem::zeroed();
        let mut len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
        let r = libc::getsockopt(
            fd,
            libc::SOL_IP,
            libc::SO_ORIGINAL_DST,
            &mut addr as *mut _ as *mut libc::c_void,
            &mut len,
        );
        if r != 0 {
            return Err(anyhow!("getsockopt SO_ORIGINAL_DST failed"));
        }
        let ip = Ipv4Addr::from(u32::from_be(addr.sin_addr.s_addr));
        let port = u16::from_be(addr.sin_port);
        Ok(SocketAddr::new(IpAddr::V4(ip), port))
    }
}

#[cfg(target_os = "linux")]
async fn handle_redir(s: TcpStream, st: Arc<State>) {
    tune_socket(&s, 131072, 524288);
    let dst = match original_dst(&s) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("[redir] {e}");
            return;
        }
    };
    let ip = match dst.ip() {
        IpAddr::V4(v) => v,
        _ => return,
    };
    match route_and_dial(&st, None, Some(ip), dst.port()).await {
        Ok(Some(mut out)) => {
            let mut s = s;
            if let Err(e) = tokio::io::copy_bidirectional(&mut s, &mut out).await {
                eprintln!("[relay] copy ended: {e}");
            }
        }
        Ok(None) => {}
        Err(e) => eprintln!("[redir] {ip}:{} {}", dst.port(), e),
    }
}

fn parse_qname(buf: &[u8], mut off: usize) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    loop {
        if off >= buf.len() {
            return None;
        }
        let l = buf[off] as usize;
        off += 1;
        if l == 0 {
            break;
        }
        if l > 63 || off + l > buf.len() {
            return None;
        }
        labels.push(String::from_utf8_lossy(&buf[off..off + l]).into_owned());
        off += l;
    }
    Some((labels.join("."), off))
}

fn dns_answer(req: &[u8], qend: usize, ip: Option<Ipv4Addr>) -> Vec<u8> {
    let mut r = Vec::with_capacity(64 + qend);
    r.extend_from_slice(&req[..2]); // id
    r.extend_from_slice(&[0x81, 0x80]);
    r.extend_from_slice(&req[4..6]); // qdcount
    match ip {
        Some(ip) => {
            r.extend_from_slice(&[0, 1]);
            r.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
            r.extend_from_slice(&req[12..qend]);
            r.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 2, 0, 4]);
            r.extend_from_slice(&ip.octets());
        }
        None => {
            r.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
            r.extend_from_slice(&req[12..qend]);
        }
    }
    r
}

async fn upstream_dns(req: &[u8], ns: &Option<String>) -> Option<Vec<u8>> {
    let n = ns.as_ref()?;
    let host = n.split('#').next()?.trim();
    let ip: Ipv4Addr = host.parse().ok()?;
    let sock = UdpSocket::bind("0.0.0.0:0").await.ok()?;
    sock.send_to(req, (IpAddr::V4(ip), 53)).await.ok()?;
    let mut buf = vec![0u8; 2048];
    match tokio::time::timeout(std::time::Duration::from_secs(3), sock.recv(&mut buf)).await {
        Ok(Ok(n)) => {
            buf.truncate(n);
            Some(buf)
        }
        _ => None,
    }
}

fn direct_upstream_ns(d: &config::DnsConfig) -> Option<String> {
    d.direct_nameserver
        .iter()
        .chain(d.default_nameserver.iter())
        .chain(d.nameserver.iter())
        .find_map(|s| {
            let h = s.split('#').next()?.trim();
            if h.parse::<IpAddr>().is_ok() {
                Some(h.to_string())
            } else {
                None
            }
        })
}

async fn dns_handle(req: &[u8], st: &Arc<State>) -> Option<Vec<u8>> {
    if req.len() < 12 {
        return None;
    }
    let qd = u16::from_be_bytes([req[4], req[5]]);
    if qd != 1 {
        return Some(dns_answer(req, 12, None));
    }
    let (qname, qend) = parse_qname(req, 12)?;
    if qend + 4 > req.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([req[qend], req[qend + 1]]);
    let qend = qend + 4;
    let dns = st.cfg.dns.clone().unwrap_or_default();
    let fake_mode = dns.enhanced_mode.as_deref() == Some("fake-ip");
    if fake_mode && qtype == 1 {
        if is_fake_filtered(&qname, &dns.fake_ip_filter) {
            if let Some(ns) = direct_upstream_ns(&dns) {
                if let Some(resp) = upstream_dns(req, &Some(ns)).await {
                    return Some(resp);
                }
            }
            return Some(dns_answer(req, qend, None));
        }
        let ip = st.fake.lock().await.alloc(&qname);
        return Some(dns_answer(req, qend, Some(ip)));
    }
    if qtype == 28 {
        return Some(dns_answer(req, qend, None)); // AAAA empty
    }
    if let Some(ns) = direct_upstream_ns(&dns) {
        if let Some(resp) = upstream_dns(req, &Some(ns)).await {
            return Some(resp);
        }
    }
    Some(dns_answer(req, qend, None))
}

async fn dns_udp(addr: SocketAddr, st: Arc<State>) {
    let sock = Arc::new(match UdpSocket::bind(addr).await {
        Ok(s) => s,
        Err(e) => {
            eprintln!("[dns] udp bind {addr}: {e}");
            return;
        }
    });
    let mut buf = vec![0u8; 2048];
    loop {
        let (n, from) = match sock.recv_from(&mut buf).await {
            Ok(v) => v,
            Err(_) => continue,
        };
        let req = buf[..n].to_vec();
        let st2 = st.clone();
        let sock2 = sock.clone();
        tokio::spawn(async move {
            if let Some(resp) = dns_handle(&req, &st2).await {
                let _ = sock2.send_to(&resp, from).await;
            }
        });
    }
}

async fn dns_tcp(addr: SocketAddr, st: Arc<State>) {
    let l = match TcpListener::bind(addr).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("[dns] tcp bind {addr}: {e}");
            return;
        }
    };
    loop {
        let (mut s, _) = match l.accept().await {
            Ok(v) => v,
            Err(_) => continue,
        };
        let st = st.clone();
        tokio::spawn(async move {
            let mut l2 = [0u8; 2];
            if s.read_exact(&mut l2).await.is_err() {
                return;
            }
            let n = u16::from_be_bytes(l2) as usize;
            if n == 0 || n > 4096 {
                return;
            }
            let mut req = vec![0u8; n];
            if s.read_exact(&mut req).await.is_err() {
                return;
            }
            if let Some(resp) = dns_handle(&req, &st).await {
                if resp.len() <= 65535 {
                    let len = (resp.len() as u16).to_be_bytes();
                    let _ = s.write_all(&len).await;
                    let _ = s.write_all(&resp).await;
                }
            }
        });
    }
}

fn auth_ok(req: &str, secret: &Option<String>) -> bool {
    match secret.as_deref() {
        None | Some("") => true,
        Some(sec) => req.to_ascii_lowercase().contains(&format!("authorization: bearer {}", sec.to_ascii_lowercase())),
    }
}

fn http_json(status: &str, body: &str) -> String {
    format!("HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len())
}

fn hex_nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// Percent-decode a URL path segment (names can be Chinese / contain emoji).
fn pct_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let (Some(h), Some(l)) = (hex_nibble(b[i + 1]), hex_nibble(b[i + 2])) {
                out.push(h * 16 + l);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn node_type_name(t: &str) -> &'static str {
    match t {
        "vless" => "Vless",
        "socks5" => "Socks5",
        _ => "Unknown",
    }
}

fn group_type_name(t: &str) -> &'static str {
    match t {
        "select" => "Selector",
        "url-test" => "URLTest",
        "fallback" => "Fallback",
        "load-balance" => "LoadBalance",
        _ => "Selector",
    }
}

/// mihomo-compatible /proxies entry for a node or group (the device WebUI's
/// cx_clash CGI and app.js expect `type: "Selector"` + `now`/`all` + `history`).
fn proxy_json(st: &State, name: &str, sel: &HashMap<String, String>) -> Option<serde_json::Value> {
    match name {
        "DIRECT" => return Some(serde_json::json!({"name":"DIRECT","type":"Direct","udp":true,"history":[]})),
        "REJECT" => return Some(serde_json::json!({"name":"REJECT","type":"Reject","udp":false,"history":[]})),
        _ => {}
    }
    if let Some(p) = st.cfg.proxies.iter().find(|p| p.name == name) {
        return Some(serde_json::json!({
            "name": p.name,
            "type": node_type_name(&p.ptype),
            "udp": false,
            "history": [],
            "hidden": false
        }));
    }
    if let Some(g) = st.cfg.proxy_groups.iter().find(|g| g.name == name) {
        let now = sel.get(&g.name).cloned().unwrap_or_else(|| g.proxies.first().cloned().unwrap_or_default());
        return Some(serde_json::json!({
            "name": g.name,
            "type": group_type_name(&g.gtype),
            "now": now,
            "all": g.proxies,
            "history": [],
            "hidden": false
        }));
    }
    None
}

async fn api_handle(mut s: TcpStream, st: Arc<State>) {
    let mut buf = vec![0u8; 65536];
    let n = match tokio::time::timeout(std::time::Duration::from_secs(5), s.read(&mut buf)).await {
        Ok(Ok(n)) => n,
        _ => return,
    };
    let head = String::from_utf8_lossy(&buf[..n]).to_string();
    let mut lines = head.split("\r\n");
    let first = lines.next().unwrap_or("");
    let parts: Vec<&str> = first.split_whitespace().collect();
    if parts.len() < 2 {
        return;
    }
    let (method, path) = (parts[0], parts[1]);
    if !auth_ok(&head, &st.cfg.secret) {
        let _ = s.write_all(http_json("401 Unauthorized", "{\"message\":\"Unauthorized\"}").as_bytes()).await;
        return;
    }
    let resp = match (method, path) {
        ("GET", "/version") => http_json("200 OK", &serde_json::json!({"version": VERSION, "meta": true}).to_string()),
        ("GET", "/configs") => {
            let c = &st.cfg;
            http_json(
                "200 OK",
                &serde_json::json!({
                    "port": c.mixed_port.unwrap_or(0),
                    "mixed-port": c.mixed_port.unwrap_or(0),
                    "mode": c.mode.clone().unwrap_or_else(|| "rule".to_string()),
                    "log-level": "warning",
                    "allow-lan": false
                })
                .to_string(),
            )
        }
        ("GET", "/proxies") => {
            let sel = st.selected.lock().await.clone();
            let mut proxies = serde_json::Map::new();
            for n in ["DIRECT", "REJECT"] {
                if let Some(v) = proxy_json(&st, n, &sel) {
                    proxies.insert(n.into(), v);
                }
            }
            for p in &st.cfg.proxies {
                if let Some(v) = proxy_json(&st, &p.name, &sel) {
                    proxies.insert(p.name.clone(), v);
                }
            }
            for g in &st.cfg.proxy_groups {
                if let Some(v) = proxy_json(&st, &g.name, &sel) {
                    proxies.insert(g.name.clone(), v);
                }
            }
            http_json("200 OK", &serde_json::json!({"proxies": proxies}).to_string())
        }
        ("GET", "/providers/rules") => {
            let mut map = serde_json::Map::new();
            for (name, set) in &st.sets {
                map.insert(
                    name.clone(),
                    serde_json::json!({
                        "name": name,
                        "behavior": set.behavior,
                        "ruleCount": set.rule_count(),
                        "vehicleType": "",
                        "updatedAt": 0,
                        "type": "Rule"
                    }),
                );
            }
            http_json("200 OK", &serde_json::json!({"providers": map}).to_string())
        }
        ("GET", p) if p.starts_with("/proxies/") => {
            let name = pct_decode(p.trim_start_matches("/proxies/"));
            let sel = st.selected.lock().await.clone();
            match proxy_json(&st, &name, &sel) {
                Some(v) => http_json("200 OK", &v.to_string()),
                None => http_json("404 Not Found", "{\"message\":\"Resource not found\"}"),
            }
        }
        ("GET", "/rules") => {
            let arr: Vec<serde_json::Value> = st
                .rules
                .iter()
                .enumerate()
                .map(|(i, r)| serde_json::json!({"type": "Rule", "payload": format!("{},{},{}", r.kind, r.value, r.policy), "proxy": r.policy, "index": i}))
                .collect();
            http_json("200 OK", &serde_json::json!({"rules": arr}).to_string())
        }
        ("GET", "/connections") => http_json("200 OK", "{\"downloadTotal\":0,\"uploadTotal\":0,\"connections\":[]}"),
        ("GET", "/memory") => {
            let fake = st.fake.lock().await.len();
            http_json(
                "200 OK",
                &serde_json::json!({
                    "inuse": HEAP_CUR.load(AtomicOrd::Relaxed),
                    "oslimit": 0,
                    "peak": HEAP_PEAK.load(AtomicOrd::Relaxed),
                    "fakeEntries": fake,
                })
                .to_string(),
            )
        }
        ("PUT", p) if p.starts_with("/proxies/") => {
            let name = pct_decode(p.trim_start_matches("/proxies/"));
            let body = head.split("\r\n\r\n").nth(1).unwrap_or("");
            let chosen = serde_json::from_str::<serde_json::Value>(body)
                .ok()
                .and_then(|v| v.get("name").and_then(|x| x.as_str()).map(|x| x.to_string()));
            match chosen {
                Some(ch) => {
                    let group = st.cfg.proxy_groups.iter().find(|g| g.name == name);
                    match group {
                        Some(g) if g.gtype == "select" || g.gtype == "fallback" => {
                            let in_group = g.proxies.iter().any(|x| x == &ch);
                            let is_node = st.cfg.proxies.iter().any(|pr| pr.name == ch) || ch == "DIRECT" || ch == "REJECT";
                            if in_group || is_node {
                                st.selected.lock().await.insert(name.clone(), ch);
                                let _ = s.write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
                                return;
                            }
                            http_json("400 Bad Request", "{\"message\":\"proxy not exist\"}")
                        }
                        Some(_) => http_json("400 Bad Request", "{\"message\":\"group not selectable\"}"),
                        None => http_json("404 Not Found", "{\"message\":\"Resource not found\"}"),
                    }
                }
                _ => http_json("400 Bad Request", "{\"message\":\"bad proxy name\"}"),
            }
        }
        _ => http_json("404 Not Found", "{\"message\":\"not found\"}"),
    };
    let _ = s.write_all(resp.as_bytes()).await;
}

async fn serve_tcp(addr: SocketAddr, st: Arc<State>, kind: &'static str) {
    let l = match TcpListener::bind(addr).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("[{kind}] bind {addr}: {e}");
            return;
        }
    };
    loop {
        let (s, _) = match l.accept().await {
            Ok(v) => v,
            Err(_) => continue,
        };
        let st = st.clone();
        match kind {
            "socks" => {
                tokio::spawn(handle_socks(s, st));
            }
            #[cfg(target_os = "linux")]
            "redir" => {
                tokio::spawn(handle_redir(s, st));
            }
            "api" => {
                tokio::spawn(api_handle(s, st));
            }
            _ => {}
        }
    }
}

fn parse_listen(s: &str, default: &str) -> SocketAddr {
    let t = if s.is_empty() { default } else { s };
    if let Ok(a) = t.parse::<SocketAddr>() {
        return a;
    }
    if let Some((h, p)) = t.rsplit_once(':') {
        if let Ok(port) = p.parse::<u16>() {
            let ip = if h.is_empty() || h == "0.0.0.0" { "0.0.0.0".to_string() } else { h.to_string() };
            if let Ok(a) = format!("{ip}:{port}").parse::<SocketAddr>() {
                return a;
            }
        }
    }
    default.parse().unwrap()
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let mut dir = PathBuf::from(".");
    let mut file: Option<PathBuf> = None;
    let mut test_only = false;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "-v" | "--version" => {
                println!("mifi-core-rs {VERSION}");
                return Ok(());
            }
            "-t" => test_only = true,
            "-d" => {
                i += 1;
                if i < args.len() {
                    dir = PathBuf::from(&args[i]);
                }
            }
            "-f" => {
                i += 1;
                if i < args.len() {
                    file = Some(PathBuf::from(&args[i]));
                }
            }
            _ => {}
        }
        i += 1;
    }
    let cfg_path = file.unwrap_or_else(|| dir.join("config.yaml"));
    let cfg = rules::load_config(&cfg_path).with_context(|| format!("load {}", cfg_path.display()))?;
    heap_report("before sets");
    let (sets, providers_ok, providers_bad) = rules::load_sets(&cfg, &dir);
    heap_report("after sets");
    if std::env::var_os("MIFI_MEMSTATS").is_some() {
        let mut total = 0usize;
        let mut rows: Vec<(&String, usize)> = sets.iter().map(|(k, v)| (k, v.memory_bytes())).collect();
        rows.sort_by(|a, b| b.1.cmp(&a.1));
        for (k, b) in &rows {
            eprintln!("[memstats] set {k}: {b} bytes");
            total += *b;
        }
        eprintln!("[memstats] sets total: {total} bytes ({providers_ok} ok, {providers_bad} bad)");
    }
    let parsed_rules = rules::parse_rules(&cfg);
    eprintln!(
        "[config] proxies={} groups={} rules={} providers={}",
        cfg.proxies.len(),
        cfg.proxy_groups.len(),
        parsed_rules.len(),
        sets.len()
    );
    let mut vless_ok = 0usize;
    let mut vless_params: HashMap<String, VlessParams> = HashMap::new();
    for p in &cfg.proxies {
        match p.ptype.as_str() {
            "vless" => {
                let vp = parse_vless(p).with_context(|| format!("proxy '{}'", p.name))?;
                vless_params.insert(p.name.clone(), vp);
                vless_ok += 1;
            }
            "socks5" => {}
            other => eprintln!("[config] WARN proxy '{}': type {other} not dialable (kept for API)", p.name),
        }
    }
    if providers_bad > 0 {
        bail!("{providers_bad} rule provider(s) failed to load ({providers_ok} ok)");
    }
    eprintln!("[config] vless/reality nodes validated: {vless_ok}");
    if test_only {
        println!("configuration file {} test is successful (mifi-core-rs {VERSION})", cfg_path.display());
        return Ok(());
    }
    // Runtime memory trimming: everything that is only needed at startup
    // (raw rule strings, provider definitions, YAML `extra` value trees of
    // proxies/groups) is dropped before the long-lived State is built.
    let mut cfg = cfg;
    cfg.rules.clear();
    cfg.rules.shrink_to_fit();
    cfg.rule_providers.clear();
    cfg.rule_providers.shrink_to_fit();
    for p in &mut cfg.proxies {
        p.extra.clear();
        p.extra.shrink_to_fit();
    }
    for g in &mut cfg.proxy_groups {
        g.extra.clear();
        g.extra.shrink_to_fit();
    }
    let fake_range = cfg
        .dns
        .as_ref()
        .and_then(|d| d.fake_ip_range.clone())
        .unwrap_or_else(|| "198.18.0.1/16".to_string());
    let st = Arc::new(State {
        cfg,
        dir,
        selected: Mutex::new(HashMap::new()),
        fake: Mutex::new(FakeIp::new(&fake_range)),
        rules: parsed_rules,
        sets,
        vless: vless_params,
    });
    // The device is single-core: one thread is enough and saves a worker
    // thread (stack + runtime parker) on a 64 MB box.
    heap_report("after trim");
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    rt.block_on(async move {
        let mixed = st.cfg.mixed_port.unwrap_or(0);
        if mixed != 0 {
            let a = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), mixed);
            let st2 = st.clone();
            tokio::spawn(async move { serve_tcp(a, st2, "socks").await });
        }
        if let Some(rp) = st.cfg.redir_port {
            if rp != 0 {
                #[cfg(target_os = "linux")]
                {
                    let a = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), rp);
                    let st2 = st.clone();
                    tokio::spawn(async move { serve_tcp(a, st2, "redir").await });
                }
            }
        }
        if let Some(ec) = st.cfg.external_controller.clone() {
            if !ec.is_empty() {
                let a = parse_listen(&ec, "0.0.0.0:9090");
                let st2 = st.clone();
                tokio::spawn(async move { serve_tcp(a, st2, "api").await });
            }
        }
        if let Some(d) = st.cfg.dns.clone() {
            let enabled = d.enable.unwrap_or(false) && d.enhanced_mode.as_deref() == Some("fake-ip");
            if enabled {
                let a = parse_listen(d.listen.as_deref().unwrap_or("0.0.0.0:1053"), "0.0.0.0:1053");
                let st2 = st.clone();
                tokio::spawn(async move { dns_udp(a, st2).await });
                let st3 = st.clone();
                tokio::spawn(async move { dns_tcp(a, st3).await });
            }
        }
        eprintln!("[mifi-core-rs {VERSION}] started");
        heap_report("started");
        let _ = tokio::signal::ctrl_c().await;
    });
    Ok(())
}

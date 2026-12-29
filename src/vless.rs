// VLESS request header + XTLS Vision (xtls-rprx-vision) framing over an
// already-established TLS/REALITY stream.
//
// Wire formats
// ------------
// VLESS request (uplink, first bytes inside outer TLS):
//   ver(1)=0 | uuid(16) | addon_len(1) | addon | command(1)=1 | port(2 BE)
//   | atyp(1) | addr
// addon for flow: protobuf field 1 string: 0x0a <len> <flow>
// VLESS response (downlink, first bytes): ver(1)=0 | addon_len(1) | addon
//
// Vision framing (both directions, after the VLESS header):
//   first frame only: uuid(16)
//   every frame: cmd(1) | content_len(2 BE) | padding_len(2 BE) | content | padding
//   cmd 0x00 = continue, 0x01 = end (stay inside TLS), 0x02 = end + leave the
//   outer TLS (XTLS splice: from then on raw inner-TLS records on the socket).
//
// Both directions switch to splice independently when the stream being written
// or read carries a complete TLS application-data record (Xray VisionWriter /
// VisionReader): the last framed chunk before the switch carries cmd 0x02 and
// everything after it bypasses the outer TLS layer. The peer switches its
// reader when it sees cmd 0x02, and its writer when its own stream crosses
// the same boundary.

use rand::RngCore;
use std::io;
use std::net::Ipv4Addr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

pub const CMD_CONTINUE: u8 = 0x00;
pub const CMD_END: u8 = 0x01;
pub const CMD_DIRECT: u8 = 0x02;

const MAX_FRAME_CONTENT: usize = 16384;

/// Parse a UUID string (with or without dashes) into 16 bytes.
pub fn parse_uuid(s: &str) -> Option<[u8; 16]> {
    let hex: String = s.chars().filter(|c| *c != '-').collect();
    if hex.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

/// Build the VLESS TCP request header for a target.
pub fn build_vless_request(uuid: &[u8; 16], flow: Option<&str>, host: Option<&str>, ip: Option<Ipv4Addr>, port: u16) -> Vec<u8> {
    let mut v = Vec::with_capacity(64);
    v.push(0); // version
    v.extend_from_slice(uuid);
    match flow {
        Some(f) if !f.is_empty() && f.len() <= 0x7f => {
            let fb = f.as_bytes();
            v.push((2 + fb.len()) as u8);
            v.push(0x0a);
            v.push(fb.len() as u8);
            v.extend_from_slice(fb);
        }
        _ => v.push(0),
    }
    v.push(1); // command: TCP
    v.extend_from_slice(&port.to_be_bytes());
    if let Some(h) = host {
        let hb = h.as_bytes();
        let hb = if hb.len() > 255 { &hb[..255] } else { hb };
        v.push(2); // domain
        v.push(hb.len() as u8);
        v.extend_from_slice(hb);
    } else if let Some(ip) = ip {
        v.push(1);
        v.extend_from_slice(&ip.octets());
    } else {
        v.push(1);
        v.extend_from_slice(&[0, 0, 0, 0]);
    }
    v
}

/// Encode one Vision frame.
pub fn encode_frame(cmd: u8, content: &[u8], padding_len: u16, out: &mut Vec<u8>) {
    out.push(cmd);
    out.extend_from_slice(&(content.len() as u16).to_be_bytes());
    out.extend_from_slice(&padding_len.to_be_bytes());
    out.extend_from_slice(content);
    if padding_len > 0 {
        let mut pad = vec![0u8; padding_len as usize];
        rand::thread_rng().fill_bytes(&mut pad);
        out.extend_from_slice(&pad);
    }
}

/// Parse a Vision frame header: (cmd, content_len, padding_len).
pub fn parse_frame_header(h: &[u8; 5]) -> (u8, usize, usize) {
    let clen = u16::from_be_bytes([h[1], h[2]]) as usize;
    let plen = u16::from_be_bytes([h[3], h[4]]) as usize;
    (h[0], clen, plen)
}

/// Scans the uplink (client -> server) inner TLS byte stream for the first
/// complete TLS application-data record, mirroring Xray's `tlsRecordEnd`:
/// handshake records (type 0x16) keep the padding phase going; a complete
/// application-data record (type 0x17) ends it. A chunk that contains a
/// handshake record never reports a boundary.
#[derive(Default)]
struct TlsScan {
    hdr: [u8; 5],
    hdr_len: usize,
    body_rem: usize,
    rec_type: u8,
    disabled: bool,
}

impl TlsScan {
    fn scan(&mut self, buf: &[u8]) -> Option<usize> {
        if self.disabled || buf.is_empty() {
            return None;
        }
        let mut i = 0usize;
        let mut last_app_end: Option<usize> = None;
        let mut handshake = self.body_rem > 0 && self.rec_type == 0x16;
        while i < buf.len() {
            if self.body_rem > 0 {
                let take = self.body_rem.min(buf.len() - i);
                self.body_rem -= take;
                i += take;
                if self.body_rem == 0 && self.rec_type == 0x17 {
                    last_app_end = Some(i);
                }
                continue;
            }
            self.hdr[self.hdr_len] = buf[i];
            self.hdr_len += 1;
            i += 1;
            if self.hdr_len == 5 {
                let typ = self.hdr[0];
                if !(0x14..=0x17).contains(&typ) || self.hdr[1] != 0x03 {
                    // Not a TLS record stream: never switch.
                    self.disabled = true;
                    self.hdr_len = 0;
                    return None;
                }
                self.rec_type = typ;
                if typ == 0x16 {
                    handshake = true;
                }
                let l = u16::from_be_bytes([self.hdr[3], self.hdr[4]]) as usize;
                self.hdr_len = 0;
                self.body_rem = l;
            }
        }
        if handshake {
            None
        } else {
            last_app_end
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum St {
    Vless1,
    Vless2,
    Addon(usize),
    Uuid(usize),
    Hdr(usize),
    Content(usize),
    Padding(usize),
    Pass,
}

pub struct VlessVisionStream<S> {
    inner: S,
    uuid: [u8; 16],
    vision: bool,
    splice_flag: Arc<AtomicBool>,
    // ---- read side ----
    st: St,
    hdr: [u8; 5],
    pad_rem: usize,
    ended: bool,
    out_queue: Vec<u8>,
    out_off: usize,
    // ---- write side ----
    pending: Vec<u8>,
    pending_off: usize,
    pending_accepted: usize,
    pending_switch_at: Option<usize>,
    vless_header: Vec<u8>,
    header_sent: bool,
    first_frame_sent: bool,
    // ---- uplink splice ----
    write_raw_flag: Arc<AtomicBool>,
    uplink_raw: bool,
    scan: TlsScan,
    // Downlink splice: CMD_DIRECT seen but the frame's content/padding is not
    // fully consumed yet. The outer TLS layer must NOT switch to raw reads
    // until the whole frame has been parsed, otherwise the rest of the frame
    // (still inside outer TLS records) is handed to the inner TLS as garbage.
    splice_pending: bool,
}

impl<S> VlessVisionStream<S> {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        inner: S,
        uuid: [u8; 16],
        flow: Option<&str>,
        host: Option<&str>,
        ip: Option<Ipv4Addr>,
        port: u16,
        splice_flag: Arc<AtomicBool>,
        write_raw_flag: Arc<AtomicBool>,
    ) -> Self {
        let vless_header = build_vless_request(&uuid, flow, host, ip, port);
        let vision = flow == Some("xtls-rprx-vision");
        VlessVisionStream {
            inner,
            uuid,
            vision,
            splice_flag,
            st: St::Vless1,
            hdr: [0; 5],
            pad_rem: 0,
            ended: false,
            out_queue: Vec::new(),
            out_off: 0,
            pending: Vec::new(),
            pending_off: 0,
            pending_accepted: 0,
            pending_switch_at: None,
            vless_header,
            header_sent: false,
            first_frame_sent: false,
            write_raw_flag,
            uplink_raw: false,
            scan: TlsScan::default(),
            splice_pending: false,
        }
    }

    /// Enter the raw-passthrough state. If a CMD_DIRECT frame has just been
    /// fully consumed, flip the outer-TLS splice flag now (not when the frame
    /// header was parsed).
    fn enter_pass(&mut self) {
        self.st = St::Pass;
        if self.splice_pending {
            self.splice_flag.store(true, Ordering::Release);
            self.splice_pending = false;
        }
    }
}

impl<S: AsyncWrite + Unpin> VlessVisionStream<S> {
    /// Drain `pending` into `inner`. Never hands bytes across the splice
    /// boundary to `inner` in one call, and flips `write_raw_flag` exactly at
    /// the boundary. Returns Ready(Ok(())) once pending is empty.
    fn poll_drain_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.pending_off < self.pending.len() {
            let mut end = self.pending.len();
            if let Some(sw) = self.pending_switch_at {
                if sw > self.pending_off {
                    end = sw;
                }
            }
            match Pin::new(&mut self.inner).poll_write(cx, &self.pending[self.pending_off..end]) {
                Poll::Ready(Ok(0)) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                Poll::Ready(Ok(n)) => {
                    self.pending_off += n;
                    if let Some(sw) = self.pending_switch_at {
                        if self.pending_off >= sw {
                            self.write_raw_flag.store(true, Ordering::Release);
                            self.pending_switch_at = None;
                        }
                    }
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        Poll::Ready(Ok(()))
    }
}

fn poll_read_some<S: AsyncRead + Unpin>(inner: &mut S, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
    let mut rb = ReadBuf::new(buf);
    match Pin::new(inner).poll_read(cx, &mut rb) {
        Poll::Ready(Ok(())) => {
            let n = rb.filled().len();
            if n == 0 {
                Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()))
            } else {
                Poll::Ready(Ok(n))
            }
        }
        Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
        Poll::Pending => Poll::Pending,
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for VlessVisionStream<S> {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            // 1. drain already-decoded content
            if this.out_off < this.out_queue.len() {
                let avail = this.out_queue.len() - this.out_off;
                let n = avail.min(buf.remaining());
                buf.put_slice(&this.out_queue[this.out_off..this.out_off + n]);
                this.out_off += n;
                if this.out_off >= this.out_queue.len() {
                    this.out_queue.clear();
                    this.out_off = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if buf.remaining() == 0 {
                return Poll::Ready(Ok(()));
            }
            // 2. advance the parser state machine
            match this.st {
                St::Pass => return Pin::new(&mut this.inner).poll_read(cx, buf),
                St::Vless1 => {
                    let mut b = [0u8; 1];
                    match poll_read_some(&mut this.inner, cx, &mut b) {
                        Poll::Ready(Ok(_)) => {
                            if b[0] != 0 {
                                return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, format!("bad VLESS response version {}", b[0]))));
                            }
                            this.st = St::Vless2;
                        }
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Pending => return Poll::Pending,
                    }
                }
                St::Vless2 => {
                    let mut b = [0u8; 1];
                    match poll_read_some(&mut this.inner, cx, &mut b) {
                        Poll::Ready(Ok(_)) => {
                            let l = b[0] as usize;
                            this.st = if l == 0 {
                                if this.vision { St::Uuid(0) } else { St::Pass }
                            } else {
                                St::Addon(l)
                            };
                        }
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Pending => return Poll::Pending,
                    }
                }
                St::Addon(rem) => {
                    let take = rem.min(64);
                    let mut b = [0u8; 64];
                    match poll_read_some(&mut this.inner, cx, &mut b[..take]) {
                        Poll::Ready(Ok(n)) => {
                            let left = rem - n;
                            this.st = if left > 0 {
                                St::Addon(left)
                            } else if this.vision {
                                St::Uuid(0)
                            } else {
                                St::Pass
                            };
                        }
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Pending => return Poll::Pending,
                    }
                }
                St::Uuid(filled) => {
                    let mut b = [0u8; 16];
                    let need = 16 - filled;
                    match poll_read_some(&mut this.inner, cx, &mut b[..need]) {
                        Poll::Ready(Ok(n)) => {
                            let f = filled + n;
                            if f < 16 {
                                this.st = St::Uuid(f);
                            } else {
                                this.hdr = [0; 5];
                                this.st = St::Hdr(0);
                            }
                        }
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Pending => return Poll::Pending,
                    }
                }
                St::Hdr(filled) => {
                    let mut b = [0u8; 5];
                    let need = 5 - filled;
                    match poll_read_some(&mut this.inner, cx, &mut b[..need]) {
                        Poll::Ready(Ok(n)) => {
                            this.hdr[filled..filled + n].copy_from_slice(&b[..n]);
                            let now = filled + n;
                            if now < 5 {
                                this.st = St::Hdr(now);
                            } else {
                                let (cmd, clen, plen) = parse_frame_header(&this.hdr);
                                this.pad_rem = plen;
                                match cmd {
                                    CMD_CONTINUE => {}
                                    CMD_END => this.ended = true,
                                    CMD_DIRECT => {
                                        this.ended = true;
                                        // Flip the outer-TLS splice flag only after the
                                        // whole frame (content+padding) has been consumed;
                                        // see enter_pass().
                                        this.splice_pending = true;
                                    }
                                    other => {
                                        return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, format!("unknown Vision command {other:#x}"))));
                                    }
                                }
                                if clen > 0 {
                                    this.st = St::Content(clen);
                                } else if plen > 0 {
                                    this.st = St::Padding(plen);
                                } else if this.ended {
                                    this.enter_pass();
                                } else {
                                    this.st = St::Hdr(0);
                                }
                            }
                        }
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Pending => return Poll::Pending,
                    }
                }
                St::Content(rem) => {
                    let take = rem.min(8192);
                    let mut b = [0u8; 8192];
                    match poll_read_some(&mut this.inner, cx, &mut b[..take]) {
                        Poll::Ready(Ok(n)) => {
                            this.out_queue.extend_from_slice(&b[..n]);
                            let left = rem - n;
                            if left > 0 {
                                this.st = St::Content(left);
                            } else if this.pad_rem > 0 {
                                this.st = St::Padding(this.pad_rem);
                            } else if this.ended {
                                this.enter_pass();
                            } else {
                                this.st = St::Hdr(0);
                            }
                        }
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Pending => return Poll::Pending,
                    }
                }
                St::Padding(rem) => {
                    let take = rem.min(4096);
                    let mut b = [0u8; 4096];
                    match poll_read_some(&mut this.inner, cx, &mut b[..take]) {
                        Poll::Ready(Ok(n)) => {
                            let left = rem - n;
                            if left > 0 {
                                this.st = St::Padding(left);
                            } else if this.ended {
                                this.enter_pass();
                            } else {
                                this.st = St::Hdr(0);
                            }
                        }
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Pending => return Poll::Pending,
                    }
                }
            }
            // loop back: drain out_queue if any
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for VlessVisionStream<S> {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        loop {
            // 1. finish whatever was queued by the previous call
            match this.poll_drain_pending(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
            if !this.pending.is_empty() {
                // Pending buffer drained fully now: complete that call.
                let a = this.pending_accepted;
                this.pending.clear();
                this.pending_off = 0;
                this.pending_accepted = 0;
                return Poll::Ready(Ok(a));
            }
            if buf.is_empty() {
                return Poll::Ready(Ok(0));
            }
            if !this.vision {
                // Plain VLESS: request header on the first write, then raw bytes.
                let take = buf.len().min(MAX_FRAME_CONTENT);
                this.pending.clear();
                if !this.header_sent {
                    this.pending.extend_from_slice(&this.vless_header);
                    this.header_sent = true;
                }
                this.pending.extend_from_slice(&buf[..take]);
                this.pending_off = 0;
                this.pending_accepted = take;
                continue;
            }
            if this.uplink_raw {
                // XTLS Vision uplink splice: raw writes to the inner (TLS) layer,
                // whose write_raw_flag has been flipped at the boundary.
                return Pin::new(&mut this.inner).poll_write(cx, buf);
            }
            let take = buf.len().min(MAX_FRAME_CONTENT);
            let chunk = &buf[..take];
            let boundary = this.scan.scan(chunk);
            // Reuse the pending buffer's capacity (avoids a fresh ~16 KB
            // allocation per write, which on musl keeps raising the heap).
            this.pending.clear();
            if !this.header_sent {
                this.pending.extend_from_slice(&this.vless_header);
                this.header_sent = true;
            }
            let mut switch_at: Option<usize> = None;
            match boundary {
                Some(k) => {
                    let head = &chunk[..k];
                    if !this.first_frame_sent {
                        this.pending.extend_from_slice(&this.uuid);
                        let pad = (rand::random::<u8>() as u16) + 1;
                        encode_frame(CMD_DIRECT, head, pad, &mut this.pending);
                        this.first_frame_sent = true;
                    } else {
                        encode_frame(CMD_DIRECT, head, 0, &mut this.pending);
                    }
                    switch_at = Some(this.pending.len());
                    this.pending.extend_from_slice(&chunk[k..]); // raw tail, after the switch
                    this.uplink_raw = true;
                }
                None => {
                    if !this.first_frame_sent {
                        this.pending.extend_from_slice(&this.uuid);
                        let pad = (rand::random::<u8>() as u16) + 1;
                        encode_frame(CMD_CONTINUE, chunk, pad, &mut this.pending);
                        this.first_frame_sent = true;
                    } else {
                        encode_frame(CMD_CONTINUE, chunk, 0, &mut this.pending);
                    }
                }
            }
            this.pending_off = 0;
            this.pending_accepted = take;
            this.pending_switch_at = switch_at;
            // loop to drain
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.poll_drain_pending(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => return Poll::Pending,
        }
        this.pending.clear();
        this.pending_off = 0;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.poll_drain_pending(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => return Poll::Pending,
        }
        this.pending.clear();
        this.pending_off = 0;
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{duplex, AsyncReadExt, AsyncWriteExt};

    fn flags() -> (Arc<AtomicBool>, Arc<AtomicBool>) {
        (Arc::new(AtomicBool::new(false)), Arc::new(AtomicBool::new(false)))
    }

    #[test]
    fn uuid_parse() {
        let u = parse_uuid("5415d8e0-df92-3655-afa4-b79de66413f5").unwrap();
        assert_eq!(u, [0x54, 0x15, 0xd8, 0xe0, 0xdf, 0x92, 0x36, 0x55, 0xaf, 0xa4, 0xb7, 0x9d, 0xe6, 0x64, 0x13, 0xf5]);
        assert_eq!(parse_uuid("5415d8e0df923655afa4b79de66413f5"), Some(u));
        assert!(parse_uuid("nope").is_none());
    }

    #[test]
    fn vless_request_layout() {
        let uuid = [0x11u8; 16];
        let h = build_vless_request(&uuid, Some("xtls-rprx-vision"), Some("example.com"), None, 443);
        assert_eq!(h[0], 0);
        assert_eq!(&h[1..17], &uuid);
        assert_eq!(h[17], 2 + 16);
        assert_eq!(h[18], 0x0a);
        assert_eq!(h[19], 16);
        assert_eq!(&h[20..36], b"xtls-rprx-vision");
        assert_eq!(h[36], 1);
        assert_eq!(u16::from_be_bytes([h[37], h[38]]), 443);
        assert_eq!(h[39], 2);
        assert_eq!(h[40], 11);
        assert_eq!(&h[41..52], b"example.com");
        let h2 = build_vless_request(&uuid, None, None, Some(Ipv4Addr::new(1, 2, 3, 4)), 80);
        assert_eq!(h2[17], 0);
        assert_eq!(h2[18], 1);
        assert_eq!(h2[21], 1);
        assert_eq!(&h2[22..26], &[1, 2, 3, 4]);
    }

    #[test]
    fn tls_scanner_handshake_then_appdata() {
        let hs = [0x16u8, 0x03, 0x01, 0x00, 0x04, 1, 2, 3, 4];
        let app = [0x17u8, 0x03, 0x03, 0x00, 0x06, 9, 9, 9, 9, 9, 9];
        let mut st = TlsScan::default();
        assert_eq!(st.scan(&hs), None);
        assert_eq!(st.scan(&app), Some(app.len()));
        // handshake and app-data in one chunk -> no switch yet
        let mut st2 = TlsScan::default();
        let mut both = hs.to_vec();
        both.extend_from_slice(&app);
        assert_eq!(st2.scan(&both), None);
        // app-data split across chunks
        let mut st3 = TlsScan::default();
        assert_eq!(st3.scan(&app[..7]), None);
        assert_eq!(st3.scan(&app[7..]), Some(4));
        // non-TLS data disables scanning
        let mut st4 = TlsScan::default();
        assert_eq!(st4.scan(b"GET / HTTP/1.1\r\n"), None);
        assert!(st4.disabled);
    }

    #[tokio::test]
    async fn write_framing_and_first_uuid() {
        let (client, mut server) = duplex(1 << 20);
        let uuid = [0xabu8; 16];
        let (flag, wflag) = flags();
        let mut s = VlessVisionStream::new(client, uuid, Some("xtls-rprx-vision"), Some("example.com"), None, 443, flag.clone(), wflag);
        let payload = b"hello vision";
        let n = s.write(payload).await.unwrap();
        assert_eq!(n, payload.len());
        s.flush().await.unwrap();
        drop(s);
        let mut wire = Vec::new();
        server.read_to_end(&mut wire).await.unwrap();
        assert_eq!(wire[0], 0);
        assert_eq!(&wire[1..17], &uuid);
        let hl = 17 + 1 + wire[17] as usize + 1 + 2 + 1 + 1 + 11;
        assert_eq!(&wire[hl..hl + 16], &uuid);
        let cmd = wire[hl + 16];
        let clen = u16::from_be_bytes([wire[hl + 17], wire[hl + 18]]) as usize;
        let plen = u16::from_be_bytes([wire[hl + 19], wire[hl + 20]]) as usize;
        assert_eq!(cmd, CMD_CONTINUE);
        assert_eq!(clen, payload.len());
        assert!(plen >= 1);
        assert_eq!(&wire[hl + 21..hl + 21 + clen], payload);
    }

    #[tokio::test]
    async fn uplink_switches_to_direct_on_appdata() {
        let (client, mut server) = duplex(1 << 20);
        let uuid = [0x12u8; 16];
        let (flag, wflag) = flags();
        let mut s = VlessVisionStream::new(client, uuid, Some("xtls-rprx-vision"), Some("example.com"), None, 443, flag.clone(), wflag.clone());
        // inner TLS ClientHello (handshake record) -> framed
        let hs = [0x16u8, 0x03, 0x01, 0x00, 0x04, 1, 2, 3, 4];
        s.write_all(&hs).await.unwrap();
        s.flush().await.unwrap();
        assert!(!wflag.load(Ordering::Acquire));
        // inner TLS application data record -> cmd DIRECT frame for it, then raw writes
        let app = [0x17u8, 0x03, 0x03, 0x00, 0x06, 9, 9, 9, 9, 9, 9];
        s.write_all(&app).await.unwrap();
        s.flush().await.unwrap();
        assert!(wflag.load(Ordering::Acquire));
        s.write_all(b"RAWTAIL").await.unwrap();
        s.write_all(b"RAWAFTER").await.unwrap();
        s.flush().await.unwrap();
        drop(s);
        let mut wire = Vec::new();
        server.read_to_end(&mut wire).await.unwrap();
        // parse: VLESS header, vision frame(uuid + cmd0 + hs), vision frame(cmd2 + app), then raw "RAWTAILRAWAFTER"
        let hl = 17 + 1 + wire[17] as usize + 1 + 2 + 1 + 1 + 11;
        let mut p = hl;
        assert_eq!(&wire[p..p + 16], &uuid);
        p += 16;
        assert_eq!(wire[p], CMD_CONTINUE);
        let clen = u16::from_be_bytes([wire[p + 1], wire[p + 2]]) as usize;
        let plen = u16::from_be_bytes([wire[p + 3], wire[p + 4]]) as usize;
        p += 5;
        assert_eq!(&wire[p..p + clen], &hs);
        p += clen + plen;
        assert_eq!(wire[p], CMD_DIRECT);
        let clen2 = u16::from_be_bytes([wire[p + 1], wire[p + 2]]) as usize;
        let plen2 = u16::from_be_bytes([wire[p + 3], wire[p + 4]]) as usize;
        p += 5;
        assert_eq!(&wire[p..p + clen2], &app);
        p += clen2 + plen2;
        assert_eq!(&wire[p..], b"RAWTAILRAWAFTER");
    }

    #[tokio::test]
    async fn read_frames_then_direct_raw_passthrough() {
        let (mut server, client) = duplex(1 << 20);
        let uuid = [0x77u8; 16];
        let (flag, wflag) = flags();
        let mut s = VlessVisionStream::new(client, uuid, Some("xtls-rprx-vision"), Some("example.com"), None, 443, flag.clone(), wflag);
        let mut w = vec![0u8, 0u8];
        w.extend_from_slice(&uuid);
        encode_frame(CMD_CONTINUE, b"hello", 3, &mut w);
        encode_frame(CMD_DIRECT, b"world", 0, &mut w);
        w.extend_from_slice(b"RAWDATA");
        server.write_all(&w).await.unwrap();
        drop(server);
        let mut out = Vec::new();
        s.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, b"helloworldRAWDATA");
        assert!(flag.load(Ordering::Acquire));
    }

    #[tokio::test]
    async fn downlink_splice_flag_waits_for_whole_direct_frame() {
        let (mut server, client) = duplex(1 << 16);
        let uuid = [0x66u8; 16];
        let (flag, wflag) = flags();
        let mut s = VlessVisionStream::new(client, uuid, Some("xtls-rprx-vision"), Some("example.com"), None, 443, flag.clone(), wflag);
        let mut w = vec![0u8, 0u8];
        w.extend_from_slice(&uuid);
        encode_frame(CMD_DIRECT, b"0123456789abcdefghij", 5, &mut w);
        w.extend_from_slice(b"RAWDATA");
        server.write_all(&w).await.unwrap();
        drop(server);
        let mut b1 = [0u8; 10];
        assert_eq!(s.read(&mut b1).await.unwrap(), 10);
        assert!(!flag.load(Ordering::Acquire), "flag flipped while content still unread");
        let mut b2 = [0u8; 10];
        assert_eq!(s.read(&mut b2).await.unwrap(), 10);
        assert!(!flag.load(Ordering::Acquire), "flag flipped before padding consumed");
        let mut b3 = [0u8; 16];
        let n3 = s.read(&mut b3).await.unwrap();
        assert_eq!(&b3[..n3], b"RAWDATA");
        assert!(flag.load(Ordering::Acquire));
    }

    #[tokio::test]
    async fn read_end_stays_in_tls() {
        let (mut server, client) = duplex(1 << 20);
        let uuid = [0x55u8; 16];
        let (flag, wflag) = flags();
        let mut s = VlessVisionStream::new(client, uuid, Some("xtls-rprx-vision"), Some("example.com"), None, 80, flag.clone(), wflag);
        let mut w = vec![0u8, 0u8];
        w.extend_from_slice(&uuid);
        encode_frame(CMD_END, b"abc", 0, &mut w);
        w.extend_from_slice(b"tls-encrypted-payload");
        server.write_all(&w).await.unwrap();
        drop(server);
        let mut out = Vec::new();
        s.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, b"abctls-encrypted-payload");
        assert!(!flag.load(Ordering::Acquire));
    }
}

#[cfg(test)]
mod tests_plain {
    use super::*;
    use tokio::io::{duplex, AsyncReadExt, AsyncWriteExt};

    fn flags() -> (Arc<AtomicBool>, Arc<AtomicBool>) {
        (Arc::new(AtomicBool::new(false)), Arc::new(AtomicBool::new(false)))
    }

    #[tokio::test]
    async fn plain_vless_without_flow_has_no_framing() {
        let (client, mut server) = duplex(1 << 16);
        let uuid = [0x33u8; 16];
        let (flag, wflag) = flags();
        let mut s = VlessVisionStream::new(client, uuid, None, Some("example.com"), None, 80, flag, wflag);
        s.write_all(b"RAWPAYLOAD").await.unwrap();
        s.flush().await.unwrap();
        drop(s);
        let mut wire = Vec::new();
        server.read_to_end(&mut wire).await.unwrap();
        assert_eq!(wire[17], 0);
        let hl = 17 + 1 + 1 + 2 + 1 + 1 + 11;
        assert_eq!(&wire[hl..], b"RAWPAYLOAD");
    }

    #[tokio::test]
    async fn plain_vless_read_passthrough() {
        let (mut server, client) = duplex(1 << 16);
        let uuid = [0x44u8; 16];
        let (flag, wflag) = flags();
        let mut s = VlessVisionStream::new(client, uuid, None, Some("example.com"), None, 80, flag, wflag);
        server.write_all(&[0u8, 0u8]).await.unwrap();
        server.write_all(b"RAWDATA").await.unwrap();
        drop(server);
        let mut out = Vec::new();
        s.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, b"RAWDATA");
    }
}

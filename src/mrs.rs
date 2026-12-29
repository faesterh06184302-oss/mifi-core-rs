// mrs (mihomo rule-set binary) decoder for the mifi-core-rs subset.
//
// Format (from MetaCubeX/mihomo rules/provider/mrs_reader.go + strategies):
//   file = zstd( [magic "MRS\x01"][behavior:u8][count:i64 BE][extra_len:i64 BE]
//                 [extra bytes]
//                 [inner: u8 version=1 + behavior-specific data] )
//   behavior 0 = domain   -> succinct domain trie (leaves, labelBitmap, labels)
//   behavior 1 = ipcidr   -> 16-byte address range pairs (IPv4 is ::ffff:a.b.c.d)
//
// The decoded domain trie is kept in its compact succinct representation and
// queried directly (port of mihomo's DomainSet.Has), so a large set such as
// cn.mrs stays ~0.9 MB in memory instead of hundreds of thousands of strings.

use anyhow::{anyhow, bail, Context, Result};
use std::io::Read;

#[derive(Debug)]
pub struct DomainSet {
    leaves: Vec<u64>,
    label_bitmap: Vec<u64>,
    labels: PackedLabels,
}

/// Domain-trie labels. `.mrs` stores one ASCII byte per trie node (652 KB for
/// the cn set, 39 distinct characters). When the alphabet fits in 6 bits
/// (always true for real sets: lowercase, digits, '-', '_', '.', '+', '*'),
/// pack 6 bits per label -> 25 % smaller; anything wider falls back to raw.
#[derive(Debug)]
struct PackedLabels {
    data: Vec<u8>,
    sym: [u8; 64],
    packed: bool,
    len: usize,
}

impl PackedLabels {
    fn new(raw: &[u8]) -> Self {
        let mut present = [false; 256];
        for &b in raw {
            present[b as usize] = true;
        }
        let mut sym = [0u8; 64];
        let mut n = 0usize;
        let mut unique = 0usize;
        for (c, &p) in present.iter().enumerate() {
            if p {
                unique += 1;
                if n < 64 {
                    sym[n] = c as u8;
                    n += 1;
                }
            }
        }
        if unique <= 64 {
            let mut code_of = [0u8; 256];
            for (i, c) in sym[..n].iter().enumerate() {
                code_of[*c as usize] = i as u8;
            }
            let mut out = Vec::with_capacity((raw.len() * 6 + 7) / 8);
            let mut acc: u32 = 0;
            let mut bits: u32 = 0;
            for &b in raw {
                acc |= (code_of[b as usize] as u32) << bits;
                bits += 6;
                while bits >= 8 {
                    out.push((acc & 0xff) as u8);
                    acc >>= 8;
                    bits -= 8;
                }
            }
            if bits > 0 {
                out.push((acc & 0xff) as u8);
            }
            PackedLabels { data: out, sym, packed: true, len: raw.len() }
        } else {
            PackedLabels { data: raw.to_vec(), sym, packed: false, len: raw.len() }
        }
    }

    #[inline]
    fn get(&self, i: usize) -> u8 {
        if self.packed {
            let bit = i * 6;
            let byte = bit >> 3;
            let sh = bit & 7;
            let lo = self.data[byte] as u16;
            let hi = *self.data.get(byte + 1).unwrap_or(&0) as u16;
            let code = (((lo | (hi << 8)) >> sh) & 0x3f) as usize;
            self.sym[code]
        } else {
            self.data[i]
        }
    }

    fn len(&self) -> usize {
        self.len
    }

    fn memory_bytes(&self) -> usize {
        self.data.len()
    }
}

#[derive(Debug)]
pub struct CidrSet {
    /// Inclusive IPv4 ranges `(lo, hi)` in host byte order (big-endian u32).
    ranges: Vec<(u32, u32)>,
}

pub enum MrsSet {
    Domain(DomainSet),
    Cidr(CidrSet),
}

fn rd_i64(d: &[u8], off: &mut usize) -> Result<i64> {
    if *off + 8 > d.len() {
        bail!("mrs: truncated int64");
    }
    let v = i64::from_be_bytes(d[*off..*off + 8].try_into().unwrap());
    *off += 8;
    Ok(v)
}

fn rd_len(d: &[u8], off: &mut usize, item_bytes: usize) -> Result<usize> {
    let n = rd_i64(d, off)?;
    if n < 0 {
        bail!("mrs: negative length");
    }
    let n = n as usize;
    let need = n.checked_mul(item_bytes).ok_or_else(|| anyhow!("mrs: length overflow"))?;
    if *off + need > d.len() {
        bail!("mrs: truncated data (need {need} at {})", *off);
    }
    Ok(n)
}

fn rd_u64s(d: &[u8], off: &mut usize, limit_elems: usize) -> Result<Vec<u64>> {
    let n = rd_len(d, off, 8)?;
    if n > limit_elems {
        bail!("mrs: bitmap too large ({n})");
    }
    let mut v = Vec::with_capacity(n);
    for _ in 0..n {
        v.push(u64::from_be_bytes(d[*off..*off + 8].try_into().unwrap()));
        *off += 8;
    }
    Ok(v)
}

impl DomainSet {
    fn parse(d: &[u8], off: &mut usize) -> Result<Self> {
        let max_elems = 1 << 24;
        let leaves = rd_u64s(d, off, max_elems)?;
        let label_bitmap = rd_u64s(d, off, max_elems)?;
        let n = rd_len(d, off, 1)?;
        if n == 0 {
            bail!("mrs: empty labels");
        }
        let labels = PackedLabels::new(&d[*off..*off + n]);
        *off += n;
        Ok(DomainSet { leaves, label_bitmap, labels })
    }

    pub fn memory_bytes(&self) -> usize {
        self.leaves.len() * 8 + self.label_bitmap.len() * 8 + self.labels.memory_bytes()
    }

    pub fn parts_bytes(&self) -> (usize, usize, usize) {
        (self.leaves.len() * 8, self.label_bitmap.len() * 8, self.labels.memory_bytes())
    }

    pub fn labels_packed(&self) -> bool {
        self.labels.packed
    }

    pub fn labels_len(&self) -> usize {
        self.labels.len()
    }

    /// Number of terminal leaves (≈ number of entries in the domain set).
    pub fn len_entries(&self) -> usize {
        self.leaves.iter().map(|w| w.count_ones() as usize).sum()
    }

    /// Port of mihomo's `DomainSet.Has`. The internal keys are reversed domain
    /// strings where `+` marks a "this domain and all subdomains" suffix,
    /// `*` matches exactly one label, and `.` is a label separator.
    pub fn has(&self, domain: &str) -> bool {
        // Domains are at most 253 bytes; keep both the reversed key and the
        // wildcard stack on the caller's stack (no per-query heap allocs).
        let db = domain.as_bytes();
        if db.is_empty() || db.len() > 253 {
            return false;
        }
        let mut rev_buf = [0u8; 253];
        let n = db.len();
        for (k, c) in db.iter().rev().enumerate() {
            rev_buf[k] = if c.is_ascii_uppercase() { *c + 32 } else { *c };
        }
        let rev = &rev_buf[..n];
        let bitmap = &self.label_bitmap;
        let leaves = &self.leaves;
        let labels = &self.labels;
        let mut node_id: usize = 0;
        let mut bm_idx: usize = 0;
        let mut i: usize = 0;
        let mut wstack = [(0usize, 0usize); 64];
        let mut wsp: usize = 0; // wildcard stack depth: (bm_idx, key index)
        while i < n {
            'restart: loop {
                let c = rev[i];
                loop {
                    if bit(bitmap, bm_idx) != 0 {
                        // No more labels under this node: try saved wildcards.
                        let mut advanced = false;
                        while wsp > 0 {
                            wsp -= 1;
                            let (w_bm, w_idx) = wstack[wsp];
                            let next_node = count_zeros(bitmap, w_bm + 1);
                            let mut j = w_idx;
                            while j < n && rev[j] != b'.' {
                                j += 1;
                            }
                            if j == n {
                                if bit(leaves, next_node) != 0 {
                                    return true;
                                }
                                continue;
                            }
                            let mut nb = select_one(bitmap, next_node - 1) + 1;
                            while bit(bitmap, nb) == 0 {
                                if labels.get(nb - next_node) == b'.' {
                                    bm_idx = nb;
                                    node_id = next_node;
                                    i = j;
                                    advanced = true;
                                    break;
                                }
                                nb += 1;
                            }
                            if advanced {
                                continue 'restart;
                            }
                        }
                        return false;
                    }
                    let lbl = labels.get(bm_idx - node_id);
                    if lbl == b'+' {
                        return true;
                    } else if lbl == b'*' {
                        if wsp >= wstack.len() {
                            return false;
                        }
                        wstack[wsp] = (bm_idx, i);
                        wsp += 1;
                    } else if lbl == c {
                        break;
                    }
                    bm_idx += 1;
                }
                // Matched label `c`.
                node_id = bm_idx - node_id + 1;
                if i == n - 1 {
                    if bit(leaves, node_id) != 0 {
                        return true;
                    }
                    if wsp == 0 {
                        return false;
                    }
                    bm_idx = select_one(bitmap, node_id);
                    continue 'restart;
                }
                bm_idx = select_one(bitmap, node_id - 1) + 1;
                break 'restart;
            }
            i += 1;
        }
        bit(leaves, node_id) != 0
    }
}

#[inline]
fn bit(bm: &[u64], i: usize) -> u64 {
    match bm.get(i >> 6) {
        Some(w) => (w >> (i & 63)) & 1,
        None => 0,
    }
}

/// Number of 1 bits strictly before bit `i`.
#[inline]
fn rank1(bm: &[u64], i: usize) -> usize {
    let word = i >> 6;
    let off = i & 63;
    let mut r: usize = bm.iter().take(word.min(bm.len())).map(|w| w.count_ones() as usize).sum();
    if word < bm.len() && off > 0 {
        r += (bm[word] & ((1u64 << off) - 1)).count_ones() as usize;
    }
    r
}

/// Number of 0 bits strictly before bit `i`.
#[inline]
fn count_zeros(bm: &[u64], i: usize) -> usize {
    i - rank1(bm, i)
}

/// Index of the `i`-th set bit (0-based). Scans words with popcount; callers
/// pass small indexes (node counts along a domain path), so the scan is short.
fn select_one(bm: &[u64], i: usize) -> usize {
    let mut rem = i;
    for (wi, w) in bm.iter().enumerate() {
        let c = w.count_ones() as usize;
        if rem < c {
            let mut w = *w;
            for _ in 0..rem {
                w &= w - 1;
            }
            return wi * 64 + w.trailing_zeros() as usize;
        }
        rem -= c;
    }
    // Malformed trie: return a large index so lookups fail closed.
    bm.len() * 64 + 1
}

impl CidrSet {
    fn parse(d: &[u8], off: &mut usize) -> Result<Self> {
        let n = rd_len(d, off, 32)?;
        let mut ranges = Vec::with_capacity(n);
        let mut skipped_v6 = 0usize;
        for _ in 0..n {
            let from: [u8; 16] = d[*off..*off + 16].try_into().unwrap();
            *off += 16;
            let to: [u8; 16] = d[*off..*off + 16].try_into().unwrap();
            *off += 16;
            // netip.AddrFrom16(...).Unmap(): IPv4-in-IPv6 becomes plain IPv4.
            if let (Some(a), Some(b)) = (unmap_v4(&from), unmap_v4(&to)) {
                ranges.push((a, b));
            } else {
                skipped_v6 += 1;
            }
        }
        if skipped_v6 > 0 {
            eprintln!("[mrs] ipcidr set: skipped {skipped_v6} non-IPv4 ranges (IPv6 disabled)");
        }
        ranges.sort_unstable();
        // Merge adjacent/overlapping ranges.
        let mut merged: Vec<(u32, u32)> = Vec::with_capacity(ranges.len());
        for (lo, hi) in ranges {
            if let Some(last) = merged.last_mut() {
                if lo <= last.1.saturating_add(1) {
                    if hi > last.1 {
                        last.1 = hi;
                    }
                    continue;
                }
            }
            merged.push((lo, hi));
        }
        Ok(CidrSet { ranges: merged })
    }

    pub fn contains(&self, ip: u32) -> bool {
        // Binary search for the last range whose `lo <= ip`.
        let idx = self.ranges.partition_point(|&(lo, _)| lo <= ip);
        if idx == 0 {
            return false;
        }
        let (_, hi) = self.ranges[idx - 1];
        ip <= hi
    }

    pub fn len(&self) -> usize {
        self.ranges.len()
    }

    pub fn memory_bytes(&self) -> usize {
        self.ranges.len() * std::mem::size_of::<(u32, u32)>()
    }
}

fn unmap_v4(a: &[u8; 16]) -> Option<u32> {
    if a[..10].iter().all(|&b| b == 0) && a[10] == 0xff && a[11] == 0xff {
        Some(u32::from_be_bytes([a[12], a[13], a[14], a[15]]))
    } else {
        None
    }
}

/// Decode a complete `.mrs` buffer.
pub fn decode(buf: &[u8]) -> Result<MrsSet> {
    decode_stream(buf, buf.len().saturating_mul(2).max(64 * 1024))
}

/// Decode a `.mrs` file, streaming the zstd input straight from disk so the
/// compressed bytes are never held in memory next to the decompressed copy.
pub fn decode_file(path: &std::path::Path) -> Result<MrsSet> {
    let f = std::fs::File::open(path).with_context(|| format!("open {}", path.display()))?;
    let hint = f.metadata().map(|m| m.len() as usize).unwrap_or(0);
    decode_stream(std::io::BufReader::new(f), hint.saturating_mul(2).max(64 * 1024))
}

fn decode_stream<R: Read>(src: R, cap_hint: usize) -> Result<MrsSet> {
    let mut dec = ruzstd::StreamingDecoder::new(src).map_err(|e| anyhow!("mrs zstd: {e}"))?;
    // Real mrs sets expand ~1.7-2x; pre-size so read_to_end does not grow and
    // copy the whole buffer (that doubled the startup peak RSS on the device).
    let mut d = Vec::with_capacity(cap_hint.min(8 * 1024 * 1024));
    // Guard against absurd expansion (device has 64 MB RAM).
    let mut limited = (&mut dec).take(64 * 1024 * 1024);
    limited.read_to_end(&mut d).context("mrs zstd decompress")?;
    if d.len() < 21 || d[0..4] != *b"MRS\x01" {
        bail!("mrs: bad magic");
    }
    let behavior = d[4];
    let extra = i64::from_be_bytes(d[13..21].try_into().unwrap());
    if extra < 0 {
        bail!("mrs: invalid extra length");
    }
    let mut off = 21usize + extra as usize;
    if off >= d.len() {
        bail!("mrs: truncated header");
    }
    let ver = d[off];
    off += 1;
    if ver != 1 {
        bail!("mrs: unsupported inner version {ver}");
    }
    match behavior {
        0 => Ok(MrsSet::Domain(DomainSet::parse(&d, &mut off)?)),
        1 => Ok(MrsSet::Cidr(CidrSet::parse(&d, &mut off)?)),
        b => bail!("mrs: unsupported behavior {b}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(name: &str) -> Vec<u8> {
        use base64::Engine;
        let p = format!("{}/tests/fixtures/{}.b64", env!("CARGO_MANIFEST_DIR"), name);
        let text = std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("read {p}: {e}"));
        let clean: String = text.chars().filter(|c| !c.is_whitespace()).collect();
        base64::engine::general_purpose::STANDARD
            .decode(clean)
            .unwrap_or_else(|e| panic!("decode {p}: {e}"))
    }

    #[test]
    fn packed_labels_roundtrip() {
        // <= 64 distinct symbols -> 6-bit packed, must round-trip exactly
        let raw = b"abc..++xyz-019abc+*.z";
        let p = PackedLabels::new(raw);
        assert!(p.packed);
        assert_eq!(p.len(), raw.len());
        assert!(p.memory_bytes() < raw.len());
        for (i, &b) in raw.iter().enumerate() {
            assert_eq!(p.get(i), b, "label {i}");
        }
        // > 64 distinct symbols -> raw fallback
        let mut wide = Vec::new();
        for c in 0u8..=80u8 {
            wide.push(c);
        }
        let w = PackedLabels::new(&wide);
        assert!(!w.packed);
        for (i, &b) in wide.iter().enumerate() {
            assert_eq!(w.get(i), b);
        }
    }

    #[test]
    fn domain_set_private() {
        let set = decode(&fixture("private")).unwrap();
        let MrsSet::Domain(ds) = set else { panic!("expected domain set") };
        assert!(ds.has("localhost"));
        assert!(ds.has("x.localhost"));
        assert!(ds.has("localhost.localdomain"));
        assert!(!ds.has("not-in-private-set-xyz.xyz"));
    }

    #[test]
    fn domain_set_tiktok() {
        let set = decode(&fixture("tiktok")).unwrap();
        let MrsSet::Domain(ds) = set else { panic!("expected domain set") };
        // Decoded patterns seen in this fixture: exact "tiktokd.org" and suffix "+.tiktokd.org"
        assert!(ds.has("tiktokd.org"));
        assert!(ds.has("a.b.tiktokd.org"));
        assert!(!ds.has("sometiktokd.org"));
        assert!(!ds.has("tiktokd.org.evil.com"));
    }

    #[test]
    fn domain_set_cn_keeps_compact() {
        let set = decode(&fixture("google")).unwrap();
        let MrsSet::Domain(ds) = set else { panic!("expected domain set") };
        assert!(ds.has("google.com"));
        assert!(ds.has("www.google.com"));
        assert!(!ds.has("google.com.evil.org"));
        assert!(ds.memory_bytes() < 20_000);
    }

    #[test]
    fn ipcidr_set_cn() {
        let set = decode(&fixture("cn-ip")).unwrap();
        let MrsSet::Cidr(cs) = set else { panic!("expected cidr set") };
        assert!(cs.len() > 100);
        assert!(cs.contains(u32::from(std::net::Ipv4Addr::new(1, 1, 8, 1))));
        assert!(cs.contains(u32::from(std::net::Ipv4Addr::new(1, 2, 4, 255))));
        assert!(!cs.contains(u32::from(std::net::Ipv4Addr::new(8, 8, 8, 8))));
    }

    #[test]
    fn rejects_garbage() {
        assert!(decode(b"not a zstd stream").is_err());
    }

    // Round-trip the select/rank helpers over a small bitmap.
    #[test]
    fn bitmap_helpers() {
        let bm = [2u64, 1];
        assert_eq!(bit(&bm, 1), 1);
        assert_eq!(select_one(&bm, 0), 1);
        assert_eq!(select_one(&bm, 1), 64);
        assert_eq!(rank1(&bm, 4), 1);
        assert_eq!(count_zeros(&bm, 10), 9);
    }
}

# mifi-core-rs

A device-tailored **Rust rewrite** of the proxy core used on the mifi 随身 WiFi
(MDM9607, armv7, 64 MB RAM, 18.7 MB `/data`): a small, mihomo-config-compatible
subset. Replaces the 23 MB Go `mihomo` binary with a static Rust binary.

> Status: **v0.2.5**. Implemented:
> - config subset (mihomo YAML: mixed-port / redir-port / external-controller / secret /
>   dns / proxies / proxy-groups / rules / rule-providers)
> - rule engine: DOMAIN / DOMAIN-SUFFIX / DOMAIN-KEYWORD / DOMAIN-WILDCARD / IP-CIDR /
>   RULE-SET / MATCH, with proxy groups (`select` and simple `url-test` as first-member
>   fallback) and policy resolution
> - **mrs rule-providers** (mihomo binary rule sets, zstd + succinct domain trie /
>   IPv4 range sets; kept compact in memory, ~0.9 MB for the 110k-entry `cn` set),
>   plus yaml / text providers (domain, ipcidr, classical rule lines)
> - fake-ip DNS (UDP+TCP, fake-ip-range / fake-ip-filter; filtered names are resolved
>   via the configured direct/default nameservers using plain UDP, never DoH)
> - SOCKS5 inbound (mixed-port), Linux REDIRECT inbound (SO_ORIGINAL_DST, redir-port)
> - outbounds: **VLESS + REALITY + XTLS Vision** (pure-Rust TLS 1.3 client with
>   X25519MLKEM768 hybrid key share, REALITY session-id auth + certificate HMAC
>   verification, Vision framing with server-side splice switching), DIRECT, SOCKS5.
>   Plain VLESS without flow is supported too (no Vision framing).
> - minimal external-controller API (`/version /configs /proxies /rules /connections
>   /memory`, `PUT /proxies/{name}`) — enough for the device WebUI and guard probe
> - CLI `-v -t -d -f`
>
> **Not implemented**: raw VLESS without TLS, other transports (ws/grpc/http), non-REALITY
> TLS outbounds, other proxy protocols (shadowsocks/vmess/trojan/hysteria), proxy-group
> active health checks (`url-test` just uses the first member + manual `PUT /proxies`),
> TUN/tproxy inbounds, UDP relay inside VLESS, DNS-over-proxy (`nameserver: ip#group`
> and `nameserver-policy` are ignored; direct UDP nameservers are used for real lookups).

## Build

Local (x86_64 check):
```sh
cargo build --release
cargo test
./target/release/mifi-core -v
./target/release/mifi-core -t -d <config dir> -f <config dir>/config.yaml
```

armv7 static (musl), same target as the device — done by GitHub Actions on push/tags
(`.github/workflows/build.yml`): artifact `mifi-core-armv7` and, when `Cargo.toml`'s
version is new on `main` (or on a `v*` tag), a GitHub Release with
`dist/mifi-core-armv7-linux-musleabihf` + `dist/SHA256SUMS`.

Manually:
```sh
docker run --rm -v "$PWD":/home/rust/src -w /home/rust/src \
  messense/rust-musl-cross:armv7-musleabihf \
  cargo build --release --target armv7-unknown-linux-musleabihf
```

## Usage on the mifi

```sh
# syntax/config check (mihomo-like flags)
mifi-core -t -d /data/clash.d -f /data/clash.d/config.yaml
# run
mifi-core -d /data/clash.d -f /data/clash.d/config.yaml
```
Same ports as mihomo: mixed 7890, redir 7891, fake-ip DNS 1053, API 9090.
Existing `/data/clash-ctl`, `/data/clash-tproxy.sh` (REDIRECT web ports + DNS redirect)
and the WebUI `cx_clash` CGI work unchanged. The guard's `GET /version` with
`Authorization: Bearer <secret>` is answered.

Notes for the 64 MB device:
- mrs domain sets are queried directly from the compact succinct trie (no expansion
  into hundreds of thousands of strings); the `cn` set is ~0.9 MB in memory.
- DNS lookups for the proxy node itself bypass the fake-ip DNS: the node domain is
  resolved by plain UDP against `proxy-server-nameserver` / `default-nameserver` /
  `direct-nameserver` (fallback 223.5.5.5, 119.29.29.29), rejecting 198.18.0.0/16
  answers from a local fake-ip DNS.
- Outbound TLS reads exactly one record at a time so XTLS Vision's switch to raw
  downlink records never over-reads.

## Layout
```
src/config.rs   mihomo YAML subset structures
src/rules.rs    rule parsing/evaluation + rule-providers (mrs / yaml / text)
src/mrs.rs      mrs decoder: zstd + succinct domain trie / IPv4 range set
src/tls13.rs    minimal TLS 1.3 client + XTLS REALITY client auth (X25519MLKEM768)
src/vless.rs    VLESS request header + XTLS Vision framing stream
src/main.rs     DNS fake-ip, SOCKS5/REDIRECT inbounds, dialers, REST API, CLI
tests/fixtures  small public mrs sets (MetaCubeX meta-rules-dat) for unit tests
```

## Tests
`cargo test` covers mrs decoding/matching (against real mrs fixtures), classical rule
sets, TLS 1.3 key schedule (RFC 5869 / RFC 8448 vectors), REALITY session-id AEAD round
trip, certificate DER parsing, VLESS header and Vision framing (incl. CMD_DIRECT switch).

## Changelog
- **v0.2.5** — cap kernel TCP socket buffers (`SO_RCVBUF` 512 KB from the node, 128 KB uplink,
  256 KB for DIRECT, 512 KB to LAN clients) so bursts cannot balloon skb memory until the
  kernel OOM-kills the proxy on the 64 MB device; throughput unchanged (~1.5 MB/s/stream).
- **v0.2.4** — lower steady-state memory under real traffic: shared `Arc<str>` fake-ip
  domain strings with per-entry eviction (cap 2048 instead of clear-all at 4096),
  reuse per-connection buffers instead of allocating per write/TLS record (Vision
  pending buffer, TLS record buffer, stack buffers for Vision content/padding reads),
  and a real `/memory` API (`inuse`/`peak` heap bytes + `fakeEntries`) backed by the
  counting allocator.
- **v0.2.3** — mihomo-compatible API for the device WebUI: `GET /proxies/{name}`,
  `GET /providers/rules`, group types as `Selector`/`URLTest`, node `history:[]`,
  percent-decoded proxy/group names (`PUT /proxies/{name}` works for Chinese group
  names). Fixes WebUI clash page (nodes selectable, rule-set counts shown).
- **v0.2.2** — memory reductions for the 64 MB device (same config, measured with
  `MIFI_MEMSTATS=1`): 6-bit packed domain-trie labels (cn set labels 652 KB -> 489 KB,
  all rule sets 997 KB -> 825 KB), mrs decode streams zstd straight from the file and
  pre-sizes the output buffer, runtime is a single-thread tokio current-thread runtime,
  VLESS/REALITY node params are parsed once and the YAML `extra` trees + raw rules +
  provider definitions are dropped after startup, `DomainSet::has` uses a stack buffer
  instead of per-query Vec allocations, and fake-ip mappings are capped at 4096
  entries. Steady heap 1062 -> 896 KB, startup heap peak 3535 -> 2888 KB. Also adds a
  counting allocator + `MIFI_MEMSTATS=1` heap report.
- **v0.2.1** — fix XTLS Vision downlink splice race: the outer-TLS raw-read switch
  (`splice_flag`) is now deferred until the whole `CMD_DIRECT` frame (content + padding)
  has been parsed. Previously it was flipped while the frame header was seen, so a frame
  spanning outer TLS records caused the rest of the frame to be read as raw inner-TLS
  bytes and corrupted the inner stream (observed as concurrent downloads failing with
  `bad decrypt` / truncated bodies after ~12 KB). Added
  `downlink_splice_flag_waits_for_whole_direct_frame` regression test. Also adds
  optional `MIFI_OUTBOUND_BIND=<ip>:0` env var (source-address binding for local tests)
  and `[relay] copy ended` logging.

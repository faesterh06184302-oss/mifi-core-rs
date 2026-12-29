# mifi-core-rs

A device-tailored **Rust rewrite** of the proxy core used on the mifi 随身 WiFi
(MDM9607, armv7, 64 MB RAM, 18.7 MB `/data`): a small, mihomo-config-compatible
subset. Replaces the 23 MB Go `mihomo` binary with a static Rust binary.

> Status: **v0.1 (early)**. Implemented: config subset (mihomo YAML), rule engine
> (DOMAIN/DOMAIN-SUFFIX/DOMAIN-KEYWORD/DOMAIN-WILDCARD/IP-CIDR/RULE-SET yaml+text/MATCH),
> fake-ip DNS (UDP+TCP), SOCKS5 inbound (mixed-port), Linux REDIRECT inbound
> (SO_ORIGINAL_DST, redir-port), DIRECT and SOCKS5 outbounds, minimal
> external-controller API (`/version /configs /proxies /rules /connections /memory`,
> `PUT /proxies/{name}`), CLI `-v -t -d -f`.
> **Not yet**: VLESS+REALITY+Vision outbound (all subscription nodes are VLESS/REALITY;
> currently returns a clear error), mrs rule-providers (mihomo binary rule sets;
> skipped with a warning), proxy-group url-test health checks, TUN/tproxy.

## Build

Local (x86_64 check):
```sh
cargo build --release
./target/release/mifi-core -v
```

armv7 static (musl), same target as the device — done by GitHub Actions on push/tags
(`.github/workflows/build.yml`), artifact `mifi-core-armv7` + release asset.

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
Existing `/data/clash-ctl`, `/data/clash-tproxy.sh` and the WebUI `cx_clash` CGI work unchanged.

## Layout
```
src/config.rs   mihomo YAML subset structures
src/rules.rs    rule parsing/evaluation + rule-providers (yaml/text)
src/main.rs     DNS fake-ip, SOCKS5/REDIRECT inbounds, dialers, REST API, CLI
```

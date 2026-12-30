# ppcurl — curl with custom PROXY protocol v2 headers

`ppcurl` opens a TCP connection, sends a **PROXY protocol v2** header that you fully control
(addresses, ports, command, arbitrary TLVs, optional CRC32C), then speaks HTTP/1.1 (via [hyper](https://hyper.rs)) or HTTPS (rustls)
over the same connection and shows you everything that went over the wire.

- Source / destination IP and port: from flags, interactive prompts, or random.
- Custom TLVs from the CLI (`--tlv`) or computed in a script.
- Scriptable with [Starlark](https://github.com/bazelbuild/starlark) (a small Python dialect, `--script` / `-e`): change PROXY fields, TLVs, HTTP method, URL, headers, payload; react to the response.
- Any HTTP method (`-X PURGE`, `-X PROPFIND`, ...), raw request-target (`--request-target '*'`), and payloads as raw data, hex, JSON or url-encoded form.
- TLS via rustls, verified against the **OS trust store** (macOS Keychain, Windows cert store, Linux system CA files), plus optional `--cacert` / `bundled-roots`.
- Prints the PROXY header, request headers + body, response headers + body; `--json` for machine-readable output, `-o` to save the body, `-b` for body only.

## Build

```sh
cargo build --release            # target/release/ppcurl
cargo test
```

### amd64 / musl binaries

| command | output |
|---|---|
| `make amd64` | all amd64 targets this host can build (macOS: darwin + linux-musl; Linux: linux-gnu + linux-musl) |
| `make musl-macos` | static `x86_64-unknown-linux-musl` cross-built on macOS (clang + rust-lld, no Docker) |
| `make musl` | static `x86_64-unknown-linux-musl` on Linux (needs `musl-tools`) |
| `make musl-docker` | same, built inside an amd64 `rust:alpine` container |
| `make linux-gnu`, `make darwin-amd64` | other amd64 targets |
| `make image` | `scratch` Docker image containing the static musl binary |

Binaries and `.sha256` files land in `dist/`. Add `FEATURES=bundled-roots` to any target to
compile in Mozilla's root CAs (recommended for musl binaries run in `scratch`/distroless
containers that ship no `/etc/ssl` certs). The OS store is still used when present.

CI (`.github/workflows/release.yml`) builds `x86_64` linux-gnu, linux-musl (plain and
`bundled-roots`), apple-darwin and windows-msvc on every push. Pushing a `v*` tag publishes
them to a GitHub release.

## Usage

```
ppcurl [OPTIONS] [URL]
```

URL scheme defaults to `http://` and the port to 80 (443 for `https://`). An explicit port is
used as given, and the scheme decides whether TLS is used.

```sh
# random PROXY addresses, plain HTTP on port 80
ppcurl example.com

# explicit addresses + TLVs over HTTPS
ppcurl https://lb.internal/health \
  --src-ip 203.0.113.7 --src-port 5555 --dst-ip 10.0.0.1 --dst-port 443 \
  --tlv authority=lb.internal --tlv 0xE0=hex:cafe --tlv unique_id=req-42 --crc32c

# payloads: raw (file / stdin), JSON, hex, form
ppcurl https://localhost:8443/api -k -H 'Content-Type: text/plain' -d @body.txt
ppcurl https://localhost:8443/api -k --data-json '{"a": 1}'
echo hi | ppcurl http://lb:8080/up -X PUT -d @-
ppcurl http://lb:8080/bin --data-hex 'de ad be ef'
ppcurl http://lb:8080/login -F user=bob -F 'pass=s3 cret'

# custom methods and request-targets
ppcurl http://cache:8080/img.png -X PURGE
ppcurl http://lb:8080 -X OPTIONS --request-target '*'

# prompt for anything not given (blank answer = random)
ppcurl -i

# dial a specific IP without DNS, keeping Host / SNI / cert checks for app.example.com
ppcurl https://app.example.com/health --connect-ip 10.1.2.3
ppcurl https://app.example.com --connect-via-ip '[2001:db8::5]:8443'

# JSON transcript for tooling
ppcurl http://lb:8080 --json | jq .response.status
```

### Options

| PROXY v2 | |
|---|---|
| `--src-ip`, `--src-port`, `--dst-ip`, `--dst-port` | header addresses (random if omitted; mixed v4/v6 → TCP6 with v4-mapped addresses) |
| `--tlv TYPE=VALUE` | repeatable. TYPE: `alpn`, `authority`, `unique_id`, `noop`, `netns`, `ssl`, decimal or `0xNN`. VALUE: text, `str:TEXT`, `hex:DEADBEEF`, `b64:...`, `@file` |
| `--crc32c` | append a `PP2_TYPE_CRC32C` TLV computed over the whole header |
| `--local` | send the `LOCAL` command instead of `PROXY` |
| `--no-proxy-header` | don't send a PROXY header (compare with plain behaviour) |
| `-i, --interactive` | prompt for URL / IPs / ports not given (automatic if no URL and stdin is a TTY) |

| HTTP / payload | |
|---|---|
| `-X METHOD` | any token, sent verbatim (`GET`, `PURGE`, `PROPFIND`, `MY-VERB`). Default `GET`, or `POST` when a payload is given |
| `--request-target TARGET` | raw request-line target instead of the URL path, e.g. `*` or `http://x/abs` |
| `-H 'Name: value'` | repeatable. Overrides defaults (`Host`, `User-Agent`, `Accept`, `Connection`, `Content-Length`). `-H 'Name:'` removes one |
| `-d DATA` / `-d @file` / `-d @-` | raw payload (alias `--data-binary`) |
| `--data-hex HEX` | payload as hex; spaces and `:` are ignored |
| `--data-json JSON` / `@file` / `@-` | validated JSON payload; sets `Content-Type: application/json` unless `-H` gives one |
| `-F, --form KEY=VALUE` | repeatable; `application/x-www-form-urlencoded` payload |

`-d`, `--data-hex`, `--data-json` and `-F` are mutually exclusive.

| Connection / TLS | |
|---|---|
| `--connect-ip IP[:PORT]` | dial this IP directly with **no DNS lookup** (aliases `--connect-via-ip`, `--custom-ip-connection`). Port defaults to the URL port; `Host`, SNI and certificate verification still use the URL host. Only IP literals: `10.0.0.5`, `10.0.0.5:8443`, `::1`, `[::1]:8443` |
| `--connect-to HOST[:PORT]` | TCP destination override (host names are resolved; conflicts with `--connect-ip`) |
| `--sni NAME` | TLS server name override |
| `-k, --insecure` | skip certificate verification |
| `--cacert FILE` | extra PEM CA(s) trusted in addition to the OS store |
| `--timeout SECS` | timeout for the whole exchange: connect, PROXY, TLS, request, response (default 30) |

| Output | |
|---|---|
| (default) | `*` connection / PROXY / TLS info, `>` request headers, request body, `<` response headers, response body |
| `-v` | also hex-dump the raw PROXY header |
| `-b, --body-only` | only the response body (raw bytes) |
| `--json` | everything as one JSON document (bodies as `{encoding: utf8\|base64, data}`) |
| `-o FILE` | write the response body to FILE |

Exit status is non-zero on connection, TLS, protocol or script errors.

## Scripting (Starlark)

Scripts are [Starlark](https://github.com/bazelbuild/starlark/blob/master/spec.md), a small,
deterministic Python dialect: `def`, `if`/`for`, list/dict comprehensions, f-strings,
`%` formatting, `lambda`, `json.encode/decode`, `b"bytes"` literals. There are no imports,
classes, `while` or exceptions (use `fail("msg")`).

`--script FILE` (`-s`, repeatable) and `-e CODE` (repeatable, run after files, all in one
shared module) execute **after** CLI values and random defaults are filled in and **before**
the connection is made. Three dicts are in scope; edit them directly or through the helpers:

```python
ppv2    = {"command": "PROXY" | "LOCAL", "src_ip": "…", "src_port": 1234,
           "dst_ip": "…", "dst_port": 443, "crc32c": False,
           "tlvs": [{"type": 0xE0 | "authority", "value": str | bytes | [ints]}]}
request = {"method": "GET", "url": "http://…", "target": None,
           "connect_ip": None | "10.0.0.5" | "10.0.0.5:8443" | "[::1]:443",  # direct dial, no DNS
           "headers": {"name": "value" | ["v1", "v2"]},   # lowercase names; list = repeated header
           "body": str | bytes | [ints] | None}
args    = {"key": "value"}                                  # from --script-arg key=value
```

Changing `request["url"]` changes the host, port and http/https used for the connection.
To drop a header (including the defaults), delete its key or call `remove_header(name)`.
`request` is converted straight to and from an `http::Request` (the type hyper sends), so
the CLI, scripts and the wire share one model.

Define `def on_response(resp)` to run code after the response arrives (`fail()` there makes
ppcurl exit non-zero, handy for assertions):
`resp = {"status", "reason", "version", "headers": {lowercase-name: value}, "body": str, "body_bytes": bytes}`.
`print()` output goes to stderr as `[script] …`, so `--json` / `-b` stay clean.

### Helpers

| request | |
|---|---|
| `set_method(m)` | any method token |
| `set_url(url)`, `set_target(t)` | URL / raw request-target (`"*"`) |
| `set_connect_ip(ip, port=None)` | dial this IP with no DNS (Host/SNI from the URL); `None` restores normal resolution. Overrides `--connect-to` |
| `set_header(name, value)` | case-insensitive replace; `value` may be a list |
| `add_header(name, value)` | append another value for `name` |
| `remove_header(name)`, `get_header(name, default=None)` | |
| `set_body(body, content_type=None)` | str, bytes or `[ints]`; a `GET` becomes `POST` (call `set_method` afterwards to override) |
| `set_json(value)` | `json.encode(value)` + `Content-Type: application/json` |
| `set_form(fields)` | dict or list of `(k, v)` pairs, url-encoded |
| `fail_request(msg)` | abort without sending |

| PROXY v2 | |
|---|---|
| `add_tlv(type, value)` | type as int or name (`"authority"`, `"unique_id"`, ...); value str, bytes or `[ints]` |
| `remove_tlv(type)` | |
| `set_source(ip, port=None)`, `set_destination(ip, port=None)` | |
| `random_ipv4()`, `random_ipv6()`, `random_port()`, `tlv_type(name)` | |

| values | |
|---|---|
| `u8_be(n)`, `u16_be(n)`, `u32_be(n)`, `u64_be(n)`, `ip_bytes("1.2.3.4")`, `to_bytes(x)` | binary values (concatenate bytes with `+`) |
| `hex_encode(x)`, `hex_decode(s)`, `base64_encode(x)`, `base64_decode(s)`, `crc32c(x)` | |
| `url_encode(s)`, `form_encode(fields)` | |
| `now_unix()`, `now_unix_ms()`, `env(name, default="")`, `read_file(path)`, `read_file_bytes(path)` | |

Example: [`examples/tenant.star`](examples/tenant.star)

```sh
ppcurl http://127.0.0.1:8080/api --script examples/tenant.star --script-arg tenant=acme
ppcurl http://lb:8080 -e 'add_tlv(0xE1, u32_be(now_unix()))' -e 'set_header("X-Ts", str(now_unix()))'
ppcurl http://lb:8080/dav -e 'set_method("PROPFIND"); set_header("Depth", "1"); set_body(read_file("q.xml"), "application/xml")'
```

## Testing locally

`tools/ppv2_echo_server.py` is a small PROXY-v2-aware HTTP(S) server that echoes back the
parsed PROXY header, TLVs, request headers and body as JSON:

```sh
python3 tools/ppv2_echo_server.py --port 8080 &
ppcurl 127.0.0.1:8080/hello --tlv 0xE0=hello -b | jq .proxy_v2

# HTTPS (cert/key in PEM)
python3 tools/ppv2_echo_server.py --port 8443 --cert cert.pem --key key.pem &
ppcurl https://localhost:8443/ --cacert ca.pem
```

mod http;
mod ppv2;
mod script;
mod tls;

use anyhow::{Context, Result, bail};
use base64::Engine as _;
use clap::Parser;
use http::{Request, Response};
use ppv2::{Header, Tlv};
use std::io::{BufReader, IsTerminal, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::time::{Duration, Instant};

/// curl-like client that sends a custom PROXY protocol v2 header before HTTP/HTTPS.
#[derive(Parser, Debug)]
#[command(name = "ppcurl", version, about, after_help = AFTER_HELP)]
struct Cli {
    /// Target URL. Scheme defaults to http:// and port to 80 (443 for https).
    url: Option<String>,

    // ---------------- PROXY v2 ----------------
    /// PROXY header source IP (random if omitted).
    #[arg(long, help_heading = "PROXY v2")]
    src_ip: Option<IpAddr>,
    /// PROXY header source port (random if omitted).
    #[arg(long, help_heading = "PROXY v2")]
    src_port: Option<u16>,
    /// PROXY header destination IP (random if omitted).
    #[arg(long, help_heading = "PROXY v2")]
    dst_ip: Option<IpAddr>,
    /// PROXY header destination port (random if omitted).
    #[arg(long, help_heading = "PROXY v2")]
    dst_port: Option<u16>,
    /// Add a TLV: TYPE=VALUE. TYPE: alpn|authority|unique_id|noop|netns|ssl|<0-255>|0xNN.
    /// VALUE: plain text, str:TEXT, hex:DEADBEEF, b64:BASE64 or @FILE. Repeatable.
    #[arg(long = "tlv", value_name = "TYPE=VALUE", help_heading = "PROXY v2")]
    tlvs: Vec<String>,
    /// Append a PP2_TYPE_CRC32C checksum TLV.
    #[arg(long, help_heading = "PROXY v2")]
    crc32c: bool,
    /// Use the LOCAL command instead of PROXY.
    #[arg(long, help_heading = "PROXY v2")]
    local: bool,
    /// Do not send a PROXY header at all (plain curl behaviour, for comparison).
    #[arg(long, help_heading = "PROXY v2")]
    no_proxy_header: bool,
    /// Prompt for URL / addresses / ports that were not given (blank = random).
    #[arg(short = 'i', long, help_heading = "PROXY v2")]
    interactive: bool,

    // ---------------- HTTP ----------------
    /// HTTP method, sent verbatim. Any token works: GET, POST, PURGE, PROPFIND, MY-VERB...
    /// Default: GET, or POST when a body is given.
    #[arg(short = 'X', long = "request", value_name = "METHOD", help_heading = "HTTP")]
    method: Option<String>,
    /// Raw request-target for the request line instead of the URL path, e.g. '*' or an absolute URL.
    #[arg(long, value_name = "TARGET", help_heading = "HTTP")]
    request_target: Option<String>,
    /// Extra header "Name: value". "Name:" removes a default header. Repeatable.
    #[arg(short = 'H', long = "header", value_name = "HEADER", help_heading = "HTTP")]
    headers: Vec<String>,
    /// Payload, sent as-is. @FILE reads a file, @- reads stdin.
    #[arg(short = 'd', long = "data", visible_alias = "data-binary", value_name = "DATA", group = "payload", help_heading = "HTTP")]
    data: Option<String>,
    /// Payload given as hex (e.g. 'deadbeef', spaces/colons allowed).
    #[arg(long, value_name = "HEX", group = "payload", help_heading = "HTTP")]
    data_hex: Option<String>,
    /// JSON payload (validated; @FILE / @- allowed). Sets Content-Type: application/json unless given.
    #[arg(long, value_name = "JSON", group = "payload", help_heading = "HTTP")]
    data_json: Option<String>,
    /// Form field KEY=VALUE, url-encoded as application/x-www-form-urlencoded. Repeatable.
    #[arg(short = 'F', long = "form", value_name = "KEY=VALUE", group = "payload", help_heading = "HTTP")]
    form: Vec<String>,

    // ---------------- Connection / TLS ----------------
    /// Connect to this HOST:PORT instead of the URL's host (Host header & SNI stay the same).
    #[arg(long, value_name = "HOST:PORT", conflicts_with = "connect_ip", help_heading = "Connection")]
    connect_to: Option<String>,
    /// Dial this IP directly, skipping DNS for the URL host. Port defaults to the URL port.
    /// Host header, SNI and certificate checks still use the URL host. Only IP literals accepted.
    #[arg(
        long,
        value_name = "IP[:PORT]",
        visible_aliases = ["connect-via-ip", "custom-ip-connection"],
        help_heading = "Connection"
    )]
    connect_ip: Option<http::ConnectIp>,
    /// Override the TLS SNI / verification name.
    #[arg(long, help_heading = "Connection")]
    sni: Option<String>,
    /// Skip TLS certificate verification.
    #[arg(short = 'k', long, help_heading = "Connection")]
    insecure: bool,
    /// Additional CA bundle (PEM) trusted on top of the OS store.
    #[arg(long, value_name = "FILE", help_heading = "Connection")]
    cacert: Option<PathBuf>,
    /// Connect / read timeout in seconds.
    #[arg(long, default_value_t = 30, help_heading = "Connection")]
    timeout: u64,

    // ---------------- Scripting ----------------
    /// Starlark (Python-like) script that can modify `ppv2` and `request` before sending. Repeatable.
    #[arg(short = 's', long = "script", value_name = "FILE", help_heading = "Scripting")]
    scripts: Vec<PathBuf>,
    /// Inline Starlark code, run after --script files. Repeatable.
    #[arg(short = 'e', long = "eval", value_name = "CODE", help_heading = "Scripting")]
    evals: Vec<String>,
    /// Value exposed to scripts as args["KEY"]. Repeatable.
    #[arg(long = "script-arg", value_name = "KEY=VALUE", help_heading = "Scripting")]
    script_args: Vec<String>,

    // ---------------- Output ----------------
    /// Write the response body to FILE instead of stdout.
    #[arg(short = 'o', long, value_name = "FILE", help_heading = "Output")]
    output: Option<PathBuf>,
    /// Print only the response body (like plain curl).
    #[arg(short = 'b', long, help_heading = "Output")]
    body_only: bool,
    /// Print everything as one JSON document (for piping into jq etc).
    #[arg(long, conflicts_with = "body_only", help_heading = "Output")]
    json: bool,
    /// Also hex-dump the raw PROXY v2 header bytes.
    #[arg(short = 'v', long, help_heading = "Output")]
    verbose: bool,
}

const AFTER_HELP: &str = r#"Examples:
  ppcurl example.com
  ppcurl https://example.com --src-ip 203.0.113.7 --src-port 5555 --tlv authority=example.com --tlv 0xE0=hex:cafe
  ppcurl https://localhost:8443/api -k --data-json '{"a":1}'
  ppcurl http://cache:8080/img.png -X PURGE
  ppcurl http://lb:8080 -X OPTIONS --request-target '*'
  ppcurl https://app.example.com/health --connect-ip 10.1.2.3          # skip DNS, keep Host/SNI
  ppcurl https://app.example.com --connect-via-ip '[2001:db8::5]:8443'
  ppcurl http://lb:8080/login -F user=bob -F 'pass=s3 cret'
  ppcurl http://lb:8080 --script examples/tenant.star --script-arg tenant=acme --json | jq .
  ppcurl http://lb:8080 -e 'add_tlv(0xE1, u32_be(now_unix()))' -e 'set_header("X-Ts", str(now_unix()))'
"#;

fn prompt(label: &str) -> Result<Option<String>> {
    eprint!("{label}: ");
    std::io::stderr().flush()?;
    let mut s = String::new();
    std::io::stdin().read_line(&mut s)?;
    let s = s.trim().to_string();
    Ok(if s.is_empty() { None } else { Some(s) })
}

fn prompt_parse<T: std::str::FromStr>(label: &str) -> Result<Option<T>> {
    loop {
        match prompt(label)? {
            None => return Ok(None),
            Some(s) => match s.parse() {
                Ok(v) => return Ok(Some(v)),
                Err(_) => eprintln!("  invalid value '{s}', try again (blank = random)"),
            },
        }
    }
}

fn random_ip_like(other: Option<IpAddr>) -> IpAddr {
    match other {
        Some(IpAddr::V6(_)) => IpAddr::V6(ppv2::random_ipv6()),
        _ => IpAddr::V4(ppv2::random_ipv4()),
    }
}

fn read_data(d: &str) -> Result<Vec<u8>> {
    if d == "@-" {
        let mut v = Vec::new();
        std::io::Read::read_to_end(&mut std::io::stdin(), &mut v)?;
        Ok(v)
    } else if let Some(p) = d.strip_prefix('@') {
        std::fs::read(p).with_context(|| format!("reading body file {p}"))
    } else {
        Ok(d.as_bytes().to_vec())
    }
}

fn parse_header(h: &str) -> Result<(String, String)> {
    let (k, v) = h.split_once(':').with_context(|| format!("invalid header '{h}', expected 'Name: value'"))?;
    let k = k.trim();
    if k.is_empty() {
        bail!("invalid header '{h}': empty name");
    }
    Ok((k.to_string(), v.trim().to_string()))
}

/// Everything that happened, rendered as text or JSON at the end.
#[derive(Default)]
struct Transcript {
    connect: Option<String>,
    peer: Option<SocketAddr>,
    ppv2: Option<(Header, Vec<u8>)>,
    tls: Option<serde_json::Value>,
    request_head: Option<Vec<u8>>,
    request_body: Vec<u8>,
    response: Option<Response>,
    elapsed_ms: Option<u128>,
    error: Option<String>,
}

fn body_text(b: &[u8]) -> String {
    match std::str::from_utf8(b) {
        Ok(s) => s.to_string(),
        Err(_) => format!("[{} bytes of binary data, use -o FILE to save]", b.len()),
    }
}

fn body_json(b: &[u8]) -> serde_json::Value {
    match std::str::from_utf8(b) {
        Ok(s) => serde_json::json!({ "encoding": "utf8", "data": s }),
        Err(_) => serde_json::json!({ "encoding": "base64", "data": base64::engine::general_purpose::STANDARD.encode(b) }),
    }
}

fn tlv_display(t: &Tlv) -> String {
    let v = match std::str::from_utf8(&t.value) {
        Ok(s) if s.chars().all(|c| !c.is_control()) => format!("{s:?}"),
        _ => format!("hex:{}", ppv2::hex_encode(&t.value)),
    };
    format!("0x{:02X} ({}) len={} {v}", t.kind, ppv2::tlv_name(t.kind), t.value.len())
}

impl Transcript {
    fn render_text(&self, out: &mut impl Write, verbose: bool, body_to_stdout: bool) -> std::io::Result<()> {
        if let Some(c) = &self.connect {
            writeln!(out, "* {c}")?;
        }
        if let Some((h, raw)) = &self.ppv2 {
            let fam = if h.family_byte() == 0x11 { "TCP4" } else { "TCP6" };
            let cmd = if h.local { "LOCAL" } else { "PROXY" };
            writeln!(
                out,
                "* PROXY v2 {cmd} {fam} {} -> {} ({} bytes)",
                SocketAddr::new(h.src_ip, h.src_port),
                SocketAddr::new(h.dst_ip, h.dst_port),
                raw.len()
            )?;
            for t in &h.tlvs {
                writeln!(out, "*   TLV {}", tlv_display(t))?;
            }
            if h.crc32c {
                let n = raw.len();
                writeln!(out, "*   TLV 0x03 (CRC32C) len=4 hex:{}", ppv2::hex_encode(&raw[n - 4..]))?;
            }
            if verbose {
                write!(out, "{}", ppv2::hexdump(raw, "*   "))?;
            }
        }
        if let Some(t) = &self.tls {
            writeln!(
                out,
                "* TLS {} {} ALPN={} verified={}",
                t["version"].as_str().unwrap_or("?"),
                t["cipher"].as_str().unwrap_or("?"),
                t["alpn"].as_str().unwrap_or("-"),
                t["verified"]
            )?;
        }
        if let Some(head) = &self.request_head {
            for line in String::from_utf8_lossy(head).trim_end().split("\r\n") {
                writeln!(out, "> {line}")?;
            }
            writeln!(out, ">")?;
            if !self.request_body.is_empty() {
                writeln!(out, "{}", body_text(&self.request_body))?;
                writeln!(out)?;
            }
        }
        if let Some(r) = &self.response {
            for i in &r.interim {
                writeln!(out, "< {i}")?;
            }
            writeln!(out, "< {} {} {}", r.version, r.status, r.reason)?;
            for (k, v) in &r.headers {
                writeln!(out, "< {k}: {v}")?;
            }
            writeln!(out, "<")?;
            if body_to_stdout {
                writeln!(out, "{}", body_text(&r.body))?;
            }
        }
        if let Some(ms) = self.elapsed_ms {
            writeln!(out, "* completed in {ms} ms")?;
        }
        Ok(())
    }

    fn to_json(&self) -> serde_json::Value {
        let ppv2 = self.ppv2.as_ref().map(|(h, raw)| {
            serde_json::json!({
                "command": if h.local { "LOCAL" } else { "PROXY" },
                "family": if h.family_byte() == 0x11 { "TCP4" } else { "TCP6" },
                "src_ip": h.src_ip.to_string(), "src_port": h.src_port,
                "dst_ip": h.dst_ip.to_string(), "dst_port": h.dst_port,
                "tlvs": h.tlvs.iter().map(|t| serde_json::json!({
                    "type": t.kind, "name": ppv2::tlv_name(t.kind), "hex": ppv2::hex_encode(&t.value),
                    "text": std::str::from_utf8(&t.value).ok(),
                })).collect::<Vec<_>>(),
                "crc32c": h.crc32c,
                "raw_hex": ppv2::hex_encode(raw),
            })
        });
        let request = self.request_head.as_ref().map(|head| {
            let text = String::from_utf8_lossy(head);
            let mut lines = text.split("\r\n");
            let request_line = lines.next().unwrap_or_default().to_string();
            let headers: Vec<_> = lines
                .filter(|l| !l.is_empty())
                .filter_map(|l| l.split_once(':').map(|(k, v)| serde_json::json!([k.trim(), v.trim()])))
                .collect();
            serde_json::json!({ "request_line": request_line, "headers": headers, "body": body_json(&self.request_body) })
        });
        let response = self.response.as_ref().map(|r| {
            serde_json::json!({
                "version": r.version, "status": r.status, "reason": r.reason,
                "interim": r.interim,
                "headers": r.headers.iter().map(|(k, v)| serde_json::json!([k, v])).collect::<Vec<_>>(),
                "body": body_json(&r.body),
            })
        });
        serde_json::json!({
            "connect": self.connect,
            "peer": self.peer.map(|p| p.to_string()),
            "proxy_v2": ppv2,
            "tls": self.tls,
            "request": request,
            "response": response,
            "elapsed_ms": self.elapsed_ms.map(|m| m as u64),
            "error": self.error,
        })
    }
}

fn connect(addr_spec: &str, port: u16, timeout: Duration) -> Result<(TcpStream, SocketAddr)> {
    // Accept "host:port", "[v6]:port", or a bare host / IP (then the URL port is used).
    let spec = if addr_spec.parse::<SocketAddr>().is_ok() || addr_spec.rsplit_once(':').is_some_and(|(h, p)| {
        p.parse::<u16>().is_ok() && (!h.contains(':') || h.ends_with(']'))
    }) {
        addr_spec.to_string()
    } else if addr_spec.contains(':') {
        format!("[{}]:{port}", addr_spec.trim_matches(['[', ']']))
    } else {
        format!("{addr_spec}:{port}")
    };
    let addrs: Vec<SocketAddr> = spec.to_socket_addrs().with_context(|| format!("resolving {spec}"))?.collect();
    let mut last = None;
    for a in &addrs {
        match TcpStream::connect_timeout(a, timeout) {
            Ok(s) => return Ok((s, *a)),
            Err(e) => last = Some(e),
        }
    }
    match last {
        Some(e) => Err(e).with_context(|| format!("connecting to {addr_spec}")),
        None => bail!("{addr_spec} resolved to no addresses"),
    }
}

fn run(cli: &Cli, tr: &mut Transcript) -> Result<()> {
    let interactive = cli.interactive || (cli.url.is_none() && std::io::stdin().is_terminal());

    // ---- URL ----
    let raw_url = match &cli.url {
        Some(u) => u.clone(),
        None if interactive => loop {
            if let Some(u) = prompt("URL (http[s]://host[:port]/path)")? {
                break u;
            }
        },
        None => bail!("no URL given (pass one, or use -i on a terminal)"),
    };
    let url = http::parse_url(&raw_url)?;

    // ---- PROXY v2 fields ----
    let ask = |v: Option<IpAddr>, l: &str| -> Result<Option<IpAddr>> {
        if v.is_none() && interactive { prompt_parse(&format!("{l} [blank=random]")) } else { Ok(v) }
    };
    let askp = |v: Option<u16>, l: &str| -> Result<Option<u16>> {
        if v.is_none() && interactive { prompt_parse(&format!("{l} [blank=random]")) } else { Ok(v) }
    };
    let src_ip = ask(cli.src_ip, "Source IP")?;
    let src_port = askp(cli.src_port, "Source port")?;
    let dst_ip = ask(cli.dst_ip, "Destination IP")?;
    let dst_port = askp(cli.dst_port, "Destination port")?;

    let header = Header {
        local: cli.local,
        src_ip: src_ip.unwrap_or_else(|| random_ip_like(dst_ip)),
        src_port: src_port.unwrap_or_else(ppv2::random_port),
        dst_ip: dst_ip.unwrap_or_else(|| random_ip_like(src_ip)),
        dst_port: dst_port.unwrap_or_else(ppv2::random_port),
        tlvs: cli.tlvs.iter().map(|t| ppv2::parse_tlv_arg(t)).collect::<Result<_>>()?,
        crc32c: cli.crc32c,
    };

    // ---- HTTP request ----
    let mut headers: Vec<(String, String)> = cli.headers.iter().map(|h| parse_header(h)).collect::<Result<_>>()?;
    let (body, content_type) = build_body(cli)?;
    if let Some(ct) = content_type
        && !headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("content-type"))
    {
        headers.push(("Content-Type".into(), ct.into()));
    }
    let has_body = cli.data.is_some() || cli.data_hex.is_some() || cli.data_json.is_some() || !cli.form.is_empty();
    let method = cli.method.clone().unwrap_or_else(|| if has_body { "POST".into() } else { "GET".into() });
    http::validate_method(&method)?;
    let req = Request { method, url, target: cli.request_target.clone(), headers, body, connect_ip: cli.connect_ip };

    let mut send = |h: Header, r: Request| send(cli, tr, h, r).map(Some);

    // ---- Script ----
    if cli.scripts.is_empty() && cli.evals.is_empty() {
        send(header, req)?;
        return Ok(());
    }
    let mut sources = Vec::new();
    for p in &cli.scripts {
        sources.push((p.display().to_string(), std::fs::read_to_string(p).with_context(|| format!("reading {}", p.display()))?));
    }
    for (i, e) in cli.evals.iter().enumerate() {
        sources.push((format!("<eval {}>", i + 1), e.clone()));
    }
    let args = cli
        .script_args
        .iter()
        .map(|a| a.split_once('=').map(|(k, v)| (k.to_string(), v.to_string())).with_context(|| format!("invalid --script-arg '{a}', expected KEY=VALUE")))
        .collect::<Result<Vec<_>>>()?;
    script::run(&sources, &args, &header, &req, send)
}

/// Body bytes plus the Content-Type implied by the option used (if any).
fn build_body(cli: &Cli) -> Result<(Vec<u8>, Option<&'static str>)> {
    if let Some(d) = &cli.data {
        return Ok((read_data(d)?, None));
    }
    if let Some(h) = &cli.data_hex {
        let clean: String = h.chars().filter(|c| !c.is_whitespace() && *c != ':').collect();
        return Ok((ppv2::hex_decode(&clean).context("--data-hex")?, None));
    }
    if let Some(j) = &cli.data_json {
        let raw = read_data(j)?;
        serde_json::from_slice::<serde_json::Value>(&raw).context("--data-json is not valid JSON")?;
        return Ok((raw, Some("application/json")));
    }
    if !cli.form.is_empty() {
        let mut ser = url::form_urlencoded::Serializer::new(String::new());
        for f in &cli.form {
            let (k, v) = f.split_once('=').with_context(|| format!("invalid --form '{f}', expected KEY=VALUE"))?;
            ser.append_pair(k, v);
        }
        return Ok((ser.finish().into_bytes(), Some("application/x-www-form-urlencoded")));
    }
    Ok((Vec::new(), None))
}

/// Connect, send the PROXY v2 header, (TLS), send the request and read the response.
fn send(cli: &Cli, tr: &mut Transcript, header: Header, req: Request) -> Result<Response> {
    let timeout = Duration::from_secs(cli.timeout.max(1));
    let host = req.host();
    let port = req.port();
    let started = Instant::now();
    let (target, (mut sock, peer)) = if let Some(c) = req.connect_ip {
        // Direct IP: no name resolution at all.
        let addr = c.addr(port);
        let sock = TcpStream::connect_timeout(&addr, timeout).with_context(|| format!("connecting to {addr} (--connect-ip)"))?;
        (format!("{addr} (direct IP, DNS skipped)"), (sock, addr))
    } else {
        let target = cli.connect_to.clone().unwrap_or_else(|| {
            if host.contains(':') { format!("[{host}]:{port}") } else { format!("{host}:{port}") }
        });
        let c = connect(&target, port, timeout)?;
        (target, c)
    };
    sock.set_read_timeout(Some(timeout))?;
    sock.set_write_timeout(Some(timeout))?;
    sock.set_nodelay(true)?;
    tr.peer = Some(peer);
    tr.connect = Some(if req.connect_ip.is_some() {
        format!("Connected to {target} for {}", req.url)
    } else {
        format!("Connected to {target} ({peer}) for {}", req.url)
    });

    if !cli.no_proxy_header {
        let raw = header.encode()?;
        sock.write_all(&raw).context("sending PROXY v2 header")?;
        tr.ppv2 = Some((header, raw));
    }

    tr.request_head = Some(req.head_bytes());
    tr.request_body = req.body.clone();

    let resp = if req.is_https() {
        let cfg = tls::client_config(&tls::TlsOptions {
            insecure: cli.insecure,
            cacert: cli.cacert.as_deref(),
            alpn_h1: true,
        })?;
        let name = tls::server_name(&host, cli.sni.as_deref())?;
        let mut conn = rustls::ClientConnection::new(std::sync::Arc::new(cfg), name).context("creating TLS session")?;
        while conn.is_handshaking() {
            conn.complete_io(&mut sock).context("TLS handshake failed")?;
        }
        tr.tls = Some(serde_json::json!({
            "version": conn.protocol_version().map(|v| format!("{v:?}")),
            "cipher": conn.negotiated_cipher_suite().map(|c| format!("{:?}", c.suite())),
            "alpn": conn.alpn_protocol().map(|a| String::from_utf8_lossy(a).into_owned()),
            "peer_certificates": conn.peer_certificates().map(|c| c.len()).unwrap_or(0),
            "verified": !cli.insecure,
        }));
        let mut stream = rustls::StreamOwned::new(conn, sock);
        http::send_request(&mut stream, &req).context("sending HTTP request")?;
        http::read_response(&mut BufReader::new(stream), &req.method)?
    } else {
        http::send_request(&mut sock, &req).context("sending HTTP request")?;
        http::read_response(&mut BufReader::new(sock), &req.method)?
    };
    tr.elapsed_ms = Some(started.elapsed().as_millis());
    tr.response = Some(resp.clone());
    Ok(resp)
}

fn main() {
    let cli = Cli::parse();
    let mut tr = Transcript::default();
    let result = run(&cli, &mut tr);

    let mut exit = 0;
    if let Err(e) = result {
        tr.error = Some(format!("{e:#}"));
        exit = 1;
    }

    // Body to file?
    if let (Some(path), Some(r)) = (&cli.output, &tr.response)
        && let Err(e) = std::fs::write(path, &r.body) {
            eprintln!("error: writing {}: {e}", path.display());
            exit = 1;
        }

    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    let body_to_stdout = cli.output.is_none();
    if cli.json {
        let _ = serde_json::to_writer_pretty(&mut out, &tr.to_json());
        let _ = writeln!(out);
    } else if cli.body_only {
        if let (Some(r), true) = (&tr.response, body_to_stdout) {
            let _ = out.write_all(&r.body);
        }
    } else {
        let _ = tr.render_text(&mut out, cli.verbose, body_to_stdout);
    }
    let _ = out.flush();
    drop(out);

    if let Some(e) = &tr.error
        && !cli.json {
            eprintln!("error: {e}");
        }
    std::process::exit(exit);
}

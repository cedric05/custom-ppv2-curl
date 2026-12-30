//! Minimal raw HTTP/1.1 client so every byte sent/received is visible.

use anyhow::{Context, Result, bail};
use std::io::{BufRead, ErrorKind, Read, Write};
use std::net::{IpAddr, SocketAddr};
use url::{Position, Url};

#[derive(Clone, Debug)]
pub struct Request {
    pub method: String,
    pub url: Url,
    /// Raw request-target for the request line (e.g. `*`, absolute-form). Defaults to the URL path+query.
    pub target: Option<String>,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    /// Connect straight to this IP (no DNS); the URL host is still used for Host / SNI.
    pub connect_ip: Option<ConnectIp>,
}

/// An IP literal with an optional port (`1.2.3.4`, `1.2.3.4:8443`, `::1`, `[::1]:8443`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConnectIp {
    pub ip: IpAddr,
    pub port: Option<u16>,
}

impl ConnectIp {
    /// Socket address to dial; falls back to `default_port` (the URL port).
    pub fn addr(&self, default_port: u16) -> SocketAddr {
        SocketAddr::new(self.ip, self.port.unwrap_or(default_port))
    }
}

impl std::fmt::Display for ConnectIp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match (self.ip, self.port) {
            (ip, None) => write!(f, "{ip}"),
            (ip, Some(p)) => write!(f, "{}", SocketAddr::new(ip, p)),
        }
    }
}

impl std::str::FromStr for ConnectIp {
    type Err = anyhow::Error;
    /// Only IP literals are accepted, never host names, so no DNS lookup can happen.
    fn from_str(s: &str) -> Result<Self> {
        let s = s.trim();
        if let Ok(a) = s.parse::<SocketAddr>() {
            return Ok(ConnectIp { ip: a.ip(), port: Some(a.port()) });
        }
        if let Ok(ip) = s.trim_start_matches('[').trim_end_matches(']').parse::<IpAddr>() {
            return Ok(ConnectIp { ip, port: None });
        }
        bail!("invalid connect IP '{s}': expected an IP literal like 10.0.0.5, 10.0.0.5:8443, ::1 or [::1]:8443 (host names are not allowed)")
    }
}

/// Any RFC 9110 method token is allowed (GET, PURGE, PROPFIND, MY-VERB, ...).
pub fn validate_method(m: &str) -> Result<()> {
    let tchar = |c: char| c.is_ascii_alphanumeric() || "!#$%&'*+-.^_`|~".contains(c);
    if m.is_empty() || !m.chars().all(tchar) {
        bail!("invalid HTTP method {m:?}: must be a token (letters, digits, or !#$%&'*+-.^_`|~)");
    }
    Ok(())
}

#[derive(Clone, Debug, Default)]
pub struct Response {
    pub version: String,
    pub status: u16,
    pub reason: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    /// Interim (1xx) responses received before the final one, as status lines.
    pub interim: Vec<String>,
}

/// Normalise a user supplied URL: default scheme http, default ports 80/443.
pub fn parse_url(raw: &str) -> Result<Url> {
    let raw = raw.trim();
    let with_scheme = if raw.contains("://") { raw.to_string() } else { format!("http://{raw}") };
    let url = Url::parse(&with_scheme).with_context(|| format!("invalid URL '{raw}'"))?;
    match url.scheme() {
        "http" | "https" => {}
        s => bail!("unsupported scheme '{s}' (use http or https)"),
    }
    if url.host().is_none() {
        bail!("URL '{raw}' has no host");
    }
    Ok(url)
}

pub fn has_header(headers: &[(String, String)], name: &str) -> bool {
    headers.iter().any(|(k, _)| k.eq_ignore_ascii_case(name))
}

impl Request {
    pub fn port(&self) -> u16 {
        self.url.port_or_known_default().unwrap_or(80)
    }

    pub fn is_https(&self) -> bool {
        self.url.scheme() == "https"
    }

    /// Host without IPv6 brackets (for DNS / SNI).
    pub fn host(&self) -> String {
        match self.url.host() {
            Some(url::Host::Ipv6(a)) => a.to_string(),
            Some(h) => h.to_string(),
            None => String::new(),
        }
    }

    /// Final header list: defaults + user headers (user wins, empty value removes).
    pub fn final_headers(&self) -> Vec<(String, String)> {
        let host_hdr = match self.url.port() {
            Some(p) => format!("{}:{p}", self.url.host_str().unwrap_or_default()),
            None => self.url.host_str().unwrap_or_default().to_string(),
        };
        let mut out: Vec<(String, String)> = vec![
            ("Host".into(), host_hdr),
            ("User-Agent".into(), concat!("custom-ppv2-curl/", env!("CARGO_PKG_VERSION")).into()),
            ("Accept".into(), "*/*".into()),
            ("Connection".into(), "close".into()),
        ];
        let needs_len = !self.body.is_empty() || matches!(self.method.as_str(), "POST" | "PUT" | "PATCH");
        if needs_len && !has_header(&self.headers, "Transfer-Encoding") {
            out.push(("Content-Length".into(), self.body.len().to_string()));
        }
        // Drop defaults overridden by user headers.
        out.retain(|(k, _)| !has_header(&self.headers, k));
        out.extend(self.headers.iter().filter(|(_, v)| !v.is_empty()).cloned());
        out
    }

    pub fn head_bytes(&self) -> Vec<u8> {
        let path = &self.url[Position::BeforePath..Position::AfterQuery];
        let target = match &self.target {
            Some(t) => t.as_str(),
            None if path.is_empty() => "/",
            None => path,
        };
        let mut s = format!("{} {} HTTP/1.1\r\n", self.method, target);
        for (k, v) in self.final_headers() {
            s.push_str(&format!("{k}: {v}\r\n"));
        }
        s.push_str("\r\n");
        s.into_bytes()
    }
}

pub fn send_request<W: Write>(w: &mut W, req: &Request) -> Result<()> {
    w.write_all(&req.head_bytes())?;
    w.write_all(&req.body)?;
    w.flush()?;
    Ok(())
}

fn read_line<R: BufRead>(r: &mut R) -> Result<Option<String>> {
    let mut buf = Vec::new();
    match r.read_until(b'\n', &mut buf) {
        Ok(0) => return Ok(None),
        Ok(_) => {}
        Err(e) if e.kind() == ErrorKind::UnexpectedEof && buf.is_empty() => return Ok(None),
        Err(e) => return Err(e.into()),
    }
    while matches!(buf.last(), Some(b'\n' | b'\r')) {
        buf.pop();
    }
    Ok(Some(String::from_utf8_lossy(&buf).into_owned()))
}

/// read_to_end that tolerates TLS peers closing without close_notify.
fn read_to_eof<R: Read>(r: &mut R, out: &mut Vec<u8>) -> Result<()> {
    let mut buf = [0u8; 16 * 1024];
    loop {
        match r.read(&mut buf) {
            Ok(0) => return Ok(()),
            Ok(n) => out.extend_from_slice(&buf[..n]),
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if matches!(e.kind(), ErrorKind::UnexpectedEof | ErrorKind::ConnectionReset) => return Ok(()),
            Err(e) => return Err(e.into()),
        }
    }
}

pub fn read_response<R: BufRead>(r: &mut R, method: &str) -> Result<Response> {
    let mut resp = Response::default();
    loop {
        let line = read_line(r)?.context("connection closed before any response was received")?;
        let mut parts = line.splitn(3, ' ');
        let version = parts.next().unwrap_or_default().to_string();
        if !version.starts_with("HTTP/") {
            bail!("invalid status line: {line:?}");
        }
        let status: u16 = parts.next().unwrap_or_default().parse().with_context(|| format!("invalid status line: {line:?}"))?;
        let reason = parts.next().unwrap_or_default().to_string();

        let mut headers = Vec::new();
        loop {
            let h = read_line(r)?.context("connection closed while reading headers")?;
            if h.is_empty() {
                break;
            }
            match h.split_once(':') {
                Some((k, v)) => headers.push((k.trim().to_string(), v.trim().to_string())),
                None => headers.push((h, String::new())),
            }
        }

        if (100..200).contains(&status) && status != 101 {
            resp.interim.push(line);
            continue;
        }
        resp.version = version;
        resp.status = status;
        resp.reason = reason;
        resp.headers = headers;
        break;
    }

    let no_body = method.eq_ignore_ascii_case("HEAD") || resp.status == 204 || resp.status == 304 || resp.status == 101;
    if no_body {
        return Ok(resp);
    }

    let get = |name: &str| resp.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.clone());
    let chunked = get("Transfer-Encoding").is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));

    if chunked {
        loop {
            let size_line = read_line(r)?.context("connection closed inside chunked body")?;
            let size_str = size_line.split(';').next().unwrap_or("").trim();
            let size = usize::from_str_radix(size_str, 16).with_context(|| format!("bad chunk size {size_line:?}"))?;
            if size == 0 {
                // trailers
                while let Some(t) = read_line(r)? {
                    if t.is_empty() {
                        break;
                    }
                    if let Some((k, v)) = t.split_once(':') {
                        resp.headers.push((k.trim().to_string(), v.trim().to_string()));
                    }
                }
                break;
            }
            let start = resp.body.len();
            resp.body.resize(start + size, 0);
            r.read_exact(&mut resp.body[start..]).context("short chunk")?;
            read_line(r)?; // CRLF after chunk
        }
    } else if let Some(len) = get("Content-Length") {
        let len: usize = len.parse().context("invalid Content-Length")?;
        resp.body.resize(len, 0);
        r.read_exact(&mut resp.body).context("connection closed before full body was received")?;
    } else {
        read_to_eof(r, &mut resp.body)?;
    }
    Ok(resp)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_defaults() {
        let u = parse_url("example.com").unwrap();
        assert_eq!(u.scheme(), "http");
        assert_eq!(u.port_or_known_default(), Some(80));
        assert_eq!(parse_url("https://example.com").unwrap().port_or_known_default(), Some(443));
        assert_eq!(parse_url("example.com:8443/x").unwrap().port(), Some(8443));
    }

    #[test]
    fn chunked() {
        let raw = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2;x=y\r\nde\r\n0\r\n\r\n";
        let r = read_response(&mut &raw[..], "GET").unwrap();
        assert_eq!(r.status, 200);
        assert_eq!(r.body, b"abcde");
        assert_eq!(r.interim.len(), 1);
    }

    #[test]
    fn header_override() {
        let req = Request {
            method: "GET".into(),
            url: parse_url("http://h:81/p?q=1").unwrap(),
            headers: vec![("accept".into(), "text/plain".into()), ("User-Agent".into(), "".into())],
            body: vec![],
            target: None,
            connect_ip: None,
        };
        let head = String::from_utf8(req.head_bytes()).unwrap();
        assert!(head.starts_with("GET /p?q=1 HTTP/1.1\r\nHost: h:81\r\n"));
        let custom = Request { method: "OPTIONS".into(), target: Some("*".into()), ..req.clone() };
        assert!(String::from_utf8(custom.head_bytes()).unwrap().starts_with("OPTIONS * HTTP/1.1\r\n"));
        assert!(validate_method("PURGE").is_ok() && validate_method("MY-VERB").is_ok());
        assert!(validate_method("BAD VERB").is_err() && validate_method("").is_err());
        assert!(head.contains("accept: text/plain\r\n"));
        assert!(!head.contains("User-Agent"));
    }

    #[test]
    fn connect_ip_parse() {
        let c: ConnectIp = "10.0.0.5".parse().unwrap();
        assert_eq!(c.addr(443).to_string(), "10.0.0.5:443");
        let c: ConnectIp = "10.0.0.5:8443".parse().unwrap();
        assert_eq!(c.addr(443).to_string(), "10.0.0.5:8443");
        let c: ConnectIp = "::1".parse().unwrap();
        assert_eq!(c.addr(80).to_string(), "[::1]:80");
        let c: ConnectIp = "[2001:db8::1]".parse().unwrap();
        assert_eq!(c.to_string(), "2001:db8::1");
        let c: ConnectIp = "[2001:db8::1]:9000".parse().unwrap();
        assert_eq!(c.to_string(), "[2001:db8::1]:9000");
        assert!("example.com".parse::<ConnectIp>().is_err());
        assert!("localhost:80".parse::<ConnectIp>().is_err());
    }
}

//! HTTP on a connection we own, using the `http` crate types end to end and hyper's
//! low-level `client::conn::http1` for framing/parsing.
//!
//! The whole program passes around [`Request`] = `http::Request<Bytes>` and
//! [`Response`] = `http::Response<Bytes>`; there is no custom request/response model.
//! Things `http::Request` has no field for travel as typed extensions:
//! [`RequestTarget`] (`--request-target`) and [`ConnectIp`] (`--connect-ip`).
//! Responses carry hyper's `ReasonPhrase` and our [`Interim`] (1xx) extensions.

use anyhow::{Context, Result, anyhow, bail};
use bytes::Bytes;
use http::header::{ACCEPT, CONNECTION, HOST, HeaderMap, HeaderName, HeaderValue, USER_AGENT};
use http::{Method, Uri};
use http_body_util::{BodyExt, Full};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::Poll;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

pub type Request = http::Request<Bytes>;
pub type Response = http::Response<Bytes>;

/// Request extension: raw request-target for the request line (`*`, absolute-form, ...).
/// Without it the origin-form path+query of the URI is sent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RequestTarget(pub String);

/// Response extension: interim 1xx responses received before the final one.
#[derive(Clone, Debug, Default)]
pub struct Interim(pub Vec<http::Response<()>>);

/// Request extension: dial this IP directly (no DNS); the URI host is still used for Host / SNI.
/// Parses `1.2.3.4`, `1.2.3.4:8443`, `::1`, `[::1]:8443`.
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
        match self.port {
            None => write!(f, "{}", self.ip),
            Some(p) => write!(f, "{}", SocketAddr::new(self.ip, p)),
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

/// Parse a user URL into an absolute `http::Uri`: scheme defaults to http, only http/https allowed.
pub fn parse_uri(raw: &str) -> Result<Uri> {
    let raw = raw.trim();
    let with_scheme = if raw.contains("://") { raw.to_string() } else { format!("http://{raw}") };
    let uri: Uri = with_scheme.parse().with_context(|| format!("invalid URL '{raw}'"))?;
    match uri.scheme_str() {
        Some("http" | "https") => {}
        Some(s) => bail!("unsupported scheme '{s}' (use http or https)"),
        None => bail!("invalid URL '{raw}'"),
    }
    if uri.host().is_none_or(str::is_empty) {
        bail!("URL '{raw}' has no host");
    }
    Ok(uri)
}

/// Any RFC 9110 method token (GET, PURGE, PROPFIND, MY-VERB, ...).
pub fn parse_method(m: &str) -> Result<Method> {
    Method::from_bytes(m.as_bytes())
        .map_err(|_| anyhow!("invalid HTTP method {m:?}: must be a token (letters, digits, or !#$%&'*+-.^_`|~)"))
}

pub fn header_name(name: &str) -> Result<HeaderName> {
    HeaderName::from_bytes(name.trim().as_bytes()).with_context(|| format!("invalid header name {name:?}"))
}

pub fn header_value(name: &str, value: &str) -> Result<HeaderValue> {
    HeaderValue::from_str(value).with_context(|| format!("invalid value for header {name}"))
}

pub fn is_https(uri: &Uri) -> bool {
    uri.scheme_str() == Some("https")
}

pub fn port(uri: &Uri) -> u16 {
    uri.port_u16().unwrap_or(if is_https(uri) { 443 } else { 80 })
}

/// Host without IPv6 brackets (for DNS / SNI).
pub fn host(uri: &Uri) -> String {
    uri.host().unwrap_or_default().trim_start_matches('[').trim_end_matches(']').to_string()
}

/// Defaults a fresh request gets (before CLI `-H` and scripts, which can change or remove them).
/// `Host` is filled in at send time from the final URI, `Content-Length` by hyper.
pub fn apply_default_headers(h: &mut HeaderMap) {
    let ua = HeaderValue::from_static(concat!("custom-ppv2-curl/", env!("CARGO_PKG_VERSION")));
    h.entry(USER_AGENT).or_insert(ua);
    h.entry(ACCEPT).or_insert(HeaderValue::from_static("*/*"));
    h.entry(CONNECTION).or_insert(HeaderValue::from_static("close"));
}

pub fn reason(resp: &Response) -> String {
    match resp.extensions().get::<hyper::ext::ReasonPhrase>() {
        Some(r) => String::from_utf8_lossy(r.as_bytes()).into_owned(),
        None => resp.status().canonical_reason().unwrap_or("").to_string(),
    }
}

pub fn interim(resp: &Response) -> &[http::Response<()>] {
    resp.extensions().get::<Interim>().map_or(&[], |i| &i.0)
}

/// Records everything written through it (the plaintext HTTP bytes, inside TLS).
struct WriteTap<T> {
    inner: T,
    sent: Arc<Mutex<Vec<u8>>>,
}

impl<T: AsyncRead + Unpin> AsyncRead for WriteTap<T> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut std::task::Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for WriteTap<T> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut std::task::Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        let r = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = r {
            self.sent.lock().unwrap().extend_from_slice(&buf[..n]);
        }
        r
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Peer closed without a clean end (e.g. TLS without close_notify).
fn is_unclean_eof(e: &hyper::Error) -> bool {
    let mut src: Option<&(dyn std::error::Error + 'static)> = std::error::Error::source(e);
    while let Some(s) = src {
        if s.downcast_ref::<std::io::Error>().is_some_and(|io| io.kind() == std::io::ErrorKind::UnexpectedEof) {
            return true;
        }
        src = s.source();
    }
    e.is_incomplete_message()
}

/// Send `req` over `io` with hyper and read the whole response.
/// Returns the response and the exact request head bytes hyper wrote.
pub async fn exchange<T>(io: T, req: &Request) -> Result<(Response, Vec<u8>)>
where
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    // Same request; only the request-line form of the URI and the Host header are decided here.
    let mut wire = req.clone().map(Full::new);
    let target = match req.extensions().get::<RequestTarget>() {
        Some(t) => t.0.clone(),
        None => req.uri().path_and_query().map_or("/", |p| p.as_str()).to_string(),
    };
    *wire.uri_mut() = target.parse().with_context(|| format!("invalid request-target {target:?}"))?;
    if !wire.headers().contains_key(HOST)
        && let Some(a) = req.uri().authority()
    {
        // Host goes first on the wire, like curl.
        let mut h = http::HeaderMap::with_capacity(wire.headers().len() + 1);
        h.insert(HOST, header_value("Host", a.as_str())?);
        h.extend(std::mem::take(wire.headers_mut()));
        *wire.headers_mut() = h;
    }
    // hyper omits a zero length; servers commonly want it (411) for methods that expect a body.
    if req.body().is_empty()
        && matches!(*req.method(), Method::POST | Method::PUT | Method::PATCH)
        && !wire.headers().contains_key(http::header::CONTENT_LENGTH)
        && !wire.headers().contains_key(http::header::TRANSFER_ENCODING)
    {
        wire.headers_mut().insert(http::header::CONTENT_LENGTH, http::HeaderValue::from_static("0"));
    }
    let interim = Arc::new(Mutex::new(Vec::new()));
    let sink = interim.clone();
    hyper::ext::on_informational(&mut wire, move |r| {
        let mut i = http::Response::new(());
        *i.status_mut() = r.status();
        *i.version_mut() = r.version();
        *i.headers_mut() = r.headers().clone();
        sink.lock().unwrap().push(i);
    });

    let sent = Arc::new(Mutex::new(Vec::new()));
    let tap = WriteTap { inner: io, sent: sent.clone() };
    let (mut sender, conn) = http1::Builder::new()
        .title_case_headers(true)
        .handshake::<_, Full<Bytes>>(TokioIo::new(tap))
        .await
        .context("HTTP/1.1 handshake")?;
    let driver = tokio::spawn(conn);

    let resp = sender.send_request(wire).await.context("HTTP exchange failed")?;
    let (mut parts, mut body) = resp.into_parts();
    let framed = parts.headers.contains_key(http::header::CONTENT_LENGTH) || parts.headers.contains_key(http::header::TRANSFER_ENCODING);
    let mut data = Vec::new();
    while let Some(frame) = body.frame().await {
        match frame {
            Ok(f) => {
                if let Ok(d) = f.into_data() {
                    data.extend_from_slice(&d);
                }
            }
            // A close-delimited body ended by an unclean close is still complete.
            Err(e) if !framed && is_unclean_eof(&e) => break,
            Err(e) => return Err(anyhow::Error::new(e).context("reading response body")),
        }
    }
    driver.abort();
    parts.extensions.insert(Interim(std::mem::take(&mut *interim.lock().unwrap())));

    let sent = sent.lock().unwrap();
    let head_len = sent.windows(4).position(|w| w == b"\r\n\r\n").map_or(sent.len(), |p| p + 4);
    Ok((Response::from_parts(parts, Bytes::from(data)), sent[..head_len].to_vec()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn uri_defaults() {
        let u = parse_uri("example.com").unwrap();
        assert_eq!(u.scheme_str(), Some("http"));
        assert_eq!(port(&u), 80);
        assert_eq!(port(&parse_uri("https://example.com").unwrap()), 443);
        assert_eq!(port(&parse_uri("example.com:8443/x").unwrap()), 8443);
        assert_eq!(host(&parse_uri("http://[::1]:8080/").unwrap()), "::1");
        assert!(parse_uri("ftp://x").is_err());
    }

    fn req(method: &str, url: &str) -> Request {
        let mut r = http::Request::builder().method(parse_method(method).unwrap()).uri(parse_uri(url).unwrap()).body(Bytes::new()).unwrap();
        apply_default_headers(r.headers_mut());
        r
    }

    /// Run `exchange` against a canned server reply; returns (response, request head, bytes the server saw).
    fn run(r: Request, server_reply: &'static [u8]) -> (Response, String, Vec<u8>) {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async move {
            let (client, mut server) = tokio::io::duplex(64 * 1024);
            let srv = tokio::spawn(async move {
                let mut got = vec![0u8; 8192];
                let n = server.read(&mut got).await.unwrap();
                server.write_all(server_reply).await.unwrap();
                server.shutdown().await.unwrap();
                got.truncate(n);
                got
            });
            let (resp, head) = exchange(client, &r).await.unwrap();
            (resp, String::from_utf8(head).unwrap(), srv.await.unwrap())
        })
    }

    #[test]
    fn chunked_and_interim() {
        let (r, head, _) = run(
            req("GET", "http://h:81/p?q=1"),
            b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 Fine Thanks\r\nTransfer-Encoding: chunked\r\nX-A: 1\r\n\r\n3\r\nabc\r\n2;x=y\r\nde\r\n0\r\n\r\n",
        );
        assert_eq!(r.status(), 200);
        assert_eq!(reason(&r), "Fine Thanks");
        assert_eq!(r.version(), http::Version::HTTP_11);
        assert_eq!(r.body().as_ref(), b"abcde");
        assert_eq!(interim(&r).len(), 1);
        assert_eq!(interim(&r)[0].status(), 100);
        assert_eq!(r.headers()["x-a"], "1");
        assert!(head.starts_with("GET /p?q=1 HTTP/1.1\r\n"), "{head}");
        assert!(head.contains("Host: h:81\r\n"), "{head}");
    }

    #[test]
    fn close_delimited_body() {
        let (r, _, _) = run(req("GET", "http://h/"), b"HTTP/1.1 200 OK\r\n\r\nuntil-eof");
        assert_eq!(r.body().as_ref(), b"until-eof");
    }

    #[test]
    fn custom_method_target_headers_and_body() {
        let mut q = req("PURGE", "http://h/x");
        let h = q.headers_mut();
        h.insert(ACCEPT, HeaderValue::from_static("text/plain"));
        h.remove(USER_AGENT);
        h.append("x-multi", HeaderValue::from_static("a"));
        h.append("x-multi", HeaderValue::from_static("b"));
        *q.body_mut() = Bytes::from_static(b"payload");
        let (_, head, wire) = run(q.clone(), b"HTTP/1.1 204 No Content\r\n\r\n");
        assert!(head.starts_with("PURGE /x HTTP/1.1\r\n"), "{head}");
        assert!(head.contains("Accept: text/plain\r\n"));
        assert!(!head.contains("User-Agent"));
        assert!(head.contains("X-Multi: a\r\nX-Multi: b\r\n"), "{head}");
        assert!(head.contains("Content-Length: 7\r\n"), "{head}");
        assert!(wire.ends_with(b"\r\n\r\npayload"));

        let mut opts = req("OPTIONS", "http://h/");
        opts.extensions_mut().insert(RequestTarget("*".into()));
        let (_, head, _) = run(opts, b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        assert!(head.starts_with("OPTIONS * HTTP/1.1\r\nHost: h\r\n"), "{head}");

        assert!(parse_method("PURGE").is_ok() && parse_method("MY-VERB").is_ok());
        assert!(parse_method("BAD VERB").is_err() && parse_method("").is_err());
    }

    #[test]
    fn empty_post_has_length() {
        let (_, head, _) = run(req("POST", "http://h/"), b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        assert!(head.contains("Content-Length: 0\r\n"), "{head}");
    }

    #[test]
    fn head_has_no_body() {
        let (r, _, _) = run(req("HEAD", "http://h/"), b"HTTP/1.1 200 OK\r\nContent-Length: 1234\r\n\r\n");
        assert_eq!(r.status(), 200);
        assert!(r.body().is_empty());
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

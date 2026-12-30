//! Starlark scripting (Python-like): compute PROXY v2 fields/TLVs and the HTTP request.
//!
//! Scripts run at top level with three mutable dicts in scope:
//!   ppv2    = {"command", "src_ip", "src_port", "dst_ip", "dst_port", "crc32c", "tlvs": [{"type", "value"}]}
//!   request = {"method", "url", "target", "connect_ip", "headers": {name: value}, "body"}
//!   args    = {key: value}                      (from --script-arg key=value)
//! plus helper functions (see PRELUDE and `helpers` below). If the script defines
//! `def on_response(resp)`, it is called with the response after it arrives.

use crate::client::{self, ConnectIp, Request, RequestTarget, Response};
use bytes::Bytes;
use http::HeaderMap;
use crate::ppv2::{self, Header, Tlv};
use anyhow::{Context, Result, anyhow, bail};
use base64::Engine as _;
use starlark::environment::{GlobalsBuilder, LibraryExtension, Module};
use starlark::eval::Evaluator;
use starlark::starlark_module;
use starlark::syntax::{AstModule, Dialect, DialectTypes};
use starlark::values::bytes::StarlarkBytes;
use starlark::values::dict::{AllocDict, DictRef};
use starlark::values::list::{AllocList, ListRef};
use starlark::values::none::NoneType;
use starlark::values::{Heap, Value, ValueLike};
use std::net::IpAddr;

/// Helpers written in Starlark itself; they operate on the module-level dicts.
const PRELUDE: &str = r#"
def _drop_header(name):
    lname = name.lower()
    for k in list(request["headers"].keys()):
        if k.lower() == lname:
            request["headers"].pop(k)

def set_header(name, value):
    """Set (replace, case-insensitive) a request header. A list value sends the header repeatedly."""
    _drop_header(name)
    request["headers"][name] = value

def add_header(name, value):
    """Add a header without removing existing ones with the same name."""
    h = request["headers"]
    if name in h:
        cur = h[name]
        h[name] = (cur if type(cur) == "list" else [cur]) + [value]
    else:
        h[name] = value

def remove_header(name):
    """Remove a header, including defaults like User-Agent / Accept."""
    _drop_header(name)

def get_header(name, default = None):
    lname = name.lower()
    for k, v in request["headers"].items():
        if k.lower() == lname:
            return v
    return default

def set_method(method):
    """Any HTTP method token: GET, POST, PURGE, PROPFIND, ..."""
    request["method"] = method

def set_url(url):
    request["url"] = url

def set_connect_ip(ip, port = None):
    """Dial this IP literal directly (no DNS); Host header and SNI still come from the URL.
    None restores normal resolution of the URL host."""
    if ip == None:
        request["connect_ip"] = None
    elif port != None:
        request["connect_ip"] = ("[%s]:%d" if ":" in ip else "%s:%d") % (ip, port)
    else:
        request["connect_ip"] = ip

def set_target(target):
    """Raw request-target sent on the request line, e.g. "*" or an absolute URL."""
    request["target"] = target

def set_body(body, content_type = None):
    """Body as str, bytes or list of ints. Optionally sets Content-Type.
    A GET request becomes POST (call set_method afterwards to override)."""
    request["body"] = body
    if request["method"] == "GET" and body:
        request["method"] = "POST"
    if content_type != None:
        set_header("Content-Type", content_type)

def set_json(value):
    set_body(json.encode(value), "application/json")

def set_form(fields):
    """fields: dict or list of (key, value) pairs -> application/x-www-form-urlencoded."""
    set_body(form_encode(fields), "application/x-www-form-urlencoded")

def add_tlv(type, value):
    """type: int (0..255) or name ("authority", "alpn", "unique_id", ...). value: str, bytes or [ints]."""
    ppv2["tlvs"].append({"type": type, "value": value})

def remove_tlv(type):
    t = tlv_type(type)
    ppv2["tlvs"] = [x for x in ppv2["tlvs"] if tlv_type(x["type"]) != t]

def set_source(ip, port = None):
    ppv2["src_ip"] = ip
    if port != None:
        ppv2["src_port"] = port

def set_destination(ip, port = None):
    ppv2["dst_ip"] = ip
    if port != None:
        ppv2["dst_port"] = port
"#;

fn value_to_bytes(v: Value) -> anyhow::Result<Vec<u8>> {
    if v.is_none() {
        return Ok(Vec::new());
    }
    if let Some(s) = v.unpack_str() {
        return Ok(s.as_bytes().to_vec());
    }
    if let Some(b) = v.downcast_ref::<StarlarkBytes>() {
        return Ok(b.as_bytes().to_vec());
    }
    if let Some(l) = ListRef::from_value(v) {
        return l
            .iter()
            .map(|x| {
                x.unpack_i32()
                    .and_then(|i| u8::try_from(i).ok())
                    .ok_or_else(|| anyhow!("list values must be ints 0..255, got {x}"))
            })
            .collect();
    }
    bail!("cannot convert {} to bytes (use str, bytes or a list of ints)", v.get_type())
}

fn value_to_string(v: Value) -> String {
    match v.unpack_str() {
        Some(s) => s.to_string(),
        None => v.to_str(),
    }
}

fn value_to_tlv_type(v: Value) -> anyhow::Result<u8> {
    if let Some(s) = v.unpack_str() {
        return ppv2::parse_tlv_type(s);
    }
    v.unpack_i32()
        .and_then(|i| u8::try_from(i).ok())
        .ok_or_else(|| anyhow!("TLV type must be an int 0..255 or a name, got {v}"))
}

fn now() -> std::time::Duration {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default()
}

#[starlark_module]
fn helpers(builder: &mut GlobalsBuilder) {
    /// Random public-looking IPv4 address as a string.
    fn random_ipv4() -> anyhow::Result<String> {
        Ok(ppv2::random_ipv4().to_string())
    }
    /// Random global unicast IPv6 address as a string.
    fn random_ipv6() -> anyhow::Result<String> {
        Ok(ppv2::random_ipv6().to_string())
    }
    /// Random port in 1024..=65535.
    fn random_port() -> anyhow::Result<i32> {
        Ok(ppv2::random_port() as i32)
    }
    fn now_unix() -> anyhow::Result<i64> {
        Ok(now().as_secs() as i64)
    }
    fn now_unix_ms() -> anyhow::Result<i64> {
        Ok(now().as_millis() as i64)
    }
    /// Environment variable, or `default` (empty string) if unset.
    fn env(name: &str, default: Option<&str>) -> anyhow::Result<String> {
        Ok(std::env::var(name).unwrap_or_else(|_| default.unwrap_or("").to_string()))
    }
    fn read_file(path: &str) -> anyhow::Result<String> {
        std::fs::read_to_string(path).with_context(|| format!("read_file({path})"))
    }
    fn read_file_bytes(path: &str) -> anyhow::Result<Vec<u8>> {
        std::fs::read(path).with_context(|| format!("read_file_bytes({path})"))
    }
    /// Convert str / bytes / [ints] to bytes.
    fn to_bytes<'v>(x: Value<'v>) -> anyhow::Result<Vec<u8>> {
        value_to_bytes(x)
    }
    fn hex_encode<'v>(x: Value<'v>) -> anyhow::Result<String> {
        Ok(ppv2::hex_encode(&value_to_bytes(x)?))
    }
    fn hex_decode(s: &str) -> anyhow::Result<Vec<u8>> {
        ppv2::hex_decode(s)
    }
    fn base64_encode<'v>(x: Value<'v>) -> anyhow::Result<String> {
        Ok(base64::engine::general_purpose::STANDARD.encode(value_to_bytes(x)?))
    }
    fn base64_decode(s: &str) -> anyhow::Result<Vec<u8>> {
        base64::engine::general_purpose::STANDARD.decode(s.trim()).context("base64_decode")
    }
    fn crc32c<'v>(x: Value<'v>) -> anyhow::Result<i64> {
        Ok(ppv2::crc32c(&value_to_bytes(x)?) as i64)
    }
    fn u8_be(n: i64) -> anyhow::Result<Vec<u8>> {
        Ok(vec![u8::try_from(n).context("u8_be: value out of range")?])
    }
    fn u16_be(n: i64) -> anyhow::Result<Vec<u8>> {
        Ok(u16::try_from(n).context("u16_be: value out of range")?.to_be_bytes().to_vec())
    }
    fn u32_be(n: i64) -> anyhow::Result<Vec<u8>> {
        Ok(u32::try_from(n).context("u32_be: value out of range")?.to_be_bytes().to_vec())
    }
    fn u64_be(n: i64) -> anyhow::Result<Vec<u8>> {
        Ok(u64::try_from(n).context("u64_be: value out of range")?.to_be_bytes().to_vec())
    }
    /// Raw 4 or 16 address bytes of an IP string.
    fn ip_bytes(s: &str) -> anyhow::Result<Vec<u8>> {
        let ip: IpAddr = s.parse().with_context(|| format!("invalid IP '{s}'"))?;
        Ok(match ip {
            IpAddr::V4(v) => v.octets().to_vec(),
            IpAddr::V6(v) => v.octets().to_vec(),
        })
    }
    /// Resolve a TLV type name ("authority") or int to its numeric value.
    fn tlv_type<'v>(x: Value<'v>) -> anyhow::Result<i32> {
        Ok(value_to_tlv_type(x)? as i32)
    }
    /// Percent-encode a string for use in a URL query or form.
    fn url_encode(s: &str) -> anyhow::Result<String> {
        Ok(form_urlencoded::byte_serialize(s.as_bytes()).collect())
    }
    /// dict or list of (key, value) pairs -> "a=1&b=x+y"
    fn form_encode<'v>(fields: Value<'v>) -> anyhow::Result<String> {
        let mut ser = form_urlencoded::Serializer::new(String::new());
        if let Some(d) = DictRef::from_value(fields) {
            for (k, v) in d.iter() {
                ser.append_pair(&value_to_string(k), &value_to_string(v));
            }
        } else if let Some(l) = ListRef::from_value(fields) {
            for item in l.iter() {
                let pair: Vec<Value> = if let Some(t) = starlark::values::tuple::TupleRef::from_value(item) {
                    t.content().to_vec()
                } else if let Some(l) = ListRef::from_value(item) {
                    l.content().to_vec()
                } else {
                    bail!("form_encode: expected (key, value) pairs, got {}", item.get_type());
                };
                if pair.len() != 2 {
                    bail!("form_encode: expected (key, value) pairs");
                }
                ser.append_pair(&value_to_string(pair[0]), &value_to_string(pair[1]));
            }
        } else {
            bail!("form_encode: expected dict or list of pairs, got {}", fields.get_type());
        }
        Ok(ser.finish())
    }
    /// Abort the request with an error message.
    fn fail_request(msg: &str) -> anyhow::Result<NoneType> {
        Err(anyhow!("{msg}"))
    }
}

fn dialect() -> Dialect {
    Dialect {
        enable_top_level_stmt: true,
        enable_f_strings: true,
        enable_lambda: true,
        enable_keyword_only_arguments: true,
        enable_types: DialectTypes::Enable,
        ..Dialect::Standard
    }
}

struct StderrPrint;
impl starlark::PrintHandler for StderrPrint {
    fn println(&self, text: &str) -> starlark::Result<()> {
        eprintln!("[script] {text}");
        Ok(())
    }
}

// ---------- Rust <-> Starlark conversion ----------

fn header_to_value<'v>(heap: Heap<'v>, h: &Header) -> Value<'v> {
    let tlvs: Vec<Value<'v>> = h
        .tlvs
        .iter()
        .map(|t| {
            heap.alloc(AllocDict([
                ("type", heap.alloc(t.kind as i32)),
                ("value", heap.alloc(t.value.clone())),
            ]))
        })
        .collect();
    heap.alloc(AllocDict([
        ("command", heap.alloc(if h.local { "LOCAL" } else { "PROXY" })),
        ("src_ip", heap.alloc(h.src_ip.to_string())),
        ("src_port", heap.alloc(h.src_port as i32)),
        ("dst_ip", heap.alloc(h.dst_ip.to_string())),
        ("dst_port", heap.alloc(h.dst_port as i32)),
        ("crc32c", Value::new_bool(h.crc32c)),
        ("tlvs", heap.alloc(AllocList(tlvs))),
    ]))
}

/// HeaderMap -> {name: value}; repeated headers become a list. Names are lowercase (as stored by `http`).
fn headers_to_value<'v>(heap: Heap<'v>, h: &HeaderMap) -> Value<'v> {
    let items: Vec<(&str, Value<'v>)> = h
        .keys()
        .map(|k| {
            let vals: Vec<String> = h.get_all(k).iter().map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned()).collect();
            let v = if vals.len() == 1 { heap.alloc(vals[0].as_str()) } else { heap.alloc(AllocList(vals)) };
            (k.as_str(), v)
        })
        .collect();
    heap.alloc(AllocDict(items))
}

fn bytes_to_value<'v>(heap: Heap<'v>, b: &[u8]) -> Value<'v> {
    match std::str::from_utf8(b) {
        Ok(s) => heap.alloc(s),
        Err(_) => heap.alloc(b.to_vec()),
    }
}

fn request_to_value<'v>(heap: Heap<'v>, r: &Request) -> Value<'v> {
    let ext = r.extensions();
    heap.alloc(AllocDict([
        ("method", heap.alloc(r.method().as_str())),
        ("url", heap.alloc(r.uri().to_string())),
        ("target", ext.get::<RequestTarget>().map_or(Value::new_none(), |t| heap.alloc(t.0.as_str()))),
        ("connect_ip", ext.get::<ConnectIp>().map_or(Value::new_none(), |c| heap.alloc(c.to_string()))),
        ("headers", headers_to_value(heap, r.headers())),
        ("body", bytes_to_value(heap, r.body())),
    ]))
}

fn response_to_value<'v>(heap: Heap<'v>, r: &Response) -> Value<'v> {
    heap.alloc(AllocDict([
        ("status", heap.alloc(r.status().as_u16() as i32)),
        ("reason", heap.alloc(client::reason(r))),
        ("version", heap.alloc(format!("{:?}", r.version()))),
        ("headers", headers_to_value(heap, r.headers())),
        ("body", heap.alloc(String::from_utf8_lossy(r.body()).as_ref())),
        ("body_bytes", heap.alloc(r.body().to_vec())),
    ]))
}

fn dict_get<'v>(d: &DictRef<'v>, key: &str, what: &str) -> Result<Value<'v>> {
    d.get_str(key).with_context(|| format!("script removed required field {what}[\"{key}\"]"))
}

fn value_to_port(v: Value, field: &str) -> Result<u16> {
    let n = match v.unpack_str() {
        Some(s) => s.trim().parse::<i64>().ok(),
        None => v.unpack_i32().map(i64::from),
    };
    n.and_then(|i| u16::try_from(i).ok()).with_context(|| format!("ppv2[\"{field}\"] must be 0..65535, got {v}"))
}

fn value_to_ip(v: Value, field: &str) -> Result<IpAddr> {
    let s = value_to_string(v);
    s.trim().parse().with_context(|| format!("ppv2[\"{field}\"] is not a valid IP: {s:?}"))
}

fn value_to_header(v: Value) -> Result<Header> {
    let d = DictRef::from_value(v).context("`ppv2` must be a dict")?;
    let local = match value_to_string(dict_get(&d, "command", "ppv2")?).to_ascii_uppercase().as_str() {
        "PROXY" => false,
        "LOCAL" => true,
        c => bail!("ppv2[\"command\"] must be PROXY or LOCAL, got {c}"),
    };
    let mut tlvs = Vec::new();
    if let Some(t) = d.get_str("tlvs") {
        let list = ListRef::from_value(t).context("ppv2[\"tlvs\"] must be a list")?;
        for (i, item) in list.iter().enumerate() {
            let td = DictRef::from_value(item).with_context(|| format!("ppv2[\"tlvs\"][{i}] must be a dict {{\"type\", \"value\"}}"))?;
            let kind = value_to_tlv_type(dict_get(&td, "type", "tlv")?).with_context(|| format!("ppv2[\"tlvs\"][{i}]"))?;
            let value = value_to_bytes(td.get_str("value").unwrap_or(Value::new_none()))
                .with_context(|| format!("ppv2[\"tlvs\"][{i}][\"value\"]"))?;
            tlvs.push(Tlv { kind, value });
        }
    }
    Ok(Header {
        local,
        src_ip: value_to_ip(dict_get(&d, "src_ip", "ppv2")?, "src_ip")?,
        src_port: value_to_port(dict_get(&d, "src_port", "ppv2")?, "src_port")?,
        dst_ip: value_to_ip(dict_get(&d, "dst_ip", "ppv2")?, "dst_ip")?,
        dst_port: value_to_port(dict_get(&d, "dst_port", "ppv2")?, "dst_port")?,
        tlvs,
        crc32c: d.get_str("crc32c").and_then(|b| b.unpack_bool()).unwrap_or(false),
    })
}

fn value_to_request(v: Value) -> Result<Request> {
    let d = DictRef::from_value(v).context("`request` must be a dict")?;
    let method = client::parse_method(&value_to_string(dict_get(&d, "method", "request")?))?;
    let uri = client::parse_uri(&value_to_string(dict_get(&d, "url", "request")?))?;
    let body = value_to_bytes(d.get_str("body").unwrap_or(Value::new_none())).context("request[\"body\"]")?;
    let mut req = http::Request::builder().method(method).uri(uri).body(Bytes::from(body))?;

    let hd = DictRef::from_value(dict_get(&d, "headers", "request")?).context("request[\"headers\"] must be a dict")?;
    let headers = req.headers_mut();
    for (k, v) in hd.iter() {
        let key = value_to_string(k);
        let name = client::header_name(&key)?;
        let values: Vec<Value> = match ListRef::from_value(v) {
            Some(list) => list.iter().collect(),
            None => vec![v],
        };
        for x in values {
            headers.append(name.clone(), client::header_value(&key, &value_to_string(x))?);
        }
    }
    if let Some(t) = d.get_str("target").filter(|t| !t.is_none()) {
        req.extensions_mut().insert(RequestTarget(value_to_string(t)));
    }
    if let Some(c) = d.get_str("connect_ip").filter(|c| !c.is_none()) {
        let c: ConnectIp = value_to_string(c).parse().context("request[\"connect_ip\"]")?;
        req.extensions_mut().insert(c);
    }
    Ok(req)
}

fn star_err(e: starlark::Error) -> anyhow::Error {
    let s = e.to_string();
    anyhow!("{}", s.strip_prefix("error: ").unwrap_or(&s).trim_end())
}

/// Compile and run the scripts, call `send` with the resulting header/request,
/// then invoke `on_response` (if defined) with the response.
pub fn run<F>(
    sources: &[(String, String)],
    args: &[(String, String)],
    header: &Header,
    req: &Request,
    send: F,
) -> Result<()>
where
    F: FnOnce(Header, Request) -> Result<Option<Response>>,
{
    let globals = GlobalsBuilder::extended_by(&[
        LibraryExtension::StructType,
        LibraryExtension::Json,
        LibraryExtension::Print,
        LibraryExtension::Debug,
        LibraryExtension::Pprint,
        LibraryExtension::Map,
        LibraryExtension::Filter,
        LibraryExtension::Partial,
        LibraryExtension::SetType,
        LibraryExtension::Typing,
    ])
    .with(helpers)
    .build();

    let mut asts = vec![AstModule::parse("<prelude>", PRELUDE.to_string(), &dialect()).map_err(star_err)?];
    for (name, src) in sources {
        asts.push(AstModule::parse(name, src.clone(), &dialect()).map_err(star_err)?);
    }

    Module::with_temp_heap(|module| -> Result<()> {
        let heap = module.heap();
        let arg_dict: Vec<(&str, Value)> = args.iter().map(|(k, v)| (k.as_str(), heap.alloc(v.as_str()))).collect();
        module.set("args", heap.alloc(AllocDict(arg_dict)));
        module.set("ppv2", header_to_value(heap, header));
        module.set("request", request_to_value(heap, req));

        let printer = StderrPrint;
        for ast in asts {
            let mut eval = Evaluator::new(&module);
            eval.set_print_handler(&printer);
            eval.eval_module(ast, &globals).map_err(star_err)?;
        }

        let h = value_to_header(module.get("ppv2").context("script deleted `ppv2`")?)?;
        let r = value_to_request(module.get("request").context("script deleted `request`")?)?;
        let resp = send(h, r)?;

        if let (Some(resp), Some(f)) = (resp, module.get("on_response")) {
            let mut eval = Evaluator::new(&module);
            eval.set_print_handler(&printer);
            let rv = response_to_value(heap, &resp);
            eval.eval_function(f, &[rv], &[]).map_err(|e| anyhow!("on_response: {e}"))?;
        }
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base() -> (Header, Request) {
        let h = Header {
            local: false,
            src_ip: "1.1.1.1".parse().unwrap(),
            src_port: 1,
            dst_ip: "2.2.2.2".parse().unwrap(),
            dst_port: 2,
            tlvs: vec![],
            crc32c: false,
        };
        let r = http::Request::builder()
            .uri(client::parse_uri("example.com").unwrap())
            .header("Accept", "text/plain")
            .body(Bytes::new())
            .unwrap();
        (h, r)
    }

    fn exec(src: &str, args: &[(&str, &str)]) -> Result<(Header, Request)> {
        let (h, r) = base();
        let args: Vec<_> = args.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        let mut out = None;
        run(&[("t.star".into(), src.into())], &args, &h, &r, |h, r| {
            out = Some((h, r));
            Ok(None)
        })?;
        Ok(out.unwrap())
    }

    #[test]
    fn modifies_everything() {
        let (h, r) = exec(
            r#"
n = args["n"]
ppv2["src_ip"] = "10.0.0." + n
ppv2["src_port"] = 4000 + 1
add_tlv(0xE0, "tenant-" + n)
add_tlv("authority", b"example.com")
add_tlv(0xE1, u32_be(7) + to_bytes([1, 2]))
set_header("X-Client", ppv2["src_ip"])
set_header("accept", "application/json")       # case-insensitive replace
add_header("X-Multi", "a")
add_header("X-Multi", "b")
set_method("PURGE")
set_target("*")
set_connect_ip("2001:db8::7", 8443)
set_json({"ip": ppv2["src_ip"], "n": int(n)})
"#,
            &[("n", "5")],
        )
        .unwrap();
        assert_eq!(h.src_ip.to_string(), "10.0.0.5");
        assert_eq!(h.src_port, 4001);
        assert_eq!(h.tlvs[0], Tlv { kind: 0xE0, value: b"tenant-5".to_vec() });
        assert_eq!(h.tlvs[1], Tlv { kind: 2, value: b"example.com".to_vec() });
        assert_eq!(h.tlvs[2].value, vec![0, 0, 0, 7, 1, 2]);
        assert_eq!(r.method(), "PURGE");
        assert_eq!(r.extensions().get::<RequestTarget>(), Some(&RequestTarget("*".into())));
        assert_eq!(r.extensions().get::<ConnectIp>().unwrap().to_string(), "[2001:db8::7]:8443");
        let h = r.headers();
        assert_eq!(h["x-client"], "10.0.0.5");
        assert_eq!(h.get_all("accept").iter().collect::<Vec<_>>(), ["application/json"]);
        assert_eq!(h.get_all("x-multi").iter().collect::<Vec<_>>(), ["a", "b"]);
        assert_eq!(h["content-type"], "application/json");
        assert_eq!(r.body().as_ref(), br#"{"ip":"10.0.0.5","n":5}"#);
    }

    #[test]
    fn form_bytes_and_functions() {
        let (h, r) = exec(
            r#"
def tenant_ip(name):
    return "10.9.0.%d" % (crc32c(name) % 200 + 1)

set_source(tenant_ip("acme"), 1234)
remove_tlv("authority")
set_form({"a": "1 2", "b": "x&y"})
ppv2["crc32c"] = True
if hex_encode(hex_decode("cafe")) != "cafe":
    fail("hex")
msg = f"ip={ppv2['src_ip']}"
"#,
            &[],
        )
        .unwrap();
        assert!(h.src_ip.to_string().starts_with("10.9.0."));
        assert_eq!(h.src_port, 1234);
        assert!(h.crc32c);
        assert_eq!(r.body().as_ref(), b"a=1+2&b=x%26y");
        assert_eq!(r.method(), "POST"); // set_body upgrades GET
    }

    #[test]
    fn bad_values_are_reported() {
        let e = exec(r#"ppv2["src_port"] = 70000"#, &[]).unwrap_err().to_string();
        assert!(e.contains("src_port"), "{e}");
        let e = exec(r#"set_method("BAD METHOD")"#, &[]).unwrap_err().to_string();
        assert!(e.contains("method"), "{e}");
        let e = exec(r#"set_connect_ip("example.com")"#, &[]).unwrap_err().to_string();
        assert!(e.contains("connect_ip"), "{e}");
        let e = exec(r#"set_header("bad name", "x")"#, &[]).unwrap_err().to_string();
        assert!(e.contains("header name"), "{e}");
        let (_, r) = exec(r#"remove_header("accept")"#, &[]).unwrap();
        assert!(!r.headers().contains_key("accept"));
        let e = exec("x = ", &[]).unwrap_err().to_string();
        assert!(e.contains("t.star"), "{e}");
    }
}

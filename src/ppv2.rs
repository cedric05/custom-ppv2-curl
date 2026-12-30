//! PROXY protocol v2 header encoding (https://www.haproxy.org/download/2.9/doc/proxy-protocol.txt)

use anyhow::{Context, Result, bail};
use base64::Engine as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const SIGNATURE: [u8; 12] = *b"\r\n\r\n\0\r\nQUIT\n";

pub const PP2_TYPE_ALPN: u8 = 0x01;
pub const PP2_TYPE_AUTHORITY: u8 = 0x02;
pub const PP2_TYPE_CRC32C: u8 = 0x03;
pub const PP2_TYPE_NOOP: u8 = 0x04;
pub const PP2_TYPE_UNIQUE_ID: u8 = 0x05;
pub const PP2_TYPE_SSL: u8 = 0x20;
pub const PP2_TYPE_NETNS: u8 = 0x30;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tlv {
    pub kind: u8,
    pub value: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct Header {
    /// `true` => LOCAL command (0x20), `false` => PROXY command (0x21)
    pub local: bool,
    pub src_ip: IpAddr,
    pub src_port: u16,
    pub dst_ip: IpAddr,
    pub dst_port: u16,
    pub tlvs: Vec<Tlv>,
    /// Append a CRC32C TLV computed over the whole header.
    pub crc32c: bool,
}

fn to_v6(ip: IpAddr) -> Ipv6Addr {
    match ip {
        IpAddr::V4(v4) => v4.to_ipv6_mapped(),
        IpAddr::V6(v6) => v6,
    }
}

impl Header {
    /// Family/protocol byte that will be emitted (0x11 TCP4, 0x21 TCP6).
    pub fn family_byte(&self) -> u8 {
        match (self.src_ip, self.dst_ip) {
            (IpAddr::V4(_), IpAddr::V4(_)) => 0x11,
            _ => 0x21,
        }
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut body = Vec::with_capacity(64);
        match (self.src_ip, self.dst_ip) {
            (IpAddr::V4(s), IpAddr::V4(d)) => {
                body.extend_from_slice(&s.octets());
                body.extend_from_slice(&d.octets());
            }
            (s, d) => {
                // Mixed families are promoted to IPv6 (v4-mapped).
                body.extend_from_slice(&to_v6(s).octets());
                body.extend_from_slice(&to_v6(d).octets());
            }
        }
        body.extend_from_slice(&self.src_port.to_be_bytes());
        body.extend_from_slice(&self.dst_port.to_be_bytes());

        for tlv in &self.tlvs {
            let len = u16::try_from(tlv.value.len())
                .with_context(|| format!("TLV 0x{:02X} value too long ({} bytes)", tlv.kind, tlv.value.len()))?;
            body.push(tlv.kind);
            body.extend_from_slice(&len.to_be_bytes());
            body.extend_from_slice(&tlv.value);
        }

        let mut crc_offset = None;
        if self.crc32c {
            body.push(PP2_TYPE_CRC32C);
            body.extend_from_slice(&4u16.to_be_bytes());
            crc_offset = Some(16 + body.len());
            body.extend_from_slice(&[0; 4]);
        }

        let Ok(len) = u16::try_from(body.len()) else {
            bail!("PROXY v2 header too long ({} bytes)", body.len());
        };

        let mut out = Vec::with_capacity(16 + body.len());
        out.extend_from_slice(&SIGNATURE);
        out.push(if self.local { 0x20 } else { 0x21 });
        out.push(self.family_byte());
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(&body);

        if let Some(off) = crc_offset {
            let crc = crc32c(&out);
            out[off..off + 4].copy_from_slice(&crc.to_be_bytes());
        }
        Ok(out)
    }
}

/// CRC32C (Castagnoli), as required by PP2_TYPE_CRC32C.
pub fn crc32c(data: &[u8]) -> u32 {
    let mut crc: u32 = !0;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 { (crc >> 1) ^ 0x82F6_3B78 } else { crc >> 1 };
        }
    }
    !crc
}

pub fn tlv_name(kind: u8) -> &'static str {
    match kind {
        PP2_TYPE_ALPN => "ALPN",
        PP2_TYPE_AUTHORITY => "AUTHORITY",
        PP2_TYPE_CRC32C => "CRC32C",
        PP2_TYPE_NOOP => "NOOP",
        PP2_TYPE_UNIQUE_ID => "UNIQUE_ID",
        PP2_TYPE_SSL => "SSL",
        0x21 => "SSL_VERSION",
        0x22 => "SSL_CN",
        0x23 => "SSL_CIPHER",
        0x24 => "SSL_SIG_ALG",
        0x25 => "SSL_KEY_ALG",
        PP2_TYPE_NETNS => "NETNS",
        0xE0..=0xEF => "CUSTOM",
        _ => "UNKNOWN",
    }
}

/// Parse a TLV type given as a name, decimal or 0x-prefixed hex.
pub fn parse_tlv_type(s: &str) -> Result<u8> {
    let s = s.trim();
    let named = match s.to_ascii_lowercase().as_str() {
        "alpn" => Some(PP2_TYPE_ALPN),
        "authority" => Some(PP2_TYPE_AUTHORITY),
        "noop" => Some(PP2_TYPE_NOOP),
        "unique_id" | "unique-id" => Some(PP2_TYPE_UNIQUE_ID),
        "ssl" => Some(PP2_TYPE_SSL),
        "netns" => Some(PP2_TYPE_NETNS),
        _ => None,
    };
    if let Some(t) = named {
        return Ok(t);
    }
    let v = if let Some(h) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u8::from_str_radix(h, 16)
    } else {
        s.parse::<u8>()
    };
    v.with_context(|| format!("invalid TLV type '{s}' (use name, 0..255 or 0x00..0xFF)"))
}

/// Parse a TLV value: `hex:..`, `b64:..`, `@file`, `str:..` or plain text.
pub fn parse_tlv_value(s: &str) -> Result<Vec<u8>> {
    if let Some(h) = s.strip_prefix("hex:") {
        hex_decode(h)
    } else if let Some(b) = s.strip_prefix("b64:") {
        base64::engine::general_purpose::STANDARD
            .decode(b.trim())
            .context("invalid base64 TLV value")
    } else if let Some(p) = s.strip_prefix('@') {
        std::fs::read(p).with_context(|| format!("reading TLV value file {p}"))
    } else if let Some(t) = s.strip_prefix("str:") {
        Ok(t.as_bytes().to_vec())
    } else {
        Ok(s.as_bytes().to_vec())
    }
}

/// Parse `TYPE=VALUE` from the command line.
pub fn parse_tlv_arg(s: &str) -> Result<Tlv> {
    let (t, v) = s
        .split_once('=')
        .with_context(|| format!("invalid --tlv '{s}', expected TYPE=VALUE"))?;
    Ok(Tlv { kind: parse_tlv_type(t)?, value: parse_tlv_value(v)? })
}

pub fn hex_encode(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn hex_decode(s: &str) -> Result<Vec<u8>> {
    let clean: String = s.chars().filter(|c| !c.is_whitespace() && *c != ':').collect();
    if clean.len() % 2 != 0 {
        bail!("hex string has odd length");
    }
    (0..clean.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&clean[i..i + 2], 16).with_context(|| format!("invalid hex '{}'", &clean[i..i + 2])))
        .collect()
}

/// Classic 16-bytes-per-line hex dump.
pub fn hexdump(data: &[u8], prefix: &str) -> String {
    let mut out = String::new();
    for (i, chunk) in data.chunks(16).enumerate() {
        let hex: Vec<String> = chunk.iter().map(|b| format!("{b:02x}")).collect();
        let ascii: String = chunk
            .iter()
            .map(|&b| if b.is_ascii_graphic() || b == b' ' { b as char } else { '.' })
            .collect();
        out.push_str(&format!("{prefix}{:04x}  {:<47}  |{ascii}|\n", i * 16, hex.join(" ")));
    }
    out
}

pub fn random_ipv4() -> Ipv4Addr {
    use rand::RngExt;
    let mut rng = rand::rng();
    loop {
        let o: [u8; 4] = rng.random();
        // skip 0/8, loopback, multicast & reserved
        if o[0] != 0 && o[0] != 127 && o[0] < 224 {
            return Ipv4Addr::from(o);
        }
    }
}

pub fn random_ipv6() -> Ipv6Addr {
    use rand::RngExt;
    let mut o: [u8; 16] = rand::rng().random();
    // global unicast 2000::/3
    o[0] = 0x20 | (o[0] & 0x1F);
    Ipv6Addr::from(o)
}

pub fn random_port() -> u16 {
    use rand::RngExt;
    rand::rng().random_range(1024..=65535)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32c_known_vector() {
        assert_eq!(crc32c(b"123456789"), 0xE306_9283);
    }

    #[test]
    fn encode_v4() {
        let h = Header {
            local: false,
            src_ip: "1.2.3.4".parse().unwrap(),
            src_port: 1000,
            dst_ip: "5.6.7.8".parse().unwrap(),
            dst_port: 443,
            tlvs: vec![Tlv { kind: 0xE0, value: b"hi".to_vec() }],
            crc32c: false,
        };
        let b = h.encode().unwrap();
        assert_eq!(&b[..12], &SIGNATURE);
        assert_eq!(b[12], 0x21);
        assert_eq!(b[13], 0x11);
        assert_eq!(u16::from_be_bytes([b[14], b[15]]), 12 + 5);
        assert_eq!(&b[16..20], &[1, 2, 3, 4]);
        assert_eq!(&b[28..], &[0xE0, 0, 2, b'h', b'i']);
    }

    #[test]
    fn encode_mixed_and_crc() {
        let h = Header {
            local: false,
            src_ip: "1.2.3.4".parse().unwrap(),
            src_port: 1,
            dst_ip: "::1".parse().unwrap(),
            dst_port: 2,
            tlvs: vec![],
            crc32c: true,
        };
        let mut b = h.encode().unwrap();
        assert_eq!(b[13], 0x21);
        assert_eq!(b.len(), 16 + 36 + 7);
        let n = b.len();
        let stored = u32::from_be_bytes(b[n - 4..].try_into().unwrap());
        b[n - 4..].fill(0);
        assert_eq!(stored, crc32c(&b));
    }

    #[test]
    fn tlv_args() {
        assert_eq!(parse_tlv_arg("0xE1=hex:dead").unwrap(), Tlv { kind: 0xE1, value: vec![0xde, 0xad] });
        assert_eq!(parse_tlv_arg("authority=example.com").unwrap().kind, 2);
        assert_eq!(parse_tlv_arg("230=a=b").unwrap().value, b"a=b");
    }
}

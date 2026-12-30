#!/usr/bin/env python3
"""Tiny PROXY-v2-aware HTTP(S) echo server for testing ppcurl.

Parses the PROXY v2 header (if present), then answers the HTTP request with a JSON
description of the PROXY header, request line, headers and body.

  python3 tools/ppv2_echo_server.py --port 8080
  python3 tools/ppv2_echo_server.py --port 8443 --cert cert.pem --key key.pem
"""
import argparse, json, socket, ssl, struct, threading, ipaddress

SIG = b"\r\n\r\n\x00\r\nQUIT\n"


def recv_exact(s, n):
    buf = b""
    while len(buf) < n:
        chunk = s.recv(n - len(buf))
        if not chunk:
            raise EOFError("short read")
        buf += chunk
    return buf


def parse_ppv2(sock):
    head = sock.recv(16, socket.MSG_PEEK)
    if not head.startswith(SIG[: len(head)]) or len(head) < 16 or head[:12] != SIG:
        return None
    head = recv_exact(sock, 16)
    ver_cmd, fam, length = head[12], head[13], struct.unpack("!H", head[14:16])[0]
    body = recv_exact(sock, length)
    info = {"version": ver_cmd >> 4, "command": "LOCAL" if ver_cmd & 0xF == 0 else "PROXY", "family": hex(fam)}
    off = 0
    if fam == 0x11:
        info.update(src=str(ipaddress.IPv4Address(body[0:4])), dst=str(ipaddress.IPv4Address(body[4:8])),
                    src_port=struct.unpack("!H", body[8:10])[0], dst_port=struct.unpack("!H", body[10:12])[0])
        off = 12
    elif fam == 0x21:
        info.update(src=str(ipaddress.IPv6Address(body[0:16])), dst=str(ipaddress.IPv6Address(body[16:32])),
                    src_port=struct.unpack("!H", body[32:34])[0], dst_port=struct.unpack("!H", body[34:36])[0])
        off = 36
    tlvs = []
    while off + 3 <= len(body):
        t, l = body[off], struct.unpack("!H", body[off + 1 : off + 3])[0]
        v = body[off + 3 : off + 3 + l]
        tlvs.append({"type": hex(t), "hex": v.hex(), "text": v.decode("utf-8", "replace")})
        off += 3 + l
    info["tlvs"] = tlvs
    return info


def read_http(f):
    line = f.readline().decode().rstrip("\r\n")
    headers = []
    while True:
        h = f.readline().decode().rstrip("\r\n")
        if not h:
            break
        k, _, v = h.partition(":")
        headers.append([k.strip(), v.strip()])
    n = next((int(v) for k, v in headers if k.lower() == "content-length"), 0)
    body = f.read(n) if n else b""
    return line, headers, body


def handle(conn, ctx):
    try:
        pp = parse_ppv2(conn)
        s = ctx.wrap_socket(conn, server_side=True) if ctx else conn
        f = s.makefile("rb")
        line, headers, body = read_http(f)
        out = json.dumps({"proxy_v2": pp, "request_line": line, "headers": headers,
                          "body": body.decode("utf-8", "replace")}, indent=2).encode()
        s.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Echo: ppv2\r\n"
                  b"Content-Length: " + str(len(out)).encode() + b"\r\nConnection: close\r\n\r\n" + out)
        s.close()
    except Exception as e:  # noqa
        print("error:", e)
        conn.close()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8080)
    ap.add_argument("--cert")
    ap.add_argument("--key")
    a = ap.parse_args()
    ctx = None
    if a.cert:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(a.cert, a.key)
    srv = socket.create_server((a.host, a.port))
    print(f"listening on {a.host}:{a.port} ({'https' if ctx else 'http'})", flush=True)
    while True:
        c, _ = srv.accept()
        threading.Thread(target=handle, args=(c, ctx), daemon=True).start()


if __name__ == "__main__":
    main()

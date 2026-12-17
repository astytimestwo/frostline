"""Frostline wire parsing: find the site name at the start of a connection.

TLS: the server name (SNI) in the ClientHello.  HTTP: the Host header.
Anything that is neither is refused, so port 80/443 can't carry other protocols.
"""
import re

HOST_RE = re.compile(r"^[a-z0-9._-]{1,253}$")


class Reject(Exception):
    pass


def parse_sni(hs):
    """Server name from a ClientHello handshake message, or None if it has none."""
    try:
        p = 4 + 2 + 32
        p += 1 + hs[p]                                   # session id
        p += 2 + int.from_bytes(hs[p:p + 2], "big")      # cipher suites
        p += 1 + hs[p]                                   # compression methods
        if p + 2 > len(hs):
            return None
        end = min(len(hs), p + 2 + int.from_bytes(hs[p:p + 2], "big"))
        p += 2
        while p + 4 <= end:
            typ = int.from_bytes(hs[p:p + 2], "big")
            ln = int.from_bytes(hs[p + 2:p + 4], "big")
            p += 4
            if typ == 0:
                q = p + 2
                while q + 3 <= p + ln:
                    nl = int.from_bytes(hs[q + 1:q + 3], "big")
                    if hs[q] == 0:
                        name = hs[q + 3:q + 3 + nl].decode("ascii").lower().rstrip(".")
                        if not HOST_RE.match(name):
                            raise Reject("bad server name")
                        return name
                    q += 3 + nl
                return None
            p += ln
    except (IndexError, UnicodeDecodeError):
        raise Reject("malformed ClientHello")
    return None


async def read_tls_head(reader):
    """Read the whole ClientHello. Returns (raw bytes to forward, server name or None)."""
    raw, hs, need = b"", b"", None
    while True:
        hdr = await reader.readexactly(5)
        if hdr[0] != 22 or hdr[1] != 3:
            raise Reject("not TLS")
        ln = int.from_bytes(hdr[3:5], "big")
        if not 0 < ln <= 16640:
            raise Reject("bad TLS record")
        body = await reader.readexactly(ln)
        raw += hdr + body
        hs += body
        if need is None and len(hs) >= 4:
            if hs[0] != 1:
                raise Reject("not a ClientHello")
            need = 4 + int.from_bytes(hs[1:4], "big")
            if need > 65536:
                raise Reject("ClientHello too large")
        if need is not None and len(hs) >= need:
            return raw, parse_sni(hs[:need])
        if len(raw) > 70000:
            raise Reject("ClientHello too large")


async def read_http_head(reader):
    """Read the request head. Returns (raw bytes to forward, host, request target)."""
    raw = b""
    while b"\r\n\r\n" not in raw:
        chunk = await reader.read(4096)
        if not chunk:
            raise Reject("closed before a request")
        raw += chunk
        if len(raw) > 16384:
            raise Reject("request head too large")
        if len(raw) >= 8 and not re.match(rb"^[A-Z]{3,10} ", raw):
            raise Reject("not HTTP")
    lines = raw.split(b"\r\n\r\n", 1)[0].decode("latin-1").split("\r\n")
    m = re.match(r"^([A-Z]+) (\S+) HTTP/1\.[01]$", lines[0])
    if not m:
        raise Reject("not HTTP")
    method, target = m.groups()
    if method == "CONNECT" or re.match(r"^[a-z][a-z0-9+.-]*://", target, re.I):
        raise Reject("proxy request")
    host = None
    for ln in lines[1:]:
        if ln.lower().startswith("host:"):
            host = ln.split(":", 1)[1].strip().lower()
            break
    if not host:
        raise Reject("no Host header")
    if host.startswith("["):
        host = host[1:].split("]")[0]
    elif ":" in host:
        host = host.rsplit(":", 1)[0]
    host = host.rstrip(".")
    if not re.match(r"^[a-z0-9._:-]{1,253}$", host):
        raise Reject("bad Host header")
    return raw, host, target

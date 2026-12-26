"""Builds real packet bytes, with valid checksums, for the simulations. Avoids a scapy import on cold starts."""
import socket
import struct

from .wire import FLAGS

ME_MAC, GW_MAC = bytes.fromhex("0250500000a1"), bytes.fromhex("0250500000fe")


def checksum(b):
    if len(b) % 2:
        b += b"\0"
    s = sum(struct.unpack(f"!{len(b) // 2}H", b))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def ipv4(src, dst, proto, body, ttl=64, ident=1, inbound=False):
    a, b = socket.inet_aton(src), socket.inet_aton(dst)
    head = struct.pack("!BBHHHBBH", 0x45, 0, 20 + len(body), ident & 0xFFFF, 0x4000, ttl, proto, 0) + a + b
    head = head[:10] + struct.pack("!H", checksum(head)) + head[12:]
    macs = ME_MAC + GW_MAC if inbound else GW_MAC + ME_MAC
    return macs + b"\x08\x00" + head + body


def _l4(src, dst, proto, seg, at):
    pseudo = socket.inet_aton(src) + socket.inet_aton(dst) + struct.pack("!BBH", 0, proto, len(seg))
    return seg[:at] + struct.pack("!H", checksum(pseudo + seg) or 0xFFFF) + seg[at + 2:]


def tcp(src, dst, sport, dport, flags, seq=0, ack=0, data=b"", **kw):
    bits = sum(1 << FLAGS.index(f) for f in flags.split())
    opts = b"\x02\x04\x05\xb4\x01\x03\x03\x08" if "SYN" in flags else b""
    seg = struct.pack("!HHIIBBHHH", sport, dport, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF,
                      (20 + len(opts)) // 4 << 4, bits, 64240, 0, 0) + opts + data
    return ipv4(src, dst, 6, _l4(src, dst, 6, seg, 16), **kw)


def udp(src, dst, sport, dport, data, **kw):
    seg = struct.pack("!HHHH", sport, dport, 8 + len(data), 0) + data
    return ipv4(src, dst, 17, _l4(src, dst, 17, seg, 6), **kw)


def icmp(src, dst, kind, code=0, rest=b"\0\0\0\0", data=b"", **kw):
    seg = struct.pack("!BBH", kind, code, 0) + rest + data
    return ipv4(src, dst, 1, seg[:2] + struct.pack("!H", checksum(seg)) + seg[4:], **kw)


def dns(name, ident, answer=None):
    q = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0" + struct.pack("!HH", 1, 1)
    head = struct.pack("!HHHHHH", ident, 0x8180 if answer else 0x0100, 1, 1 if answer else 0, 0, 0)
    a = struct.pack("!HHHIH", 0xC00C, 1, 1, 300, 4) + socket.inet_aton(answer) if answer else b""
    return head + q + a


def _record(kind, body, version=0x0303):
    return struct.pack("!BHH", kind, version, len(body)) + body


def _hello(kind, body):
    return _record(22, bytes([kind]) + len(body).to_bytes(3, "big") + body)


def client_hello(name, rng):
    n = name.encode()
    exts = struct.pack("!HHHBH", 0, len(n) + 5, len(n) + 3, 0, len(n)) + n
    exts += bytes.fromhex("002b0003020304")  # supported_versions: TLS 1.3
    exts += struct.pack("!HHHHH", 51, 38, 36, 29, 32) + rng.randbytes(32)  # key_share: x25519
    return _hello(1, b"\x03\x03" + rng.randbytes(32) + b"\x20" + rng.randbytes(32) + bytes.fromhex("0004130113020100")
                  + struct.pack("!H", len(exts)) + exts)


def server_hello(rng):
    exts = bytes.fromhex("002b00020304") + struct.pack("!HHHH", 51, 36, 29, 32) + rng.randbytes(32)
    return _hello(2, b"\x03\x03" + rng.randbytes(32) + b"\x20" + rng.randbytes(32) + b"\x13\x01\x00"
                  + struct.pack("!H", len(exts)) + exts)


def app_data(rng, size):
    return _record(23, rng.randbytes(size))

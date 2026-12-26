"""Packet parsing. One walk over the bytes feeds both the stream summary and the X-ray."""
import socket
import struct

FLAGS = ["FIN", "SYN", "RST", "PSH", "ACK", "URG", "ECE", "CWR"]
DNS_TYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV", 65: "HTTPS"}
ICMP4 = {0: "Echo reply", 3: "Destination unreachable", 5: "Redirect", 8: "Echo request", 11: "Time exceeded"}
ICMP6 = {1: "Destination unreachable", 2: "Packet too big", 3: "Time exceeded", 128: "Echo request", 129: "Echo reply",
         133: "Router solicitation", 134: "Router advertisement", 135: "Neighbor solicitation",
         136: "Neighbor advertisement", 143: "Multicast listener report"}
TLS_RECORDS = {20: "Change cipher spec", 21: "Alert", 22: "Handshake", 23: "Application data"}
TLS_HANDSHAKES = {1: "ClientHello", 2: "ServerHello", 11: "Certificate"}
HTTP_STARTS = (b"GET ", b"POST ", b"PUT ", b"HEAD ", b"DELETE ", b"OPTIONS ", b"PATCH ", b"HTTP/1.")


def u16(b, o):
    return struct.unpack_from("!H", b, o)[0]


def u32(b, o):
    return struct.unpack_from("!I", b, o)[0]


def _walk(raw, link):
    """Locate the headers. Returns None for anything that is not TCP, UDP or ICMP over IP."""
    ip = 0
    if link == "eth":
        if len(raw) < 14:
            return None
        ether, ip = u16(raw, 12), 14
        while ether in (0x8100, 0x88A8) and len(raw) >= ip + 4:
            ether, ip = u16(raw, ip + 2), ip + 4
        if ether not in (0x0800, 0x86DD):
            return None
    if len(raw) < ip + 20:
        return None
    ver, fragment = raw[ip] >> 4, 0
    if ver == 4:
        l4 = ip + (raw[ip] & 15) * 4
        if l4 < ip + 20:
            return None
        proto, fragment = raw[ip + 9], u16(raw, ip + 6) & 0x1FFF
        src, dst = socket.inet_ntoa(raw[ip + 12:ip + 16]), socket.inet_ntoa(raw[ip + 16:ip + 20])
    elif ver == 6 and len(raw) >= ip + 40:
        proto, l4 = raw[ip + 6], ip + 40
        src = socket.inet_ntop(socket.AF_INET6, raw[ip + 8:ip + 24])
        dst = socket.inet_ntop(socket.AF_INET6, raw[ip + 24:ip + 40])
        while proto in (0, 43, 44, 60) and len(raw) >= l4 + 8:
            if proto == 44:
                fragment = u16(raw, l4 + 2) >> 3
            size = 8 if proto == 44 else (raw[l4 + 1] + 1) * 8
            proto, l4 = raw[l4], l4 + size
    else:
        return None
    kind = {6: "tcp", 17: "udp", 1: "icmp", 58: "icmp"}.get(proto)
    if not kind or fragment or len(raw) < l4 + {"tcp": 20, "udp": 8, "icmp": 4}[kind]:
        return None
    w = {"ip": ip, "ver": ver, "l4": l4, "kind": kind, "num": proto, "src": src, "dst": dst, "sport": 0, "dport": 0}
    if kind == "icmp":
        w["app"] = min(l4 + 8, len(raw))
    else:
        w["sport"], w["dport"] = u16(raw, l4), u16(raw, l4 + 2)
        w["app"] = l4 + (max(20, (raw[l4 + 12] >> 4) * 4) if kind == "tcp" else 8)
    # Trust the IP length over the frame length, so Ethernet padding is not read as payload.
    total = u16(raw, ip + 2) if ver == 4 else 40 + u16(raw, ip + 4)
    w["end"] = min(len(raw), ip + total) if total > 20 else len(raw)
    # Payload size on the wire, which can be larger than the bytes we kept.
    w["size"] = max(0, ip + total - w["app"]) if total > 20 else max(0, len(raw) - w["app"])
    return w


def _dns_name(b, o, base):
    parts, end, hops = [], None, 0
    while o < len(b) and hops < 20:
        n = b[o]
        if n == 0:
            o += 1
            break
        if n & 0xC0:
            if o + 1 >= len(b):
                return None, o
            end = end or o + 2
            o, hops = base + (u16(b, o) & 0x3FFF), hops + 1
            continue
        if o + 1 + n > len(b):
            return None, o
        parts.append(b[o + 1:o + 1 + n].decode("ascii", "replace"))
        o += n + 1
    return ".".join(parts) or ".", end or o


def parse_dns(b, base):
    """Decode a DNS message, stopping quietly at the capture length."""
    try:
        flags, qd, an = u16(b, base + 2), u16(b, base + 4), u16(b, base + 6)
        out = {"id": u16(b, base), "flags": flags, "response": bool(flags >> 15), "rcode": flags & 15,
               "questions": [], "answers": []}
        o = base + 12
        for _ in range(min(qd, 8)):
            name, e = _dns_name(b, o, base)
            if name is None:
                return out
            out["questions"].append({"name": name, "type": DNS_TYPES.get(u16(b, e), str(u16(b, e))), "off": o, "len": e + 4 - o})
            o = e + 4
        for _ in range(min(an, 24)):
            name, e = _dns_name(b, o, base)
            if name is None:
                return out
            kind, ttl, size = u16(b, e), u32(b, e + 4), u16(b, e + 8)
            data = b[e + 10:e + 10 + size]
            if len(data) < size:
                return out
            if kind == 1 and size == 4:
                value = socket.inet_ntoa(data)
            elif kind == 28 and size == 16:
                value = socket.inet_ntop(socket.AF_INET6, data)
            elif kind in (2, 5, 12):
                value = _dns_name(b, e + 10, base)[0] or "?"
            else:
                value = f"{size} bytes"
            out["answers"].append({"name": name, "type": DNS_TYPES.get(kind, str(kind)), "ttl": ttl, "value": value,
                                   "off": o, "len": e + 10 + size - o})
            o = e + 10 + size
        return out
    except (struct.error, IndexError, ValueError):
        return locals().get("out")


def _sni(b, o, end):
    """Return (name, offset) from a ClientHello whose TLS record starts at o."""
    try:
        p = o + 9 + 2 + 32
        p += 1 + b[p]
        p += 2 + u16(b, p)
        p += 1 + b[p]
        stop, p = min(end, p + 2 + u16(b, p)), p + 2
        while p + 4 <= stop:
            kind, size = u16(b, p), u16(b, p + 2)
            if kind == 0:
                n = u16(b, p + 7)
                name = b[p + 9:p + 9 + n]
                return (name.decode("ascii", "replace"), p + 9) if len(name) == n and p + 9 + n <= end else None
            p += 4 + size
    except (struct.error, IndexError):
        pass
    return None


def _payload(raw, w):
    """Name the layer 7 protocol. Returns (service, info, details)."""
    o, end, ports = w["app"], w["end"], (w["sport"], w["dport"])
    size = max(0, end - o)
    if w["kind"] == "udp":
        for port, label in ((53, "DNS"), (5353, "mDNS"), (5355, "LLMNR")):
            if port in ports and size >= 12:
                d = parse_dns(raw, o)
                if d:
                    q = (d["questions"] or d["answers"] or [{"name": "message", "type": ""}])[0]
                    info = f"{'Answer' if d['response'] else 'Query'} {q['type']} {q['name']}"
                    ips = [a["value"] for a in d["answers"] if a["type"] in ("A", "AAAA")]
                    return label, info + (f" is {ips[0]}" if ips else ""), {"dns": d}
        if 443 in ports:
            return "QUIC", "QUIC long header" if size and raw[o] & 0x80 else "QUIC protected data", {}
        return {123: "NTP", 1900: "SSDP", 67: "DHCP", 68: "DHCP"}.get(min(ports), "UDP"), f"{w['size']} byte datagram", {}
    if size >= 6 and raw[o] in TLS_RECORDS and raw[o + 1] == 3:
        name = TLS_RECORDS[raw[o]]
        if raw[o] == 22:
            name = TLS_HANDSHAKES.get(raw[o + 5], "Encrypted handshake")
            sni = _sni(raw, o, end) if raw[o + 5] == 1 else None
            if sni:
                return "TLS", f"{name} for {sni[0]}", {"sni": sni}
        return "TLS", name, {}
    if size and raw[o:o + 8].startswith(HTTP_STARTS):
        text = raw[o:end].split(b"\r\n\r\n")[0].decode("latin-1").split("\r\n")
        host = next((x[5:].strip() for x in text[1:] if x.lower().startswith("host:")), None)
        return "HTTP", text[0][:80], {"http": text, "host": host}
    return ("TLS" if 443 in ports else "SSH" if 22 in ports else "TCP"), "", {}


def summarize(raw, link="eth"):
    w = _walk(raw, link)
    if not w:
        return None
    p = {"src": w["src"], "dst": w["dst"], "sport": w["sport"], "dport": w["dport"], "flags": [], "proto": w["kind"]}
    if w["kind"] == "icmp":
        names = ICMP4 if w["num"] == 1 else ICMP6
        kind = raw[w["l4"]]
        p.update(svc="ICMP", info=names.get(kind, f"Type {kind}"))
        return p
    svc, info, detail = _payload(raw, w)
    if w["kind"] == "tcp":
        bits = raw[w["l4"] + 13]
        p["flags"] = [f for i, f in enumerate(FLAGS) if bits >> i & 1]
        if not info:
            info = " ".join(p["flags"]) + (f", {w['size']} bytes" if w["size"] else "")
    if "dns" in detail:
        p["proto"], d = "dns", detail["dns"]
        p["query"] = d["questions"][0]["name"] if svc == "DNS" and not d["response"] and d["questions"] else None
        p["learn"] = [(a["value"], d["questions"][0]["name"]) for a in d["answers"]
                      if a["type"] in ("A", "AAAA") and d["questions"]]
    name = detail["sni"][0] if "sni" in detail else detail.get("host")
    if name:
        p["learn"] = [(w["dst"], name.split(":")[0])]
    p.update(svc=svc, info=info)
    return p


def mac(b):
    return ":".join(f"{x:02x}" for x in b)


def dissect(raw, link="eth"):
    w = _walk(raw, link)
    if not w:
        return {"layers": []}
    layers = []

    def layer(num, name, start, end):
        fields = []
        layers.append({"n": num, "name": name, "off": start, "len": max(0, end - start), "fields": fields})
        return lambda key, label, value, off, size: fields.append(
            {"id": key, "k": label, "v": str(value), "off": off, "len": size})

    ip, l4, app, end = w["ip"], w["l4"], w["app"], w["end"]
    if link == "eth":
        add = layer(2, "Ethernet", 0, ip)
        add("dmac", "Destination MAC", mac(raw[0:6]), 0, 6)
        add("smac", "Source MAC", mac(raw[6:12]), 6, 6)
        add("ethertype", "EtherType", f"0x{u16(raw, ip - 2):04x} (IPv{w['ver']})", ip - 2, 2)
    proto = {6: "TCP", 17: "UDP", 1: "ICMP", 58: "ICMPv6"}[w["num"]]
    add = layer(3, f"IPv{w['ver']}", ip, l4)
    if w["ver"] == 4:
        add("ipver", "Version", 4, ip, 1)
        add("ihl", "Header length", f"{(raw[ip] & 15) * 4} bytes", ip, 1)
        add("dscp", "DSCP and ECN", f"0x{raw[ip + 1]:02x}", ip + 1, 1)
        add("iplen", "Total length", f"{u16(raw, ip + 2)} bytes", ip + 2, 2)
        add("ipid", "Identification", f"0x{u16(raw, ip + 4):04x}", ip + 4, 2)
        add("frag", "Fragment flags", "Don't fragment" if raw[ip + 6] & 0x40 else "None", ip + 6, 2)
        add("ttl", "TTL", raw[ip + 8], ip + 8, 1)
        add("proto", "Protocol", f"{w['num']} ({proto})", ip + 9, 1)
        add("ipsum", "Header checksum", f"0x{u16(raw, ip + 10):04x}", ip + 10, 2)
        add("srcip", "Source IP", w["src"], ip + 12, 4)
        add("dstip", "Destination IP", w["dst"], ip + 16, 4)
    else:
        add("ipver", "Version", 6, ip, 1)
        add("iplen", "Payload length", f"{u16(raw, ip + 4)} bytes", ip + 4, 2)
        add("proto", "Next header", raw[ip + 6], ip + 6, 1)
        add("ttl", "Hop limit", raw[ip + 7], ip + 7, 1)
        add("srcip", "Source IP", w["src"], ip + 8, 16)
        add("dstip", "Destination IP", w["dst"], ip + 24, 16)

    if w["kind"] == "icmp":
        kind = raw[l4]
        add = layer(4, proto, l4, app)
        add("icmptype", "Type", f"{kind} ({(ICMP4 if w['num'] == 1 else ICMP6).get(kind, 'Other')})", l4, 1)
        add("icmpcode", "Code", raw[l4 + 1], l4 + 1, 1)
        add("l4sum", "Checksum", f"0x{u16(raw, l4 + 2):04x}", l4 + 2, 2)
        if app - l4 == 8 and kind in (0, 8, 128, 129):
            add("icmpid", "Identifier", u16(raw, l4 + 4), l4 + 4, 2)
            add("icmpseq", "Sequence", u16(raw, l4 + 6), l4 + 6, 2)
        if app < end:
            add = layer(7, "ICMP data", app, end)
            add("payload", "Payload", f"{w['size']} bytes", app, end - app)
        return {"layers": layers}

    add = layer(4, proto, l4, min(app, len(raw)))
    add("sport", "Source port", w["sport"], l4, 2)
    add("dport", "Destination port", w["dport"], l4 + 2, 2)
    flags = None
    if w["kind"] == "tcp":
        flags = {f: bool(raw[l4 + 13] >> i & 1) for i, f in enumerate(FLAGS)}
        add("seq", "Sequence number", u32(raw, l4 + 4), l4 + 4, 4)
        add("ack", "Acknowledgment number", u32(raw, l4 + 8), l4 + 8, 4)
        add("dataoff", "Header length", f"{app - l4} bytes", l4 + 12, 1)
        add("flags", "Flags", " ".join(f for f in FLAGS if flags[f]) or "None", l4 + 13, 1)
        add("window", "Window", u16(raw, l4 + 14), l4 + 14, 2)
        add("l4sum", "Checksum", f"0x{u16(raw, l4 + 16):04x}", l4 + 16, 2)
        add("urgent", "Urgent pointer", u16(raw, l4 + 18), l4 + 18, 2)
        if app - l4 > 20 and len(raw) > l4 + 20:
            add("tcpopts", "Options", f"{app - l4 - 20} bytes", l4 + 20, app - l4 - 20)
    else:
        add("udplen", "Length", f"{u16(raw, l4 + 4)} bytes", l4 + 4, 2)
        add("l4sum", "Checksum", f"0x{u16(raw, l4 + 6):04x}", l4 + 6, 2)

    if app < end:
        svc, _, detail = _payload(raw, w)
        named = svc in ("DNS", "mDNS", "LLMNR", "TLS", "HTTP", "QUIC")
        add = layer(7, svc if named else "Payload", app, end)
        if "dns" in detail:
            d = detail["dns"]
            add("dnsid", "Transaction ID", f"0x{d['id']:04x}", app, 2)
            add("dnsflags", "Message", "Response" if d["response"] else "Query", app + 2, 2)
            for q in d["questions"]:
                add("dnsq", "Question", f"{q['type']} {q['name']}", q["off"], q["len"])
            for a in d["answers"]:
                add("dnsa", f"Answer ({a['type']}, TTL {a['ttl']} s)", a["value"], a["off"], a["len"])
        elif svc == "TLS" and raw[app] in TLS_RECORDS and end - app >= 6:
            add("tlstype", "Record type", TLS_RECORDS[raw[app]], app, 1)
            add("tlsver", "Record version", f"0x{u16(raw, app + 1):04x}", app + 1, 2)
            add("tlslen", "Record length", f"{u16(raw, app + 3)} bytes", app + 3, 2)
            if raw[app] == 22:
                add("tlshs", "Handshake", TLS_HANDSHAKES.get(raw[app + 5], "Encrypted"), app + 5, 1)
            if "sni" in detail:
                name, off = detail["sni"]
                add("sni", "Server name (SNI)", name, off, len(name))
            if raw[app] == 23:
                add("cipher", "Ciphertext", f"{end - app - 5} bytes", app + 5, end - app - 5)
        elif svc == "HTTP":
            off = app
            for i, line in enumerate(detail["http"][:24]):
                key, _, value = line.partition(":")
                if i == 0:
                    add("httpline", "Start line", line, off, len(line))
                elif value:
                    add("httphead", key, value.strip(), off, len(line))
                off += len(line) + 2
        elif svc == "QUIC":
            add("quic", "Header form", "Long (connection setup)" if raw[app] & 0x80 else "Short (protected data)", app, 1)
            add("cipher", "Protected payload", f"{w['size'] - 1} bytes", app + 1, end - app - 1)
        else:
            add("payload", "Payload", f"{w['size']} bytes", app, end - app)
    return {"layers": layers, "flags": flags}

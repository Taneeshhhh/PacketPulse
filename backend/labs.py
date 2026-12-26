"""Everything that plays back instead of streaming live: missions, the playground and PCAP files."""
import io
import random
from collections import Counter

from . import craft
from .names import Names
from .telemetry import Telemetry
from .wire import summarize

ME, DNS = "192.168.1.20", "1.1.1.1"
SNAP = 640


class Timeline:
    def __init__(self, seed=0):
        self.rng, self.packets = random.Random(seed), []

    def add(self, t, raw, host, app="Chrome", counted=True, **meta):
        p = summarize(raw)
        p.pop("learn", None)
        p.update(t=round(t), len=len(raw), link="eth", raw=raw[:SNAP].hex(), host=host, app=app,
                 dir="out" if p["src"] == ME else "in", _counted=counted, **meta)
        self.packets.append(p)
        return p

    def finish(self, tail=1500, **extra):
        return finish(self.packets, tail, me=ME, **extra)


def finish(packets, tail=1500, **extra):
    """Number the packets and run them through the same stats engine that live traffic uses."""
    packets.sort(key=lambda p: p["t"])
    duration = (packets[-1]["t"] if packets else 0) + tail
    step, telemetry, stats, i = max(500, duration // 400), Telemetry(), [], 0
    for t in range(step, duration + step, step):
        while i < len(packets) and packets[i]["t"] < t:
            p = packets[i]
            i += 1
            p["id"] = i
            if p.pop("_counted", True):
                telemetry.add(p["t"] / 1000, p)
            p.pop("query", None)
        stats.append({"t": t, **telemetry.snapshot(t / 1000)})
    return {"packets": packets, "stats": stats, "duration": duration, "notice": "", **extra}


def step(t, title, eli5, hacker):
    return {"t": t, "title": title, "eli5": eli5, "hacker": hacker}


class Flow:
    """A TCP conversation that keeps its own sequence numbers honest."""

    def __init__(self, line, ip, host, app="Chrome", port=443):
        self.l, self.ip, self.host, self.app, self.port = line, ip, host, app, port
        self.sport = line.rng.randint(49152, 65535)
        self.seq, self.ack = line.rng.getrandbits(31), line.rng.getrandbits(31)

    def out(self, t, flags, data=b"", **meta):
        raw = craft.tcp(ME, self.ip, self.sport, self.port, flags, self.seq, self.ack if "ACK" in flags else 0, data)
        self.seq += len(data) + ("SYN" in flags) + ("FIN" in flags)
        return self.l.add(t, raw, self.host, self.app, **meta)

    def back(self, t, flags, data=b"", **meta):
        raw = craft.tcp(self.ip, ME, self.port, self.sport, flags, self.ack, self.seq, data, ttl=56, inbound=True)
        self.ack += len(data) + ("SYN" in flags) + ("FIN" in flags)
        return self.l.add(t, raw, self.host, self.app, **meta)


def lookup(line, t, name, ip, gap=1100, host="DNS resolver", app="Chrome", **meta):
    ident, port = line.rng.getrandbits(16), line.rng.randint(49152, 65535)
    line.add(t, craft.udp(ME, DNS, port, 53, craft.dns(name, ident)), host, app, **meta)
    line.add(t + gap, craft.udp(DNS, ME, 53, port, craft.dns(name, ident, ip), ttl=57, inbound=True), host, app, **meta)


def life_of_a_url(seed, loss):
    line = Timeline(seed)
    lookup(line, 300, "example.com", "203.0.113.10")
    f, rng = Flow(line, "203.0.113.10", "example.com"), line.rng
    f.out(3000, "SYN")
    f.back(4100, "SYN ACK")
    f.out(5200, "ACK")
    f.out(7000, "PSH ACK", craft.client_hello("example.com", rng))
    f.back(8100, "PSH ACK", craft.server_hello(rng) + craft.app_data(rng, 900))
    f.out(9200, "PSH ACK", craft.app_data(rng, 53))
    f.out(11000, "PSH ACK", craft.app_data(rng, 180))
    for i in range(8):
        f.back(12100 + i * 170, "PSH ACK" if i == 7 else "ACK", craft.app_data(rng, 1395))
    f.out(14000, "ACK")
    f.out(15800, "FIN ACK")
    f.back(16900, "FIN ACK")
    f.out(18000, "ACK")
    return line.finish(steps=[
        step(0, "Look up the name", "Your computer doesn't know where example.com lives, so it asks a phone book called DNS. The phone book answers with a number.", "An A query goes to the resolver over UDP port 53. The answer carries the address and a TTL that says how long to cache it."),
        step(2700, "Shake hands", "Knock, \"come in\", \"thanks\". Now both sides know the other one is listening.", "SYN, SYN-ACK, ACK. Each side sends a random initial sequence number and acknowledges the other's plus one. Costs one round trip."),
        step(6700, "Agree on a secret", "They agree on a secret code while everyone watches, and nobody watching can work it out.", "TLS 1.3 needs one round trip. ClientHello carries an X25519 key share and the SNI in cleartext. Everything after ServerHello is encrypted."),
        step(10700, "Fetch the page", "You ask for the page in code, and it comes back in several boxes.", "The HTTP request and response travel as TLS application data. The response spans several segments near the 1460-byte MSS."),
        step(15500, "Say goodbye", "\"Bye!\" \"Bye!\" Both sides hang up politely.", "Each direction closes with its own FIN, and each FIN is acknowledged. The side that closes first then waits in TIME_WAIT."),
    ], quiz={"q": "What had to finish before the first TCP packet could leave?", "options": ["The DNS lookup", "The TLS handshake", "The HTTP request"], "answer": 0,
             "why": "TCP connects to an IP address, and only DNS could supply it."})


def tcp_vs_udp(seed, loss):
    line, n, gap, trip = Timeline(seed), 30, 110, 650
    tcp_ip, udp_ip, rng = "203.0.113.21", "203.0.113.22", line.rng
    got, t, resent, tried, ident = set(), 3000, 0, set(), rng.randint(49152, 65535)
    f = Flow(line, tcp_ip, "TCP server", "Browser", 9000)
    f.out(300, "SYN")
    f.back(1000, "SYN ACK")
    f.out(1700, "ACK")
    base = f.seq
    while len(got) < n:
        window = [i for i in range(n) if i not in got][:5]
        for k, i in enumerate(window):
            at, lost, again = t + k * gap, rng.random() < loss, i in tried
            resent += again
            tried.add(i)
            f.seq = base + i * 1200
            f.out(at, "PSH ACK", rng.randbytes(1200), dur=trip, race={"lane": "tcp", "seq": i, "again": again},
                  **({"fate": "lost"} if lost else {}))
            if not lost:
                got.add(i)
                f.seq = base + next((j for j in range(n) if j not in got), n) * 1200
                f.back(at + trip, "ACK", dur=trip)
        # A clean window moves on after one round trip. A gap has to wait for the retransmission timer.
        t += len(window) * gap + 2 * trip + (0 if all(i in got for i in window) else 700)
    tcp_end = max(p["t"] for p in line.packets if p.get("race")) + trip
    dropped = 0
    for i in range(n):
        lost = rng.random() < loss
        dropped += lost
        line.add(3000 + i * gap, craft.udp(ME, udp_ip, ident, 3478, i.to_bytes(4, "big") + rng.randbytes(1196)), "UDP server",
                 "Game", dur=trip, race={"lane": "udp", "seq": i, "again": False}, **({"fate": "lost"} if lost else {}))
    udp_end = 3000 + (n - 1) * gap + trip
    return line.finish(tail=2200, nodes=[{"name": "TCP server", "x": .82, "y": .28}, {"name": "UDP server", "x": .82, "y": .72}],
                       race={"n": n, "loss": loss, "tcp": {"ms": tcp_end - 300, "resent": resent}, "udp": {"ms": udp_end - 3000, "lost": dropped}},
                       steps=[
        step(0, "TCP introduces itself", "TCP says hello before it carries anything. UDP is still standing at the start line, not bothered.", "TCP spends one round trip on the handshake. UDP has no connection state, so its first datagram can already carry data."),
        step(2800, "Both send 30 packets", "TCP waits for a \"got it\" after each handful. UDP just throws everything and hopes.", "TCP is limited by its window, fixed at 5 segments here. UDP (RFC 768) has no acknowledgments, ordering or congestion control."),
        step(6700, "Losses show up", "If a TCP box goes missing, it's sent again. If a UDP box goes missing, it's gone. Fine for one frame of a video call, terrible for a bank transfer.", "TCP retransmits unacknowledged segments. This model resends after a timeout; real stacks usually react faster using duplicate ACKs or SACK (RFC 2018, RFC 6675)."),
    ], quiz={"q": "You're in a live video call and one packet is lost. Why is UDP the better fit?", "options": ["It resends faster", "A late frame is useless, so moving on beats waiting", "It never loses packets"], "answer": 1,
             "why": "Real-time media prefers a small glitch now over a perfect frame that arrives too late."})


PORTS = {21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS",
         445: "SMB", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 8080: "HTTP alt"}


def port_scan(seed, loss):
    line, ip, host = Timeline(seed), "203.0.113.50", "practice server"
    rng, ports = line.rng, list(PORTS)
    opened = set(rng.sample(ports, 3))
    silent = rng.choice([p for p in ports if p not in opened])
    results = []
    for i, port in enumerate(ports):
        t = 1200 + i * 480 + (1800 if i else 0)
        f = Flow(line, ip, host, "Scanner", port)
        f.out(t, "SYN", dur=700, **({"fate": "lost"} if port == silent else {}))
        state = "open" if port in opened else "no reply" if port == silent else "closed"
        if state == "open":
            f.back(t + 700, "SYN ACK", dur=700)
            f.out(t + 1400, "RST", dur=700)
        elif state == "closed":
            f.back(t + 700, "RST ACK", dur=700)
        results.append({"port": port, "name": PORTS[port], "state": state, "t": t + 1400})
    closed = [p for p in ports if p not in opened and p != silent]
    options = [rng.choice(sorted(opened))] + rng.sample(closed, 2)
    answer = options[0]
    rng.shuffle(options)
    return line.finish(ports=results, steps=[
        step(0, "Knock on one door", "The scanner knocks on a single door and listens to what happens.", "A SYN scan sends only the first packet of the handshake and never completes it, so it's also called half-open scanning."),
        step(2900, "Try every door", "Slammed door: nobody lives there. \"Come in\": something is running. Silence: a guard is hiding the door.", "Closed ports answer RST-ACK (RFC 9293). Open ports answer SYN-ACK, and the scanner resets them. No answer usually means a firewall dropped the probe."),
        step(8200, "Read the results", "Every open door is something that could be attacked, so close the ones you don't need. Only scan machines you own or have permission to test.", "Many distinct destination ports from one source in a short window is what intrusion detection looks for. The status widget uses the same rule: 10 ports in 10 seconds."),
    ], quiz={"q": "Which of these ports was open?", "options": [f"{p} ({PORTS[p]})" for p in options], "answer": options.index(answer),
             "why": f"Port {answer} answered SYN-ACK. The other two answered RST."})


def traceroute(seed, loss):
    line, seg = Timeline(seed), 430
    hops = [("home router", "192.168.1.1"), ("your provider", "198.51.100.7"), ("city exchange", "198.51.100.33"),
            ("backbone", "192.0.2.90"), ("destination", "203.0.113.80")]
    path, t, starts = ["me"] + [h[0] for h in hops], 500, []
    for n in range(1, len(hops) + 1):
        starts.append(t - 200)
        rest, data, dst = n.to_bytes(4, "big"), b"PacketPulse trace", hops[-1][1]
        for k in range(n):
            raw = craft.icmp(ME, dst, 8, rest=rest, data=data, ttl=n - k, ident=n)
            line.add(t, raw, path[k + 1], "Traceroute", counted=k == 0, **{"from": path[k], "to": path[k + 1]}, dur=seg, label=f"TTL {n - k}")
            t += seg
        for k in range(n, 0, -1):
            ttl, src = 64 - (n - k), hops[n - 1][1]
            reply = craft.icmp(src, ME, 0, rest=rest, data=data, ttl=ttl, inbound=True) if n == len(hops) else \
                craft.icmp(src, ME, 11, data=craft.icmp(ME, dst, 8, rest=rest, data=data, ttl=1, ident=n)[14:42], ttl=ttl, inbound=True)
            line.add(t, reply, path[k], "Traceroute", counted=k == 1, **{"from": path[k], "to": path[k - 1]}, dur=seg,
                     **({"burst": True} if k == n else {}))
            t += seg
        t += 700
    nodes = [{"name": name, "x": .2 + .142 * (i + 1), "y": .5 + (.17 if i % 2 else -.17)} for i, (name, _) in enumerate(hops)]
    return line.finish(nodes=nodes, chain=path, steps=[
        step(0, "One life", "This parcel has one life. The first router takes it, the parcel is gone, and the router sends a note saying so.", "TTL 1 is decremented to 0 at the first hop. The router drops the packet and returns ICMP type 11, code 0."),
        step(starts[1], "Two lives", "One more life, so it gets one router further.", "Raising the TTL by one makes the next router reveal its address as the source of the ICMP error."),
        step(starts[2], "Keep adding lives", "Each note tells you who was standing at that point on the road.", "Repeat with TTL 3 and 4. Real routers may rate-limit or suppress these replies, which shows up as * in traceroute."),
        step(starts[4], "Arrival", "Five lives is enough. The destination answers \"I'm here!\" and the map is complete.", "The destination returns an echo reply, type 0, instead of Time Exceeded, so the trace ends. Windows tracert probes with ICMP; Linux traceroute defaults to UDP."),
    ], quiz={"q": "Which router replies to a packet sent with TTL 3?", "options": ["The first", "The third", "The last"], "answer": 1,
             "why": "Each hop takes one from the TTL, so it reaches 0 at the third router."})


MISSIONS = {
    "url": ("Life of a URL", "Follow one page load from DNS to goodbye.", life_of_a_url),
    "race": ("TCP handshake vs. UDP firehose", "Race 30 packets each way, then turn up the packet loss.", tcp_vs_udp),
    "scan": ("What happens during a port scan?", "Knock on 14 doors and see which ones answer.", port_scan),
    "ttl": ("TTL expiry and traceroute", "Send packets that are meant to die, and map the route.", traceroute),
}


def mission(key, seed, loss):
    title, blurb, make = MISSIONS[key]
    return {"id": key, "title": title, **make(seed, loss)}


SITES = [("google", "www.google.com", "142.250.70.36", "Chrome"), ("github", "github.com", "140.82.114.4", "VS Code"),
         ("cloudflare", "cloudflare.com", "104.16.132.229", "Chrome"), ("spotify", "audio-fa.scdn.co", "35.186.224.25", "Spotify"),
         ("discord", "gateway.discord.gg", "162.159.135.234", "Discord"), ("docker", "registry-1.docker.io", "44.208.254.194", "Docker"),
         ("youtube", "www.youtube.com", "142.250.70.46", "Chrome"), ("unknown-ip", "", "203.0.113.77", "Python")]


def playground(weather, seed):
    """30 seconds of made-up but well-formed traffic in the chosen weather."""
    line, end = Timeline(seed), 30000
    rng = line.rng
    rate = {"calm": 4, "busy": 22, "storm": 9, "surge": 14, "probe": 6}[weather]
    flows = [Flow(line, ip, host, app) for host, _, ip, app in SITES]
    quic = rng.randint(49152, 65535)
    t = 100.0
    while t < end:
        i = rng.choices(range(len(SITES)), [5, 3, 3, 4, 3, 1, 4, 1])[0]
        host, name, ip, app = SITES[i]
        f, roll = flows[i], rng.random()
        if roll < .12 and name:
            lookup(line, t, name, ip, 260, app=app)
        elif roll < .16:
            ident = rng.randbytes(4)
            line.add(t, craft.icmp(ME, "1.1.1.1", 8, rest=ident, data=b"ping" * 8), "cloudflare", "Terminal")
            line.add(t + 300, craft.icmp("1.1.1.1", ME, 0, rest=ident, data=b"ping" * 8, ttl=57, inbound=True), "cloudflare", "Terminal")
        elif host in ("youtube", "google", "discord"):
            out = rng.random() < .35
            body = bytes([0x40 | rng.getrandbits(5)]) + rng.randbytes(rng.randint(60, 1200))
            port = 50001 if host == "discord" else 443
            raw = craft.udp(ME, ip, quic, port, body) if out else craft.udp(ip, ME, port, quic, body, ttl=57, inbound=True)
            line.add(t, raw, host, app)
        elif roll < .24:
            fresh = Flow(line, ip, host, app)
            fresh.out(t, "SYN")
            fresh.back(t + 200, "SYN ACK")
            fresh.out(t + 400, "ACK")
            if name:
                fresh.out(t + 450, "PSH ACK", craft.client_hello(name, rng))
        else:
            f.back(t, "PSH ACK", craft.app_data(rng, rng.randint(80, 1390)))
            f.out(t + 120, "ACK")
        t += rng.expovariate(rate / 1000)
    if weather == "storm":
        for i in range(170):
            at = 1500 + i * 160
            lookup(line, at, f"{rng.choice(['ads', 'cdn', 'api', 'img', 'beacon'])}{i}.example.net", "198.51.100.9", 240)
    if weather == "surge":
        for i in range(780):  # large receive offload hands the OS ~60 KB frames, as real captures do
            flows[5].back(1500 + i * 34, "ACK", rng.randbytes(60000))
    if weather == "probe":
        for i in range(180):
            f = Flow(line, "192.168.1.1", "local network", "Scanner", rng.randint(1, 9000))
            f.out(1500 + i * 150, "SYN")
            f.back(1680 + i * 150, "RST ACK")
    return finish([p for p in line.packets if p["t"] < end], tail=1, me=ME)


class BadCapture(ValueError):
    pass


def replay(data, limit):
    """Parse .pcap or .pcapng bytes into a timeline."""
    if data[:4] not in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d", b"\x0a\x0d\x0d\x0a"):
        raise BadCapture("That isn't a .pcap or .pcapng file. Export one from Wireshark with File, Save as.")
    from scapy.utils import RawPcapReader

    names, found, total, skipped, damaged = Names(), [], 0, 0, False
    try:
        reader = RawPcapReader(io.BytesIO(data))
        for raw, meta in reader:
            total += 1
            if len(found) >= limit:
                continue
            if hasattr(meta, "tshigh"):
                if meta.tshigh is None:  # simple packet blocks have no timestamp
                    skipped += 1
                    continue
                ts, kind = ((meta.tshigh << 32) + meta.tslow) / (meta.tsresol or 1e6), meta.linktype
            else:
                ts, kind = meta.sec + meta.usec / (1e9 if reader.nano else 1e6), reader.linktype
            # Loopback and Linux "any" captures wrap IP in a different header, so cut to the IP packet.
            cut = {1: None, 0: 4, 108: 4, 113: 16, 276: 20, 12: 0, 14: 0, 101: 0, 228: 0, 229: 0}.get(kind, -1)
            p = None
            if cut != -1:
                raw, link = (raw, "eth") if cut is None else (raw[cut:], "ip")
                p = summarize(raw, link)
            if not p:
                skipped += 1
                continue
            names.learn(p.pop("learn", ()))
            keep = SNAP if p["proto"] == "dns" or "Hello" in p["info"] or p["svc"] == "HTTP" else 192
            p.update(ts=ts, len=meta.wirelen or len(raw), link=link, raw=raw[:keep].hex())
            found.append(p)
    except Exception as e:
        if not found:
            raise BadCapture("That capture file is damaged and couldn't be read.") from e
        damaged = True
    if not found:
        raise BadCapture("That capture has no TCP, UDP or ICMP packets to replay.")
    # The capturing machine is the address that appears most, preferring private ones over public servers.
    seen = Counter(ip for p in found for ip in (p["src"], p["dst"]))
    local = lambda ip: names.group(ip) in ("local network", "localhost")  # noqa: E731
    me = max(seen, key=lambda ip: (local(ip), seen[ip]))
    start = min(p["ts"] for p in found)
    for p in found:
        out = p["src"] == me
        # Traffic between two other machines still needs a node, so use the far end.
        p.update(t=round((p.pop("ts") - start) * 1000), dir="out" if out else "in", app="Not in capture",
                 host=names.group(p["dst"] if out or p["src"] != me and local(p["src"]) and not local(p["dst"]) else p["src"]))
    notes = []
    if total > len(found) + skipped:
        notes.append(f"Showing the first {len(found):,} of {total:,} packets")
    if skipped:
        notes.append(f"skipped {skipped:,} that aren't TCP, UDP or ICMP")
    if damaged:
        notes.append("the file ends early")
    return finish(found, me=me, notice=", ".join(notes))

"""Rolling traffic stats and the mood rules. Deterministic: the same packets always give the same answer."""
from collections import Counter, defaultdict, deque

WINDOW = 10  # seconds
DNS_STORM = 25  # different names looked up per window
PROBE_PORTS = 10  # distinct ports one source tries on one target per window
SURGE = 1_500_000  # bytes per second
CHATTY_PPS = 15


def _rate(n):
    return f"{n / 1e6:.1f} MB/s" if n >= 1e6 else f"{n / 1e3:.0f} KB/s"


def mood(s):
    """Pick one state. Most urgent first. `why` always shows the number that triggered it."""
    if s["probe"] >= PROBE_PORTS:
        return {"id": "probe", "icon": "🛡", "name": "Port probe detected", "why": f"One source tried {s['probe']} ports on one machine in {WINDOW} s"}
    if s["dnsq"] >= DNS_STORM:
        return {"id": "storm", "icon": "🌪", "name": "DNS lookup storm", "why": f"{s['dnsq']} different names looked up in {WINDOW} s"}
    if s["down"] >= SURGE or s["up"] >= SURGE:
        way = "download" if s["down"] >= s["up"] else "upload"
        return {"id": "surge", "icon": "🚀", "name": f"Heavy {way} surge", "why": f"{_rate(max(s['down'], s['up']))} {way}"}
    if s["pps"] >= CHATTY_PPS:
        return {"id": "chatty", "icon": "🕵", "name": "Chatty background telemetry", "why": f"{s['pps']:.0f} packets/s across {len(s['hosts'])} services"}
    return {"id": "zen", "icon": "🧘", "name": "Zen and quiet", "why": f"{s['pps']:.0f} packets/s"}


class Telemetry:
    """Aggregates into one-second buckets, so cost per packet stays flat at any rate."""

    def __init__(self):
        self.buckets = deque()
        self.packets = self.bytes = 0
        self.history = deque(maxlen=30)
        self.last_second = None

    def _bucket(self, second):
        if not self.buckets or self.buckets[-1]["s"] < second:
            self.buckets.append({"s": second, "n": 0, "up": 0, "down": 0, "dnsq": set(), "proto": Counter(),
                                 "hosts": Counter(), "apps": defaultdict(lambda: [0, 0]), "syn": defaultdict(set)})
        return self.buckets[-1]

    def add(self, t, p, count=1):
        b = self._bucket(int(t))
        self.packets += count
        self.bytes += p["len"]
        way = "up" if p["dir"] == "out" else "down"
        b["n"] += count
        b[way] += p["len"]
        b["proto"][p["proto"]] += count
        b["hosts"][p["host"]] += p["len"]
        b["apps"][p["app"]][way == "down"] += p["len"]
        if p.get("query"):
            b["dnsq"].add(p["query"])  # one name is often asked three ways (A, AAAA, HTTPS)
        if p["flags"] == ["SYN"]:
            b["syn"][p["src"], p["dst"]].add(p["dport"])

    def snapshot(self, t):
        second = int(t)
        while self.buckets and self.buckets[0]["s"] <= second - WINDOW:
            self.buckets.popleft()
        recent = [b for b in self.buckets if b["s"] >= second - 2] or []
        span = max(1.0, min(t - (second - 2), t - self.buckets[0]["s"])) if self.buckets else 1.0
        proto, hosts, apps, syn = Counter(), Counter(), defaultdict(lambda: [0, 0]), defaultdict(set)
        for b in self.buckets:
            proto.update(b["proto"])
            hosts.update(b["hosts"])
            for name, (up, down) in b["apps"].items():
                apps[name][0] += up
                apps[name][1] += down
            for pair, ports in b["syn"].items():
                syn[pair] |= ports
        s = {"pps": sum(b["n"] for b in recent) / span, "up": sum(b["up"] for b in recent) / span,
             "down": sum(b["down"] for b in recent) / span, "proto": dict(proto), "hosts": dict(hosts.most_common(40)),
             "dnsq": len(set().union(*(b["dnsq"] for b in self.buckets))), "probe": max(map(len, syn.values()), default=0),
             "packets": self.packets, "bytes": self.bytes}
        s["mood"] = mood(s)
        # Sparklines use finished seconds only, so the newest point never dips artificially.
        if self.last_second != second:
            self.last_second = second
            done = next((b for b in reversed(self.buckets) if b["s"] == second - 1), None)
            self.history.append({n: tuple(v) for n, v in done["apps"].items()} if done else {})
        names = set(apps).union(*self.history) if self.history else set(apps)
        rows = [{"name": n, "up": apps[n][0] if n in apps else 0, "down": apps[n][1] if n in apps else 0,
                 "spark": [list(h.get(n, (0, 0))) for h in self.history]} for n in names]
        s["apps"] = sorted(rows, key=lambda r: (-(r["up"] + r["down"]), r["name"]))[:12]
        s["pps"], s["up"], s["down"] = round(s["pps"], 1), round(s["up"]), round(s["down"])
        return s

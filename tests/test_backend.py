import asyncio
import io
import os
import random
import subprocess
import sys
import unittest

from backend import craft, explain, labs
from backend.capture import sample
from backend.names import Names, app_name, service
from backend.telemetry import Telemetry, mood
from backend.wire import dissect, summarize

RNG = random.Random(4)


def pcap(frames, ng=False, linktype=1):
    from scapy.utils import RawPcapNgWriter, RawPcapWriter
    buf = io.BytesIO()
    buf.close = lambda: None
    if ng:
        import tempfile
        path = os.path.join(tempfile.mkdtemp(), "t.pcapng")
        from scapy.all import Ether, wrpcapng
        packets = [Ether(f) for f in frames]
        for i, p in enumerate(packets):
            p.time = 1000 + i * .5
        wrpcapng(path, packets)
        with open(path, "rb") as f:
            return f.read()
    w = RawPcapWriter(buf, linktype=linktype)
    w.write_header(None)
    for i, f in enumerate(frames):
        w.write_packet(f, sec=1000 + i, usec=0)
    w.flush()
    return buf.getvalue()


class Wire(unittest.TestCase):
    def test_checksums_match_scapy(self):
        from scapy.all import IP, TCP, UDP, Ether
        for raw, layer in ((craft.tcp("10.0.0.2", "1.1.1.1", 5000, 443, "SYN"), TCP), (craft.udp("10.0.0.2", "1.1.1.1", 5, 53, b"abc"), UDP)):
            p = Ether(raw)
            want = p[IP].chksum, p[layer].chksum
            del p[IP].chksum, p[layer].chksum
            q = Ether(bytes(p))
            self.assertEqual(want, (q[IP].chksum, q[layer].chksum))

    def test_field_offsets_point_at_their_bytes(self):
        raw = craft.tcp("10.0.0.2", "1.1.1.1", 5000, 443, "PSH ACK", 7, 9, craft.client_hello("example.com", RNG))
        d = dissect(raw)
        fields = {f["id"]: f for layer in d["layers"] for f in layer["fields"]}
        at = lambda k: raw[fields[k]["off"]:fields[k]["off"] + fields[k]["len"]]  # noqa: E731
        self.assertEqual(at("sni"), b"example.com")
        self.assertEqual(at("dstip"), bytes([1, 1, 1, 1]))
        self.assertEqual(at("dport"), (443).to_bytes(2, "big"))
        self.assertEqual([f for f, on in d["flags"].items() if on], ["PSH", "ACK"])

    def test_truncated_and_random_bytes_never_crash(self):
        seeds = [craft.udp("1.1.1.1", "10.0.0.2", 53, 5000, craft.dns("a.example.com", 7, "9.9.9.9")),
                 craft.tcp("10.0.0.2", "1.1.1.1", 5000, 443, "PSH ACK", 1, 2, craft.client_hello("example.com", RNG)),
                 craft.icmp("10.0.0.1", "10.0.0.2", 11, data=b"x" * 28)]
        for raw in seeds:
            for cut in range(len(raw)):
                summarize(raw[:cut]), dissect(raw[:cut])
            for _ in range(1500):
                b = bytearray(raw)
                for _ in range(4):
                    b[RNG.randrange(14, len(b))] = RNG.randrange(256)
                for link in ("eth", "ip"):
                    summarize(bytes(b), link), dissect(bytes(b), link)

    def test_every_field_is_explained(self):
        for m in labs.MISSIONS:
            for p in labs.mission(m, 1, .1)["packets"]:
                for layer in dissect(bytes.fromhex(p["raw"]))["layers"]:
                    for f in layer["fields"]:
                        self.assertIn(f["id"], explain.FIELDS)


class Labs(unittest.TestCase):
    def test_url_order(self):
        services = [p["svc"] if p["svc"] == "DNS" or not p["flags"] == ["SYN"] else "SYN" for p in labs.mission("url", 1, 0)["packets"]]
        self.assertEqual(services[:3], ["DNS", "DNS", "SYN"])

    def test_race(self):
        clean, lossy = labs.mission("race", 1, 0), labs.mission("race", 1, .5)
        self.assertEqual((clean["race"]["tcp"]["resent"], clean["race"]["udp"]["lost"]), (0, 0))
        self.assertGreater(lossy["race"]["tcp"]["ms"], clean["race"]["tcp"]["ms"])
        self.assertEqual(lossy["race"]["udp"]["ms"], clean["race"]["udp"]["ms"])
        arrived = {p["race"]["seq"] for p in lossy["packets"] if p.get("race", {}).get("lane") == "tcp" and p.get("fate") != "lost"}
        self.assertEqual(len(arrived), 30)

    def test_scan_answer_is_the_open_port(self):
        for seed in range(20):
            m = labs.mission("scan", seed, 0)
            port = int(m["quiz"]["options"][m["quiz"]["answer"]].split()[0])
            self.assertEqual(next(r["state"] for r in m["ports"] if r["port"] == port), "open")
            self.assertIn("probe", [s["mood"]["id"] for s in m["stats"]])

    def test_ttl_decrements(self):
        out = [p for p in labs.mission("ttl", 1, 0)["packets"] if p["dir"] == "out"]
        self.assertEqual([bytes.fromhex(p["raw"])[22] for p in out[-5:]], [5, 4, 3, 2, 1])

    def test_playground_weather_drives_mood(self):
        for weather, want in (("calm", "zen"), ("busy", "chatty"), ("storm", "storm"), ("surge", "surge"), ("probe", "probe")):
            moods = [s["mood"]["id"] for s in labs.playground(weather, 1)["stats"]]
            self.assertEqual(max(set(moods), key=moods.count), want, weather)

    def test_replay(self):
        frames = [craft.udp("192.168.1.5", "1.1.1.1", 5000, 53, craft.dns("github.com", 1)),
                  craft.udp("1.1.1.1", "192.168.1.5", 53, 5000, craft.dns("github.com", 1, "9.8.7.6")),
                  craft.tcp("192.168.1.5", "9.8.7.6", 5001, 443, "SYN"), b"\xff" * 60]
        for data in (pcap(frames), pcap(frames, ng=True)):
            r = labs.replay(data, 100)
            self.assertEqual([p["host"] for p in r["packets"]], ["cloudflare", "cloudflare", "github"])
            self.assertEqual([p["dir"] for p in r["packets"]], ["out", "in", "out"])
            self.assertIn("skipped 1", r["notice"])
        self.assertEqual([p["t"] for p in labs.replay(pcap(frames), 100)["packets"]], [0, 1000, 2000])
        self.assertIn("first 2 of 4", labs.replay(pcap(frames), 2)["notice"])
        self.assertEqual(len(labs.replay(pcap([f[14:] for f in frames[:3]], linktype=101), 100)["packets"]), 3)
        for bad in (b"", b"hello world", pcap(frames)[:24], pcap(frames)[:30]):
            with self.assertRaises(labs.BadCapture):
                labs.replay(bad, 100)


class Stats(unittest.TestCase):
    def packet(self, **kw):
        return {"dir": "in", "len": 1000, "proto": "tcp", "host": "x", "app": "Chrome", "flags": [], "src": "a", "dst": "b", "dport": 1, **kw}

    def test_window_expires(self):
        t = Telemetry()
        for i in range(100):
            t.add(100 + i / 100, self.packet())
        self.assertGreater(t.snapshot(101)["down"], 50000)
        late = t.snapshot(150)
        self.assertEqual((late["pps"], late["apps"], late["packets"]), (0, late["apps"], 100))
        self.assertEqual(late["mood"]["id"], "zen")

    def test_probe_beats_surge(self):
        self.assertEqual(mood({"probe": 12, "dnsq": 90, "down": 9e9, "up": 0, "pps": 1, "hosts": {}})["id"], "probe")

    def test_sampling_keeps_the_rare_packet(self):
        flood = [self.packet(t=i) for i in range(500)] + [self.packet(t=250, proto="dns", app="Git")]
        out = sample(flood, 10)
        self.assertEqual(len(out), 10)
        self.assertIn("dns", [p["proto"] for p in out])

    def test_names(self):
        self.assertEqual(service("r4---sn-abc.googlevideo.com"), "youtube")
        self.assertEqual(service("www.bbc.co.uk"), "bbc.co.uk")
        self.assertEqual(app_name("Code.exe"), "VS Code")
        n = Names()
        n.learn([("5.6.7.8", "api.github.com")])
        self.assertEqual([n.group(i) for i in ("5.6.7.8", "192.168.0.9", "5.5.5.5", "224.0.0.251")],
                         ["github", "local network", "unknown-ip", "broadcast"])


class Http(unittest.TestCase):
    """Drives the ASGI app directly, so no extra test dependency is needed."""

    def call(self, app, path, method="GET", body=b"", host="localhost:8000", query=b"", kind="http", origin=None):
        sent, first = [], [True]

        async def receive():
            if kind == "websocket":
                return {"type": "websocket.connect"}
            if first.pop() if first else False:
                return {"type": "http.request", "body": body, "more_body": False}
            await asyncio.sleep(5)

        async def send(m):
            sent.append(m)
        headers = [(b"host", host.encode()), (b"content-type", b"application/json")] + ([(b"origin", origin.encode())] if origin else [])
        scope = {"type": kind, "method": method, "path": path, "raw_path": path.encode(), "query_string": query, "headers": headers,
                 "scheme": "http", "http_version": "1.1", "server": ("localhost", 8000), "client": ("127.0.0.1", 1), "root_path": "", "subprotocols": []}
        asyncio.run(asyncio.wait_for(app(scope, receive, send), 10))
        return sent

    def test_foreign_host_and_origin_are_refused(self):
        from backend.app import app
        self.assertEqual(self.call(app, "/api/status")[0]["status"], 200)
        self.assertEqual(self.call(app, "/api/status", host="evil.example")[0]["status"], 400)
        self.assertEqual(self.call(app, "/api/ws", kind="websocket", origin="https://evil.example")[0]["type"], "websocket.close")

    def test_validation(self):
        from backend.app import app
        self.assertEqual(self.call(app, "/api/missions/nope")[0]["status"], 404)
        self.assertEqual(self.call(app, "/api/missions/race", query=b"loss=3")[0]["status"], 422)
        self.assertEqual(self.call(app, "/api/dissect", "POST", b'{"raw":"zz"}')[0]["status"], 422)
        self.assertEqual(self.call(app, "/api/pcap", "POST", b"nope")[0]["status"], 422)

    def test_download_link_must_be_https(self):
        for url, want in (("https://example.com/PacketPulse.exe", "https://example.com/PacketPulse.exe"), ("javascript:alert(1)", None), ("", None)):
            code = f"from backend.app import status; assert status()['download'] == {want!r}"
            subprocess.run([sys.executable, "-c", code], check=True, env={**os.environ, "VERCEL": "1", "PACKETPULSE_DOWNLOAD_URL": url})

    def test_vercel_mode_has_no_capture(self):
        code = ("import sys; from api.index import app; "
                "assert 'psutil' not in sys.modules and 'scapy' not in sys.modules; "
                "assert '/api/ws' not in [getattr(r, 'path', '') for r in app.routes]")
        subprocess.run([sys.executable, "-c", code], check=True, env={**os.environ, "VERCEL": "1"})


if __name__ == "__main__":
    unittest.main()

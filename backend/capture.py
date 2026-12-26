"""Live capture. Scapy reads raw frames where the OS allows it; psutil connection polling covers everything else."""
import asyncio
import os
import socket
import threading
import time
from collections import defaultdict, deque
from itertools import count
from types import SimpleNamespace

import psutil

from .names import Names, app_name
from .telemetry import Telemetry
from .wire import summarize

BATCH = 0.1  # seconds between stream batches
MAX_PER_BATCH = 14  # packets drawn per batch; totals are always counted in full
QUEUE = 4000


def snap(raw, p):
    """Keep more bytes of the packets worth reading."""
    return raw[:640 if p["proto"] == "dns" or "Hello" in p["info"] or p["svc"] == "HTTP" else 192].hex()


def sample(packets, limit):
    """Round-robin over app, service and protocol, so one busy download can't hide a DNS lookup."""
    if len(packets) <= limit:
        return packets
    lanes = defaultdict(deque)
    for p in packets:
        lanes[p["app"], p["host"], p["proto"], p["dir"]].append(p)
    out = []
    while len(out) < limit:
        for key in list(lanes):
            out.append(lanes[key].popleft())
            if not lanes[key]:
                del lanes[key]
            if len(out) == limit:
                break
    return sorted(out, key=lambda p: p["t"])


class Hub:
    """One capture shared by all open tabs. Runs only while somebody is watching."""

    def __init__(self):
        self.clients, self.task = set(), None
        self.names = self.telemetry = None
        self.lock = threading.Lock()
        self.status = {"capture": "off", "detail": ""}

    async def join(self, ws):
        self.clients.add(ws)
        if not self.task or self.task.done():
            self.task = asyncio.create_task(self._run())
        else:
            await ws.send_json({"type": "status", **self.status})

    def leave(self, ws):
        self.clients.discard(ws)

    async def _send(self, message):
        for ws in list(self.clients):
            try:
                await asyncio.wait_for(ws.send_json(message), 2)
            except Exception:  # a closed or stalled tab must not stop the others
                self.leave(ws)

    async def _set(self, capture, detail):
        self.status = {"capture": capture, "detail": detail}
        await self._send({"type": "status", **self.status})

    async def _run(self):
        self.names = self.names or Names(read_os_cache=True)
        self.telemetry = Telemetry()
        self.queue, self.ids, self.owners = deque(maxlen=QUEUE), count(1), {}
        self.local = {a.address.split("%")[0] for addrs in psutil.net_if_addrs().values() for a in addrs
                      if a.family in (socket.AF_INET, socket.AF_INET6)}
        self.stop, self.error, self.seen = threading.Event(), None, 0
        self.stranger = threading.Event()
        self.start = time.time()
        threading.Thread(target=self._map_owners, daemon=True).start()
        choice = os.environ.get("PACKETPULSE_CAPTURE", "auto")
        try:
            why = "Connection polling was selected"
            if choice != "psutil":
                why = await self._scapy(patient=choice == "scapy")
            if self.clients and choice != "scapy":
                await self._psutil(why)
            elif self.clients:
                await self._set("failed", why)
        finally:
            self.stop.set()
            self.status = {"capture": "off", "detail": ""}

    # -- socket ownership ------------------------------------------------------------------------

    @staticmethod
    def connections():
        try:
            return psutil.net_connections("inet")
        except (psutil.AccessDenied, PermissionError):  # macOS without root: only our own processes are visible
            out = []
            for proc in psutil.process_iter():
                try:
                    out += [SimpleNamespace(**c._asdict(), pid=proc.pid) for c in proc.net_connections("inet")]
                except (psutil.Error, OSError):
                    continue
            return out

    def _map_owners(self):
        stop, names = self.stop, {}
        while not stop.is_set():
            owners = {}
            for c in self.connections():
                if c.pid and c.laddr:
                    if c.pid not in names:
                        try:
                            names[c.pid] = app_name(psutil.Process(c.pid).name())
                        except psutil.Error:
                            names[c.pid] = "Unknown app"
                    owners["udp" if c.type == socket.SOCK_DGRAM else "tcp", c.laddr.port] = names[c.pid]
            with self.lock:
                # Keep recent owners, since a socket often closes before its last packets arrive.
                self.owners = {**dict(list(self.owners.items())[-3000:]), **owners}
            # Look again soon when a packet arrives from a socket we have not seen yet.
            stop.wait(0.15)
            self.stranger.wait(0.85)
            self.stranger.clear()

    # -- scapy -----------------------------------------------------------------------------------

    def _sniff(self, stop):
        try:
            from scapy.all import IP, IPv6, conf
            self.iface = getattr(conf.iface, "description", "") or str(conf.iface)
            sock = conf.L2listen(iface=conf.iface)
        except Exception as e:
            self.error = str(e) or type(e).__name__
            return
        try:
            sock_ready = sock.select
            while not stop.is_set():
                for s in sock_ready([sock], 0.2) or []:
                    cls, raw, ts = s.recv_raw(65535)
                    if not raw:
                        continue
                    link = "eth"
                    if cls.__name__ not in ("Ether", "Dot3"):
                        pkt = cls(raw)
                        inner = pkt.getlayer(IP) or pkt.getlayer(IPv6)
                        if inner is None:
                            continue
                        raw, link = bytes(inner), "ip"
                    self.seen += 1
                    self._ingest(bytes(raw), link, float(ts or time.time()))
        except Exception as e:
            self.error = str(e) or type(e).__name__
        finally:
            sock.close()

    def _ingest(self, raw, link, ts):
        p = summarize(raw, link)
        if not p:
            return
        self.names.learn(p.pop("learn", ()))
        out = p["src"] in self.local
        remote, port = (p["dst"], p["sport"]) if out else (p["src"], p["dport"])
        kind = "udp" if p["proto"] == "dns" and not p["flags"] else p["proto"]
        p.update(dir="out" if out else "in", len=len(raw), host=self.names.group(remote),
                 app="System" if kind == "icmp" else self.owners.get((kind, port), "Unknown app"))
        if p["app"] == "Unknown app":
            p["_owner"] = kind, port
            self.stranger.set()
        with self.lock:
            self.telemetry.add(ts, p)
            p.pop("query", None)
            p.update(t=round((ts - self.start) * 1000), link=link, _raw=raw)
            self.queue.append(p)

    async def _scapy(self, patient):
        """Stream until everyone leaves (returns ""), or return why capture can't be used."""
        stop = threading.Event()
        thread = threading.Thread(target=self._sniff, args=(stop,), daemon=True)
        baseline = psutil.net_io_counters()
        thread.start()
        began, ready, tick = time.time(), False, 0
        try:
            while self.clients:
                await asyncio.sleep(BATCH)
                if self.error or not thread.is_alive():
                    return f"Packet capture isn't available: {self.error or 'it stopped'}"
                if self.seen and not ready:
                    ready = True
                    await self._set("scapy", f"Capturing packets on {self.iface}")
                if not self.seen and time.time() - began > 6 and not patient:
                    now = psutil.net_io_counters()
                    if now.packets_recv + now.packets_sent - baseline.packets_recv - baseline.packets_sent > 20:
                        return "Packet capture opened but saw no traffic on the default interface"
                tick += 1
                await self._flush(tick)
            return ""
        finally:
            stop.set()

    async def _flush(self, tick):
        with self.lock:
            batch = list(self.queue)
            self.queue.clear()
            stats = self.telemetry.snapshot(time.time()) if tick % 5 == 0 else None
        shown = sample(batch, MAX_PER_BATCH)
        for p in shown:
            p["id"] = next(self.ids)
            if "_owner" in p:
                p["app"] = self.owners.get(p.pop("_owner"), "Unknown app")
            if "_raw" in p:
                p["raw"] = snap(p.pop("_raw"), p)
        if shown or stats:
            await self._send({"type": "batch", "packets": shown, "stats": stats})

    # -- psutil ----------------------------------------------------------------------------------

    async def _psutil(self, why):
        """No packet access: show real connections, and share measured interface totals between them."""
        await self._set("psutil", why)
        known, last, tick = None, psutil.net_io_counters(), 0
        while self.clients:
            await asyncio.sleep(BATCH)
            tick += 1
            if tick % 5 == 0:
                now, io = time.time(), psutil.net_io_counters()
                conns = await asyncio.to_thread(self.connections)
                live = {(c.laddr, c.raddr): c for c in conns
                        if c.raddr and c.status in ("ESTABLISHED", "SYN_SENT") and c.raddr.ip not in ("127.0.0.1", "::1")}
                fresh = [] if known is None else [c for k, c in live.items() if k not in known]
                totals = {"out": (io.packets_sent - last.packets_sent, io.bytes_sent - last.bytes_sent),
                          "in": (io.packets_recv - last.packets_recv, io.bytes_recv - last.bytes_recv)}
                known, last = set(live), io
                with self.lock:
                    self._estimate(now, list(live.values()), fresh, totals)
            await self._flush(tick)

    def _estimate(self, now, conns, fresh, totals):
        def packet(c, way, size, info, t):
            me, them = c.laddr, c.raddr
            src, dst = (me, them) if way == "out" else (them, me)
            return {"proto": "tcp", "svc": {443: "TLS", 80: "HTTP", 22: "SSH"}.get(them.port, "TCP"), "dir": way,
                    "src": src.ip, "dst": dst.ip, "sport": src.port, "dport": dst.port, "flags": [], "len": size,
                    "host": self.names.group(them.ip), "app": self.owners.get(("tcp", me.port), "Unknown app"),
                    "info": info, "t": round((t - self.start) * 1000), "est": True}
        for c in fresh[:10]:
            self.queue.append(packet(c, "out", 0, "New connection", now))
        if not conns:
            return
        for way, (packets, size) in totals.items():
            if packets <= 0:
                continue
            # Spread the count exactly, so the totals still match the interface counters.
            for i, c in enumerate(conns):
                n = packets // len(conns) + (i < packets % len(conns))
                if n:
                    self.telemetry.add(now, packet(c, way, size * n // packets, "", now), n)
            for i in range(min(packets, 12)):
                c = conns[(int(now * 2) * 5 + i * 7) % len(conns)]
                self.queue.append(packet(c, way, size // packets, "Active connection, share of measured traffic",
                                         now + i * 0.04))

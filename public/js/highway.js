import { COLORS, bytes, store } from "./util.js";

const TAU = Math.PI * 2, MAX_NODES = 12, IDLE_MS = 40000, OTHER = "other services";
const calm = matchMedia("(prefers-reduced-motion: reduce)");

function glow(color) {
  const c = document.createElement("canvas");
  c.width = c.height = 64;
  const g = c.getContext("2d"), r = g.createRadialGradient(32, 32, 0, 32, 32, 32);
  r.addColorStop(0, color + "cc");
  r.addColorStop(0.35, color + "44");
  r.addColorStop(1, color + "00");
  g.fillStyle = r;
  g.fillRect(0, 0, 64, 64);
  return c;
}
const GLOW = Object.fromEntries(Object.entries({ ...COLORS, core: "#8fb4ff" }).map(([k, v]) => [k, glow(v)]));

const bez = (a, b, c, d, t) => { const u = 1 - t; return u * u * u * a + 3 * u * u * t * b + 3 * u * t * t * c + t * t * t * d; };
const slope = (a, b, c, d, t) => { const u = 1 - t; return 3 * (u * u * (b - a) + 2 * u * t * (c - b) + t * t * (d - c)); };

/** The packet map. Pulse positions depend only on the clock, so freezing, seeking and speed need no special cases. */
export class Highway {
  constructor(canvas, on) {
    Object.assign(this, { canvas, on, g: canvas.getContext("2d"), nodes: new Map(), pulses: [], links: [], now: 0, inset: 0, insetNow: 0, foot: 0, head: 0, me: "127.0.0.1", name: (x) => x, talk: () => null, lastTalk: 0,
      focus: null, dim: () => false, hover: null, energy: 0, hosts: {}, fixed: false, saved: store.get("map", {}), spin: 0, w: 0, h: 0 });
    this.core = this.node("me", { core: true });
    new ResizeObserver(() => this.resize()).observe(canvas);
    this.resize();
    this.pointer();
  }

  resize() {
    const dpr = Math.min(2, devicePixelRatio || 1), { clientWidth: w, clientHeight: h } = this.canvas;
    if (!w || !h) return;
    Object.assign(this, { w, h, dpr });
    this.canvas.width = w * dpr;
    this.canvas.height = h * dpr;
    const bg = (this.bg = document.createElement("canvas"));
    bg.width = w * dpr;
    bg.height = h * dpr;
    const g = bg.getContext("2d");
    g.scale(dpr, dpr);
    const cx = w * 0.16, cy = h / 2;
    for (let x = 14; x < w; x += 28) for (let y = 14; y < h; y += 28) {
      const near = Math.max(0, 1 - Math.hypot(x - cx, y - cy) / (w * 0.75));
      g.fillStyle = `rgba(150,180,235,${0.07 + near * 0.2})`;
      g.fillRect(x, y, 1.3, 1.3);
    }
    this.layout(true);
  }

  // -- nodes --

  node(name, extra = {}) {
    let n = this.nodes.get(name);
    if (!n) {
      const spot = !this.fixed && this.saved[name];
      n = { name, x: 0, y: 0, tx: 0, ty: 0, heat: 0, seen: performance.now(), mix: {}, pinned: !!spot, spot, fresh: true, ...extra };
      this.nodes.set(name, n);
      this.layout();
    }
    return n;
  }

  reset(nodes = null, chain = null) {
    this.pulses = [];
    this.nodes = new Map([["me", this.core]]);
    this.core.spot = null;
    this.focus = this.hover = null;
    this.fixed = !!nodes;
    this.links = chain ? chain.slice(1).map((b, i) => [chain[i], b]) : null;
    for (const n of nodes || []) this.node(n.name, { spot: { x: n.x, y: n.y } });
    this.layout();
  }

  clearPulses() { this.pulses = []; }

  resetMap() {
    this.saved = {};
    store.set("map", {});
    for (const n of this.nodes.values()) if (!this.fixed) { n.spot = null; n.pinned = false; }
    this.layout();
  }

  layout(jump = false) {
    if (!this.w) return;
    const w = this.w - this.insetNow, { h } = this, small = w < 520;
    const free = [...this.nodes.values()].filter((n) => !n.core && !n.spot);
    if (!this.core.spot) { this.core.tx = Math.max(56, w * 0.16); this.core.ty = h / 2; }
    free.forEach((n, i) => {
      const f = free.length === 1 ? 0.5 : i / (free.length - 1), bow = Math.sin(f * Math.PI);
      n.tx = w * ((small ? 0.6 : 0.66) + bow * 0.09 + (i % 2 ? (small ? 0.2 : 0.16) : 0));
      n.ty = 46 + this.head + f * (h - 128 - this.foot - this.head);
    });
    for (const n of this.nodes.values()) {
      if (n.spot) { n.tx = n.spot.x * w; n.ty = n.spot.y * h; }
      if (jump || n.fresh) { n.x = n.tx; n.y = n.ty; n.fresh = false; }
    }
  }

  prune() {
    const now = performance.now();
    let gone = false;
    for (const n of this.nodes.values()) {
      if (n.core || this.fixed || n === this.focus || n === this.drag?.n || now - n.seen < IDLE_MS) continue;
      if (this.pulses.some((p) => p.a === n || p.b === n)) continue;
      this.nodes.delete(n.name);
      gone = true;
    }
    if (gone) this.layout();
  }

  // -- packets --

  spawn(p, speed) {
    let a, b;
    if (p.from) [a, b] = [this.node(p.from), this.node(p.to)];
    else {
      const known = this.nodes.has(p.host) || this.nodes.size <= (this.w < 520 ? 6 : MAX_NODES), far = this.node(known ? p.host : OTHER);
      [a, b] = p.dir === "out" ? [this.core, far] : [far, this.core];
    }
    const far = a === this.core ? b : a;
    a.seen = b.seen = performance.now();
    far.mix[p.proto] = (far.mix[p.proto] || 0) + 1;
    // One bubble at a time in heavy traffic. Missions are paced, so there everyone may speak.
    let words = p.label ? null : this.talk(p);
    if (words && !this.chorus && performance.now() - this.lastTalk < 1100) words = null;
    if (words) this.lastTalk = performance.now();
    if (this.pulses.length < 420) this.pulses.push({ words, p, a, b, t0: p.t, dur: (p.dur || 950) * (p.dur ? 1 : speed), x: a.x, y: a.y, landed: false });
    a.heat = Math.min(1, a.heat + 0.25);
  }

  /** Control points for the lane from a to b. Each direction gets its own track, like a double railway. */
  lane(a, b) {
    const out = a === this.core || (a.x < b.x && b !== this.core), [l, r] = out ? [a, b] : [b, a], o = out ? -5 : 5;
    const dx = (r.x - l.x) * 0.48, flat = Math.abs(dx) < 50 ? (r.y - l.y) * 0.3 : 0;
    const c = [l.x, l.y + o, l.x + dx, l.y + o + flat, r.x - dx, r.y + o - flat, r.x, r.y + o];
    return out ? c : [c[6], c[7], c[4], c[5], c[2], c[3], c[0], c[1]];
  }

  pairs() {
    if (this.links) return this.links.map(([a, b]) => [this.node(a), this.node(b)]);
    return [...this.nodes.values()].filter((n) => !n.core).map((n) => [this.core, n]);
  }

  // -- drawing --

  frame(now, dt, frozen) {
    const { g } = this;
    if (!this.w) return;
    this.now = now;
    if (Math.abs(this.inset - this.insetNow) > 0.5) {
      this.insetNow += (this.inset - this.insetNow) * Math.min(1, dt / 90);
      this.layout();
    }
    const ease = Math.min(1, dt / 140);
    for (const n of this.nodes.values()) {
      if (n !== this.drag?.n) { n.x += (n.tx - n.x) * ease; n.y += (n.ty - n.y) * ease; }
      if (!frozen) n.heat *= Math.exp(-dt / 350);
    }
    if (!frozen) this.spin += (dt / 1000) * (calm.matches ? 0 : 0.25 + Math.min(3, this.energy / 60));

    g.setTransform(this.dpr, 0, 0, this.dpr, 0, 0);
    g.globalAlpha = 1;
    g.globalCompositeOperation = "source-over";
    g.fillStyle = "#07090e";
    g.fillRect(0, 0, this.w, this.h);
    g.drawImage(this.bg, 0, 0, this.w, this.h);
    this.drawLanes(g);
    this.drawPulses(g);
    for (const n of this.nodes.values()) n.core ? this.drawCore(g, n) : this.drawNode(g, n);
  }

  faded(n) { return this.focus && n !== this.focus && !n.core; }

  drawLanes(g) {
    const total = Math.max(1, ...Object.values(this.hosts));
    g.lineCap = "round";
    for (const [a, b] of this.pairs()) {
      const far = a.core ? b : b.core ? a : b, hot = this.hover?.node === far || this.focus === far;
      const top = Object.entries(far.mix).sort((x, y) => y[1] - x[1])[0]?.[0];
      g.strokeStyle = COLORS[top] || "#94a0b8";
      g.globalAlpha = this.faded(far) ? 0.05 : hot ? 0.75 : 0.2;
      g.lineWidth = 1.5 + 3.5 * Math.sqrt((this.hosts[far.name] || 0) / total) + (hot ? 1 : 0);
      for (const c of [this.lane(a, b), this.lane(b, a)]) {
        g.beginPath();
        g.moveTo(c[0], c[1]);
        g.bezierCurveTo(c[2], c[3], c[4], c[5], c[6], c[7]);
        g.stroke();
      }
    }
    g.globalAlpha = 1;
  }

  drawPulses(g) {
    let keep = 0;
    this.speaking = [];
    for (const u of this.pulses) {
      const f = (this.now - u.t0) / u.dur, lost = u.p.fate === "lost";
      if (f >= 1 || f < 0) {
        if (f >= 1 && !u.landed) { u.b.heat = Math.min(1, u.b.heat + 0.3); this.on.land?.(u.p); }
        continue;
      }
      this.pulses[keep++] = u;
      const c = this.lane(u.a, u.b), t = lost ? Math.min(f, 0.55) : f;
      u.x = bez(c[0], c[2], c[4], c[6], t);
      u.y = bez(c[1], c[3], c[5], c[7], t);
      const far = u.a.core ? u.b : u.a, picked = u.p.id === this.selected, hot = picked || this.hover?.pulse === u;
      const alpha = this.dim(u.p) || (this.faded(far) && !u.p.from) ? 0.06 : 1;
      const color = COLORS[u.p.proto];
      g.globalAlpha = alpha;
      if (lost && f > 0.55) { this.shatter(g, u, (f - 0.55) / 0.45, color, alpha); continue; }
      if (u.p.burst && f < 0.5) this.ring(g, u.a.x, u.a.y, 14 + f * 70, color, alpha * (1 - f * 2), 2);

      g.globalCompositeOperation = "lighter";
      if (!calm.matches && u.p.proto !== "icmp") {
        g.strokeStyle = color;
        g.lineWidth = u.p.proto === "dns" ? 1.5 : 3;
        let px = u.x, py = u.y;
        for (let i = 1; i <= 5; i++) {
          const s = Math.max(0, t - i * 0.022), x = bez(c[0], c[2], c[4], c[6], s), y = bez(c[1], c[3], c[5], c[7], s);
          g.globalAlpha = alpha * 0.42 * (1 - i / 6);
          g.beginPath(); g.moveTo(px, py); g.lineTo(x, y); g.stroke();
          px = x; py = y;
        }
        g.globalAlpha = alpha;
      }
      const s = hot ? 56 : 32;
      g.drawImage(GLOW[u.p.proto], u.x - s / 2, u.y - s / 2, s, s);
      g.globalCompositeOperation = "source-over";
      this.shape(g, u, Math.atan2(slope(c[1], c[3], c[5], c[7], t), slope(c[0], c[2], c[4], c[6], t)), color, f);
      if (hot) this.ring(g, u.x, u.y, 15, "#ffffff", 1, 1.5);
      if (u.words && alpha === 1) this.speaking.push(u);
      if (u.p.label) { g.font = "600 12px 'JetBrains Mono'"; g.textAlign = "center"; g.fillStyle = "#e8edf7"; g.fillText(u.p.label, u.x, u.y - 16); }
    }
    this.pulses.length = keep;
    // Last, so no packet covers the words.
    for (const u of this.speaking) this.speech(g, u);
    g.globalAlpha = 1;
  }

  ring(g, x, y, r, color, alpha, width) {
    g.globalAlpha = Math.max(0, alpha);
    g.strokeStyle = color;
    g.lineWidth = width;
    g.beginPath(); g.arc(x, y, r, 0, TAU); g.stroke();
  }

  speech(g, u) {
    g.font = "500 12px 'Space Grotesk'";
    const w = g.measureText(u.words).width + 16, x = Math.min(this.w - w - 4, Math.max(4, u.x - w / 2)), y = u.y - 36;
    g.globalAlpha = 0.94;
    g.fillStyle = "#e8edf7";
    g.beginPath(); g.roundRect(x, y, w, 21, 7); g.moveTo(u.x - 4, y + 20.5); g.lineTo(u.x + 4, y + 20.5); g.lineTo(u.x, y + 26); g.fill();
    g.fillStyle = "#07090e";
    g.textAlign = "left";
    g.fillText(u.words, x + 8, y + 15);
    g.globalAlpha = 1;
  }

  shatter(g, u, f, color, alpha) {
    g.strokeStyle = color;
    g.lineWidth = 2;
    g.globalAlpha = alpha * (1 - f);
    g.beginPath();
    for (let i = 0; i < 6; i++) {
      const a = (i / 6) * TAU + u.t0, r = 4 + f * 20;
      g.moveTo(u.x + Math.cos(a) * r, u.y + Math.sin(a) * r);
      g.lineTo(u.x + Math.cos(a) * (r + 5), u.y + Math.sin(a) * (r + 5));
    }
    g.stroke();
  }

  /** Every protocol has its own silhouette, so color is never the only cue. Estimates are drawn hollow. */
  shape(g, u, angle, color, f) {
    const { proto, est } = u.p;
    if (proto === "icmp") {
      const a = g.globalAlpha, wave = (f * 4) % 1;
      this.ring(g, u.x, u.y, 4, color, a, 2.5);
      this.ring(g, u.x, u.y, 5 + wave * 11, color, a * (1 - wave), 1.5);
      g.globalAlpha = a;
      return;
    }
    g.save();
    g.translate(u.x, u.y);
    g.rotate(angle);
    g.beginPath();
    if (proto === "tcp") g.roundRect(-9, -3.5, 18, 7, 3.5);
    else if (proto === "udp") { g.moveTo(9, 0); g.lineTo(-6, -5); g.lineTo(-2.5, 0); g.lineTo(-6, 5); g.closePath(); }
    else { g.moveTo(5, 0); g.lineTo(0, -4.5); g.lineTo(-5, 0); g.lineTo(0, 4.5); g.closePath(); }
    if (est) { g.fillStyle = "#07090e"; g.fill(); g.strokeStyle = color; g.lineWidth = 1.5; g.stroke(); }
    else { g.fillStyle = color; g.fill(); }
    if (proto === "tcp" && !est) { g.fillStyle = "#fff"; g.beginPath(); g.roundRect(-1, -1.5, 8, 3, 1.5); g.fill(); }
    if (proto === "dns") { g.strokeStyle = color; g.lineWidth = 1.2; g.beginPath(); g.moveTo(-3, -3); g.lineTo(-7, -8); g.moveTo(-3, 3); g.lineTo(-7, 8); g.stroke(); }
    g.restore();
  }

  drawCore(g, n) {
    const s = 170 + n.heat * 60, hum = 0.55 + n.heat * 0.45;
    g.globalCompositeOperation = "lighter";
    g.globalAlpha = hum;
    g.drawImage(GLOW.core, n.x - s / 2, n.y - s / 2, s, s);
    g.globalCompositeOperation = "source-over";
    g.globalAlpha = 1;
    g.fillStyle = "#0b101b";
    g.beginPath(); g.arc(n.x, n.y, 30, 0, TAU); g.fill();
    g.strokeStyle = "#cfdcff";
    g.lineWidth = 2;
    g.stroke();
    // Containment rings turn faster as the packet rate climbs.
    for (const [r, parts, dir, width] of [[23, 3, 1, 3], [37, 6, -0.6, 2]]) {
      g.lineWidth = width;
      g.strokeStyle = r === 23 ? "#8fb4ff" : "rgba(143,180,255,.55)";
      for (let i = 0; i < parts; i++) { const a = this.spin * dir + (i / parts) * TAU; g.beginPath(); g.arc(n.x, n.y, r, a, a + (TAU / parts) * 0.62); g.stroke(); }
    }
    g.fillStyle = "#fff";
    g.beginPath(); g.arc(n.x, n.y, 6 + n.heat * 5, 0, TAU); g.fill();
    this.text(g, n, "My machine", this.me, 54);
  }

  drawNode(g, n) {
    g.globalAlpha = this.faded(n) ? 0.25 : 1;
    const hot = this.hover?.node === n || this.focus === n, r = 13 + n.heat * 3;
    g.fillStyle = "#0b101b";
    g.strokeStyle = hot ? "#fff" : "#c3cde2";
    g.lineWidth = hot ? 3.5 : 2.5;
    g.beginPath(); g.arc(n.x, n.y, r, 0, TAU); g.fill(); g.stroke();
    g.fillStyle = "#e8edf7";
    g.font = "600 12px 'Space Grotesk'";
    g.textAlign = "center";
    g.textBaseline = "middle";
    g.fillText(this.name(n.name)[0].toUpperCase(), n.x, n.y + 1);
    g.textBaseline = "alphabetic";
    if (this.focus === n) this.ring(g, n.x, n.y, r + 6, COLORS.tcp, 1, 1.5);
    const rate = this.hosts[n.name];
    this.text(g, n, this.name(n.name), rate && !this.fixed ? `${bytes(rate / 10)}/s` : "", 32);
    g.globalAlpha = 1;
  }

  text(g, n, title, sub, dy) {
    g.textAlign = "center";
    g.fillStyle = "#e8edf7";
    g.font = "500 13px 'Space Grotesk'";
    const label = title.length > 24 ? title.slice(0, 23) + "…" : title, half = g.measureText(label).width / 2 + 6;
    const x = Math.min(this.w - half, Math.max(half, n.x));
    g.fillText(label, x, n.y + dy);
    if (!sub) return;
    g.fillStyle = "#94a0b8";
    g.font = "11px 'JetBrains Mono'";
    g.fillText(sub, x, n.y + dy + 15);
  }

  // -- pointer --

  hit(x, y) {
    let best = null, d = 17;
    for (const u of this.pulses) { const q = Math.hypot(u.x - x, u.y - y); if (q < d && !this.dim(u.p)) { d = q; best = u; } }
    if (best) return { pulse: best };
    for (const n of this.nodes.values()) if (Math.hypot(n.x - x, n.y - y) < (n.core ? 38 : 22)) return { node: n, solid: true };
    for (const [a, b] of this.pairs()) for (const c of [this.lane(a, b), this.lane(b, a)])
      for (let i = 1; i < 32; i++) if (Math.hypot(bez(c[0], c[2], c[4], c[6], i / 32) - x, bez(c[1], c[3], c[5], c[7], i / 32) - y) < 11) return { node: a.core ? b : b.core ? a : b };
    return null;
  }

  pointer() {
    const c = this.canvas, at = (e) => { const r = c.getBoundingClientRect(); return [e.clientX - r.left, e.clientY - r.top]; };
    c.addEventListener("pointerdown", (e) => {
      const [x, y] = at(e), h = this.hit(x, y);
      if (h?.pulse) return this.on.pick(h.pulse.p);
      if (h?.solid) { this.drag = { n: h.node, x, y, moved: false }; c.setPointerCapture(e.pointerId); }
      else this.on.focus(h?.node || null);
    });
    c.addEventListener("pointermove", (e) => {
      const [x, y] = at(e), d = this.drag;
      if (d) {
        d.moved ||= Math.hypot(x - d.x, y - d.y) > 5;
        if (d.moved) { d.n.x = Math.min(this.w - 20, Math.max(20, x)); d.n.y = Math.min(this.h - 36, Math.max(20, y)); }
        return;
      }
      this.hover = this.hit(x, y);
      c.style.cursor = this.hover ? (this.hover.solid ? "grab" : "pointer") : "";
      this.on.hover(this.hover, x, y);
    });
    const drop = () => {
      const d = this.drag;
      this.drag = null;
      if (!d) return;
      if (!d.moved) return this.on.focus(d.n);
      d.n.spot = { x: d.n.x / (this.w - this.insetNow), y: d.n.y / this.h };
      d.n.pinned = true;
      if (!this.fixed) { this.saved[d.n.name] = d.n.spot; store.set("map", this.saved); }
      this.layout();
      this.on.moved();
    };
    c.addEventListener("pointerup", drop);
    c.addEventListener("pointercancel", drop);
    c.addEventListener("pointerleave", () => { this.hover = null; this.on.hover(null); });
  }
}

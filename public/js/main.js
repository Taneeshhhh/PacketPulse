import { $, COLORS, PROTOS, api, bytes, clock, el, store } from "./util.js";
import { Highway } from "./highway.js";
import { Missions } from "./missions.js";
import { Xray } from "./xray.js";
import { sonar } from "./audio.js";
import { Help, rich } from "./help.js";
import { MOODS, PLAIN_PROTOS, bubble, feels, place, say } from "./plain.js";

const S = { source: null, live: false, frozen: false, speed: 1, now: 0, app: null, hidden: new Set(), missed: 0, detail: "", weather: "calm",
  queue: [], line: null, next: 0, stat: -1, maxUpload: 5e7, error: "" };

// Simple or Hacker: one switch for the whole app, also reachable from the inspector and the missions.
const mode = {
  value: store.get("mode", "eli5"), watchers: [], watch(f) { this.watchers.push(f); },
  control() {
    const button = (v, text) => el("button", { "data-mode": v, "aria-pressed": String(this.value === v), onclick: () => this.set(v) }, text);
    return el("div", { class: "seg", role: "group", "aria-label": "Explanation style" }, button("eli5", "Explain like I'm 5"), button("hacker", "Hacker mode"));
  },
  set(v) {
    this.value = v;
    document.body.dataset.mode = v;
    store.set("mode", v);
    for (const b of document.querySelectorAll("[data-mode]")) b.setAttribute("aria-pressed", String(b.dataset.mode === v));
    this.watchers.forEach((f) => f());
  },
};

const hiddenPacket = (p) => S.hidden.has(p.proto) || (S.app && p.app !== S.app);
const simple = () => mode.value === "eli5";
const map = new Highway($("#canvas"), { pick: inspect, hover: tooltip, focus: clickNode, moved: () => { $("#resetMap").hidden = false; } });
map.dim = (p) => hiddenPacket(p) || (S.spot && p.proto !== S.spot);
map.name = (n) => (simple() ? place(n) : n);
map.talk = (p) => (simple() ? bubble(p) : null);
const xray = new Xray($("#xray"), mode, () => { map.selected = null; map.inset = rest(); markRow(); });
const missions = new Missions($("#drawer"), $("#hud"), mode, { play: (d) => load(d, "mission"), seek, exit: () => home(), file: () => $("#file").click(), error: fail, closed: () => { map.inset = $("#xray").classList.contains("open") ? map.inset : rest(); } });
const help = new Help({ openDrawer, closeDrawer: () => missions.close(), source: () => S.source, simple: () => mode.set("eli5"), spotlight });

/** Map width covered by the mission panel when the inspector is closed. */
function rest() { return S.source === "mission" && innerWidth > 900 ? 384 : 0; }

// -- clock --

let before = performance.now(), slow = 0;
function tick(t) {
  const dt = Math.min(100, t - before);
  before = t;
  if (!S.frozen) {
    S.now += dt * S.speed;
    S.line ? playLine() : playLive();
  }
  map.frame(S.now, dt, S.frozen);
  if (t - slow > 120) { slow = t; panels(); }
  requestAnimationFrame(tick);
}

function emit(p) {
  if (hiddenPacket(p)) return;
  map.spawn(p, S.speed);
  meet(p);
  if (S.line) help.saw({ packet: p });
  sonar.ping(p);
  log.push(p);
}

function playLive() {
  // Trail the newest packet slightly, so a 100 ms batch plays out smoothly instead of in clumps.
  const newest = S.queue.at(-1);
  if (newest && Math.abs(newest.t - 150 - S.now) > 700) S.now = newest.t - 150;
  let i = 0;
  while (i < S.queue.length && S.queue[i].t <= S.now) emit(S.queue[i++]);
  if (i) S.queue.splice(0, i);
}

function playLine() {
  const { packets, stats, duration } = S.line;
  while (S.next < packets.length && packets[S.next].t <= S.now) emit(packets[S.next++]);
  let i = S.stat;
  while (i + 1 < stats.length && stats[i + 1].t <= S.now) i++;
  if (i !== S.stat) { S.stat = i; showStats(stats[i]); }
  if (S.now >= duration) {
    if (S.source === "play") return play(S.weather, true);
    S.now = duration;
    freeze(true);
  }
}

function seek(t) {
  if (!S.line) return;
  S.now = t;
  S.next = S.line.packets.findIndex((p) => p.t >= t);
  if (S.next < 0) S.next = S.line.packets.length;
  S.stat = S.line.stats.findLastIndex((s) => s.t <= t);
  if (S.stat >= 0) showStats(S.line.stats[S.stat]);
  map.clearPulses();
  stories = [];
  S.line.packets.slice(Math.max(0, S.next - 60), S.next).filter((p) => !hiddenPacket(p)).forEach(tell);
  log = S.line.packets.slice(Math.max(0, S.next - 60), S.next).filter((p) => !hiddenPacket(p));
  dirty = true;
  if (S.frozen && t < S.line.duration) freeze(false);
}

function freeze(on) {
  S.frozen = on;
  if (!on) {
    if (S.line && S.now >= S.line.duration) return seek(0);
    if (S.missed) toast(`Skipped ${S.missed.toLocaleString()} packets while frozen`);
    S.missed = 0;
  }
  const b = $("#freeze");
  b.setAttribute("aria-pressed", String(on));
  $("#freezeText").textContent = on ? "Resume" : "Freeze stream";
}

// -- sources --

function begin(source) {
  // Changing the weather is part of some experiments, so only a new source ends them.
  if (S.source !== source) help.stop();
  S.source = source;
  S.token = (S.token || 0) + 1;
  Object.assign(S, { line: null, queue: [], next: 0, stat: -1, now: 0, missed: 0, app: null, speed: 1, error: "" });
  freeze(false);
  xray.close();
  missions.stop();
  missions.close();
  map.reset();
  setFocus(null);
  $("#try").style.bottom = source === "live" ? "12px" : "72px";
  met = new Map();
  stories = [];
  map.chorus = source === "mission";
  log = [];
  dirty = true;
  showStats(null);
  for (const b of $("#source").children) b.setAttribute("aria-pressed", String(b.dataset.source === source));
  $("#weather").hidden = source !== "play";
  $("#player").hidden = source === "live";
  $("#resetMap").hidden = source === "mission" || !Object.keys(map.saved).length;
  $("#speed").hidden = source === "play";
  setSpeed(1);
  map.me = "127.0.0.1";
  map.inset = rest();
  map.head = source === "play" ? 34 : 0;
  map.foot = source === "live" ? 0 : 52;
  source === "live" ? connect() : disconnect();
}

function load(line, source) {
  begin(source);
  S.line = line;
  noteUntil = 0;
  map.me = line.me || "127.0.0.1";
  if (line.nodes) map.reset(line.nodes, line.chain);
  if (source === "mission") missions.begin(line);
}

async function play(weather, again = false) {
  S.weather = weather;
  if (!again) begin("play");
  const token = S.token;
  for (const b of $("#weather").children) b.setAttribute("aria-pressed", String(b.dataset.w === weather));
  if (again) S.line = null;
  try {
    const line = await api(`playground?weather=${weather}&seed=${1 + Math.floor(Math.random() * 1e6)}`);
    if (token !== S.token || weather !== S.weather) return;
    Object.assign(S, { line, now: 0, next: 0, stat: -1 });
    map.me = line.me;
    map.clearPulses();
  } catch (e) { if (token === S.token) fail(e.message); }
}

async function openFile(file) {
  if (!file) return;
  if (file.size > S.maxUpload) return fail(`${file.name} is too big. The limit here is ${Math.floor(S.maxUpload / 1e6)} MB.`);
  missions.close();
  toast(`Reading ${file.name}`);
  try {
    const line = await api("pcap", { method: "POST", body: file });
    load(line, "pcap");
    S.detail = `Replaying ${file.name}${line.notice ? `. ${line.notice}` : ""}`;
  } catch (e) { fail(e.message); }
}

const home = () => (S.live ? begin("live") : play(S.weather));

let ws, retry = 0, timer;
function connect() {
  disconnect();
  S.detail = "Starting capture";
  const socket = (ws = new WebSocket(`${location.protocol === "https:" ? "wss" : "ws"}://${location.host}/api/ws`));
  socket.onmessage = (e) => {
    const m = JSON.parse(e.data);
    retry = 0;
    if (m.type === "status") {
      S.estimated = m.capture === "psutil";
      if (S.estimated) help.limited();
      S.detail = S.estimated ? `Showing connections only, sizes are estimates. ${m.detail}` : m.detail || "Starting capture";
      return;
    }
    if (S.frozen) { S.missed += m.packets.length; return; }
    S.queue.push(...m.packets);
    // Checked on arrival, because drawing stops while they are in another tab.
    for (const p of m.packets) help.saw({ packet: p });
    if (S.queue.length > 1500) S.queue.splice(0, S.queue.length - 300);
    if (m.stats) showStats(m.stats);
  };
  socket.onclose = () => {
    if (ws !== socket) return;
    const wait = Math.min(10, 2 ** retry++);
    S.detail = "Lost the connection to PacketPulse. Reconnecting";
    timer = setTimeout(connect, wait * 1000);
  };
}
function disconnect() { clearTimeout(timer); const old = ws; ws = null; old?.close(); }

// -- panels --

let log = [], dirty = false, stats = null, statsDirty = false, over = false, note = "", noteUntil = 0;
const toast = (text) => { note = text; noteUntil = performance.now() + 5000; };
function fail(message) { toast(message); noteUntil += 4000; }
function showStats(s) { stats = s; statsDirty = true; if (s) help.saw({ stats: s }); }

// What we have seen of each service, for the "who is this" card.
let met = new Map();
function meet(p) {
  tell(p);
  if (!met.has(p.host)) met.set(p.host, { apps: new Set(), svcs: new Set(), ips: new Set() });
  const m = met.get(p.host);
  m.apps.add(p.app);
  m.svcs.add(p.svc);
  if (m.ips.size < 500) m.ips.add(p.dir === "out" ? p.dst : p.src);
}

// Packets that belong together become one line, which stays put while it is still going on.
let stories = [];
function tell(p) {
  const { key, text } = say(p), old = stories.find((s) => s.key === key && p.t - s.last < 6000);
  if (old) { old.last = p.t; old.p = p; return; }
  stories.unshift({ key, text, p, t: p.t, last: p.t });
  if (stories.length > 40) stories.length = 40;
}

function panels() {
  // Keep the floating controls clear of whichever side panel is open.
  const cover = map.inset;
  if (panels.cover !== cover) {
    panels.cover = cover;
    $("#chips").style.maxWidth = `calc(100% - ${cover + 24}px)`;
    Object.assign($("#player").style, { left: `calc(50% - ${cover / 2}px)`, maxWidth: `calc(100% - ${cover + 24}px)` });
  }
  if (log.length > 60) log = log.slice(-60);
  const lastId = log.at(-1);
  if ((dirty || lastId !== panels.last || (simple() && !S.frozen)) && (!over || dirty)) { panels.last = lastId; dirty = false; simple() ? drawStories() : drawLog(); }
  if (statsDirty) { statsDirty = false; drawStats(); }
  missions.update(S.now);
  map.prune();
  const now = performance.now();
  const base = S.source === "live" ? S.detail : S.source === "play" ? "Simulated traffic" : S.source === "mission" ? "Simulated mission" : S.detail;
  const text = now < noteUntil ? note : S.frozen && S.source === "live" ? `Frozen. ${S.missed.toLocaleString()} packets have gone by. Click any packet to take it apart.` : base;
  if ($("#status").textContent !== text) $("#status").textContent = $("#status").title = text;
  if (S.line) {
    if (document.activeElement !== $("#seek") || !$("#seek").matches(":active")) $("#seek").value = (S.now / S.line.duration) * 1000;
    $("#clock").textContent = `${clock(S.now)} / ${clock(S.line.duration)}`;
  }
}

function drawLog() {
  $("#log").replaceChildren(...(log.length ? log.slice().reverse().map((p) => {
    const row = el("button", { class: `row p-${p.proto}`, "aria-current": String(p.id === map.selected), onclick: () => inspect(p) },
      el("span", { class: "text-dim" }, clock(p.t)), el("span", { class: "flex items-center gap-1.5" }, el("i", { class: "dot" }), p.svc),
      el("span", { class: "wide" }, p.app), el("span", { class: "wide" }, `${p.dir === "out" ? "to" : "from"} ${p.from ? p[p.dir === "out" ? "to" : "from"] : p.host}`),
      el("span", { class: "text-dim" }, p.info + (p.fate ? ", lost on the way" : "")), el("span", { class: "wide text-right" }, p.est ? (p.len ? `~${p.len}` : "") : String(p.len)));
    row._id = p.id;
    return row;
  }) : [el("p", { class: "px-4 py-3 text-dim" }, S.app || S.hidden.size ? "No packets match your filters yet." : "Packets will appear here as they arrive.")]));
}
function markRow() { for (const r of $("#log").children) if (r._id) r.setAttribute("aria-current", String(r._id === map.selected)); }

function drawStories() {
  const box = $("#log"), shown = stories.filter((s) => !hiddenPacket(s.p));
  if (!shown.length) { box.replaceChildren(el("p", { class: "px-4 py-3 text-dim" }, S.app || S.hidden.size ? "Nothing matches your filters yet." : "Waiting for something to happen.")); return; }
  // Reuse rows, so lines don't flicker or lose keyboard focus while they update.
  const old = new Map([...box.children].filter((r) => r._story).map((r) => [r._story, r]));
  const rows = shown.map((s) => {
    let r = old.get(s);
    if (!r) { r = el("button", { onclick: () => inspect(s.p) }, el("i", { class: "dot" }), el("span", { class: "text-dim" }, s.text)); r._story = s; }
    const active = S.now - s.last < 1500, c = `story p-${s.p.proto}${active ? " now" : ""}`;
    if (r.className !== c) r.className = c;
    r._id = s.p.id;
    r.setAttribute("aria-current", String(s.p.id === map.selected));
    return r;
  });
  if (rows.length !== box.children.length || rows.some((r, i) => box.children[i] !== r)) box.replaceChildren(...rows);
}

const BADGES = { Chrome: ["C", "#f5b942"], Edge: ["E", "#35b8e0"], Firefox: ["F", "#ff7a3d"], Brave: ["B", "#ff6a3d"], Spotify: ["♫", "#1ed760"], "VS Code": ["⌨", "#3b9cff"], Discord: ["D", "#7c86ff"],
  Docker: ["🐳", "#2496ed"], Python: ["🐍", "#ffd43b"], "Node.js": ["⬢", "#6cc24a"], Terminal: [">_", "#b8c4dc"], Claude: ["✳", "#e08a63"], WhatsApp: ["W", "#25d366"], Steam: ["♨", "#66a3d2"], Slack: ["#", "#e0457b"],
  "Windows services": ["⚙", "#8fa3c8"], System: ["⚙", "#8fa3c8"], Scanner: ["🔦", "#ff2a85"], Game: ["🎮", "#00ff88"], "Not in capture": ["?", "#94a0b8"], "Unknown app": ["?", "#94a0b8"] };
const badge = (name) => BADGES[name] || [name[0].toUpperCase(), `hsl(${[...name].reduce((h, c) => (h * 31 + c.charCodeAt(0)) % 360, 7)} 70% 65%)`];

function spark(points) {
  const c = el("canvas", { width: 124, height: 40, style: "width:50px;height:20px", "aria-hidden": "true" }), g = c.getContext("2d");
  const top = Math.max(1, ...points.flat()), n = 30;
  // Download rises above the midline and upload hangs below it.
  points.forEach(([up, down], i) => {
    const x = (n - points.length + i) * (124 / n);
    g.fillStyle = "#a9b8d6"; g.fillRect(x, 20 - (down / top) * 19, 3, (down / top) * 19);
    g.fillStyle = "#5b6a88"; g.fillRect(x, 21, 3, (up / top) * 19);
  });
  return c;
}

function drawStats() {
  const s = stats || { proto: {}, hosts: {}, apps: [], pps: 0, up: 0, down: 0, packets: 0, mood: { id: "zen", icon: "🧘", name: "Listening", why: "Waiting for packets" } };
  const box = $("#mood");
  if (box.dataset.id !== s.mood.id || $("h2", box).textContent !== s.mood.name) { box.dataset.id = s.mood.id; $(".mood-icon", box).textContent = s.mood.icon; $("h2", box).textContent = s.mood.name; }
  $("#why-mood").textContent = s.mood.why;
  const normal = stats ? MOODS[s.mood.id] : "";
  if (drawStats.normal !== normal) { drawStats.normal = normal; $("#normal").replaceChildren(...rich(normal)); }
  $("#feels").textContent = stats ? feels(s.down) : "";
  $("#down").textContent = `${bytes(s.down)}/s`;
  $("#up").textContent = `${bytes(s.up)}/s`;
  $("#totals").textContent = `${s.packets.toLocaleString()} packets, ${Math.round(s.pps).toLocaleString()} per second`;
  map.hosts = s.hosts;
  map.energy = s.pps;
  const total = Object.values(s.proto).reduce((a, b) => a + b, 0) || 1;
  $("#mix").replaceChildren(...Object.keys(PROTOS).filter((k) => s.proto[k]).map((k) => el("i", { style: `background:${COLORS[k]};flex:${Math.max(0.01, s.proto[k] / total)}` })));

  const focused = document.activeElement?.dataset?.app, most = Math.max(1, ...s.apps.map((a) => a.up + a.down));
  const rows = s.apps.filter((a) => a.up + a.down > 0 || a.name === S.app);
  if (S.app && !rows.some((a) => a.name === S.app)) rows.push({ name: S.app, up: 0, down: 0, spark: [] });
  $("#apps").replaceChildren(...(rows.length ? rows.map((a) => {
    const [icon, color] = badge(a.name);
    return el("button", { class: "app", "data-app": a.name, "aria-pressed": String(S.app === a.name), title: `${a.name}: ${bytes(a.down)} down, ${bytes(a.up)} up. Click to show only this app.` },
      el("span", { class: "badge", style: `--b:${color}`, "aria-hidden": "true" }, icon), el("span", { class: "truncate" }, a.name), spark(a.spark),
      el("span", { class: "text-right text-xs tabular-nums text-dim" }, `${S.source === "live" && S.estimated ? "~" : ""}${bytes(a.up + a.down)}`),
      el("span", { class: "bar" }, el("i", { style: `width:${((a.up + a.down) / most) * 100}%` })));
  }) : [el("p", { class: "px-1 text-dim" }, "No apps are talking right now.")]));
  if (focused) $(`#apps [data-app="${CSS.escape(focused)}"]`)?.focus();
  $("#clearApp").hidden = !S.app;
}

function isolate(name) {
  S.app = S.app === name ? null : name;
  log = log.filter((p) => !hiddenPacket(p));
  dirty = statsDirty = true;
}

function clickNode(node) {
  if (!node) return setFocus(null);
  if (!node.core) setFocus(node);
  if (!node.core && !map.focus) return missions.close();
  help.who(node.name, met.get(node.name));
  if (!node.core) help.saw({ who: place(node.name) });
}

function openDrawer() {
  xray.close();
  $("#drawer").classList.add("open");
  map.inset = innerWidth > 1100 ? 480 : 0;
}

/** Dim everything except one kind of packet for a moment. */
function spotlight(proto, name) {
  clearTimeout(spotlight.timer);
  S.spot = proto;
  $("#map").scrollIntoView({ block: "nearest" });
  toast(`Showing only ${name} for a few seconds`);
  spotlight.timer = setTimeout(() => { S.spot = null; }, 6000);
}

function setFocus(node) {
  map.focus = !node || map.focus === node ? null : node;
  $("#unfocus").hidden = !map.focus;
  if (map.focus) $("#unfocus").textContent = `Focused on ${map.name(map.focus.name)}. Show everything`;
}

function inspect(p) {
  missions.close();
  map.selected = p.id;
  if (S.frozen) help.saw({ opened: true });
  map.inset = innerWidth > 1100 ? 480 : 0;
  $("#tip").hidden = true;
  xray.open(p);
  markRow();
}

function tooltip(h, x, y) {
  const tip = $("#tip");
  tip.hidden = !h;
  if (!h) return;
  if (h.pulse) { const { p } = h.pulse; simple() ? tip.replaceChildren(say(p).text, el("br"), el("span", { class: "text-dim" }, "Click to look inside")) : tip.replaceChildren(el("strong", {}, p.svc), ` ${p.info}`, el("br"), el("span", { class: "text-dim" }, `${p.app}, ${p.host}`)); }
  else tip.replaceChildren(el("strong", {}, h.node.core ? "My machine" : map.name(h.node.name)), el("br"), el("span", { class: "text-dim" }, h.node.core ? "Click to learn more, drag to move" : h.node === map.focus ? "Click to release" : "Click to see who this is, drag to move"));
  tip.style.transform = `translate(${Math.min(x + 14, map.w - tip.offsetWidth - 8)}px, ${Math.min(y + 14, map.h - tip.offsetHeight - 8)}px)`;
}

// -- controls --

function toggleProto(k) {
  S.hidden.has(k) ? S.hidden.delete(k) : S.hidden.add(k);
  log = log.filter((p) => !hiddenPacket(p));
  dirty = true;
  drawProtos();
}
function drawProtos() {
  $("#protos").replaceChildren(...Object.entries(PROTOS).map(([k, name]) => {
    const props = { "aria-pressed": String(!S.hidden.has(k)), "data-proto": k, onclick: () => { toggleProto(k); $(`#protos [data-proto=${k}]`).focus(); } };
    if (!simple()) return el("button", { class: `btn py-0.5! px-2! text-xs p-${k}`, ...props }, el("i", { class: "dot" }), name);
    // The same drawing code as the map, so the key can never drift from the real shapes.
    const icon = el("canvas", { width: 60, height: 48, style: "width:30px;height:24px", "aria-hidden": "true" }), g = icon.getContext("2d");
    g.scale(2, 2);
    map.shape(g, { x: 15, y: 12, p: { proto: k } }, 0, COLORS[k], 0.13);
    return el("button", { class: "shape", ...props }, icon, el("span", {}, el("strong", { class: "block font-medium leading-tight" }, PLAIN_PROTOS[k][0]), el("span", { class: "block text-xs text-dim" }, PLAIN_PROTOS[k][1])));
  }));
}
mode.watch(() => { drawProtos(); dirty = true; if (!simple()) for (const u of map.pulses) u.words = null; });
$("#view").addEventListener("click", (e) => { if (e.target.dataset.mode) mode.set(e.target.dataset.mode); });
$("#help").addEventListener("click", () => help.open());
$("#source").addEventListener("click", (e) => { const s = e.target.dataset.source; if (s) s === "live" ? begin("live") : play(S.weather); });
$("#weather").addEventListener("click", (e) => { if (e.target.dataset.w) play(e.target.dataset.w); });
$("#speed").addEventListener("click", (e) => { if (e.target.dataset.s) setSpeed(+e.target.dataset.s); });
function setSpeed(v) { S.speed = v; for (const b of $("#speed").children) b.setAttribute("aria-pressed", String(+b.dataset.s === v)); }
$("#freeze").addEventListener("click", () => freeze(!S.frozen));
$("#missions").addEventListener("click", () => { xray.close(); missions.open(); });
$("#audio").addEventListener("click", (e) => { const on = sonar.toggle(); e.currentTarget.setAttribute("aria-pressed", String(on)); e.currentTarget.textContent = on ? "Sonar on" : "Sonar off"; });
$("#restart").addEventListener("click", () => seek(0));
$("#seek").addEventListener("input", (e) => seek((e.target.value / 1000) * S.line.duration));
$("#apps").addEventListener("pointerdown", (e) => { const a = e.target.closest("[data-app]"); if (a && e.button === 0) { e.preventDefault(); isolate(a.dataset.app); } });
$("#apps").addEventListener("keydown", (e) => { if (e.key === "Enter") { const a = e.target.closest("[data-app]"); if (a) isolate(a.dataset.app); } });
$("#clearApp").addEventListener("click", () => isolate(S.app));
$("#unfocus").addEventListener("click", () => setFocus(null));
$("#resetMap").addEventListener("click", () => { map.resetMap(); $("#resetMap").hidden = true; });
$("#log").addEventListener("pointerenter", () => { over = true; });
$("#log").addEventListener("pointerleave", () => { over = false; panels.last = undefined; });
$("#file").addEventListener("change", (e) => { openFile(e.target.files[0]); e.target.value = ""; });

// After a mouse click, hand Space back to freeze instead of pressing the same button again.
document.addEventListener("click", (e) => { if (e.detail) e.target.closest("button")?.blur(); });
document.addEventListener("keydown", (e) => {
  if (e.key === "Escape") { if (help.hideWord()) return; if (help.endTour) return help.endTour(); missions.close(); xray.close(); }
  if (e.code === "Space" && !e.repeat && !e.target.closest?.("button, input, select, textarea")) { e.preventDefault(); freeze(!S.frozen); }
});
let depth = 0;
const files = (e) => e.dataTransfer?.types.includes("Files");
addEventListener("dragenter", (e) => { if (files(e)) { depth++; $("#drop").hidden = false; } });
addEventListener("dragleave", (e) => { if (files(e) && --depth <= 0) { depth = 0; $("#drop").hidden = true; } });
addEventListener("dragover", (e) => { if (files(e)) e.preventDefault(); });
addEventListener("drop", (e) => { if (!files(e)) return; e.preventDefault(); depth = 0; $("#drop").hidden = true; openFile(e.dataTransfer.files[0]); });

// -- start --

setSpeed(1);
mode.set(mode.value);
requestAnimationFrame(tick);
try {
  const s = await api("status");
  Object.assign(S, { live: s.live, maxUpload: s.maxUpload });
  $("#own").hidden = !s.download;
  $("#own").addEventListener("click", () => help.own(s.download));
} catch (e) { fail(e.message); }
$("#source").children[0].hidden = !S.live;
home();
help.offer();

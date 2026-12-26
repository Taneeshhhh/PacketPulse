import { $, api, el, store } from "./util.js";
import { rich } from "./help.js";

/** The mission drawer, plus the panel that walks through the mission being played. */
export class Missions {
  constructor(drawer, hud, mode, on) {
    Object.assign(this, { drawer, hud, mode, on, data: null, step: -1, list: null });
    mode.watch(() => this.data && this.renderStep(true));
  }

  close() {
    if (!this.drawer.classList.contains("open")) return;
    if (this.drawer.contains(document.activeElement)) document.activeElement.blur();
    this.drawer.classList.remove("open");
    this.on.closed();
  }

  async open() {
    this.drawer.classList.add("open");
    const done = store.get("done", {}), body = el("div", { class: "min-h-0 flex-1 overflow-y-auto p-4" });
    this.drawer.replaceChildren(el("div", { class: "flex items-center justify-between border-b border-line px-4 py-3" },
      el("h2", { class: "text-lg font-semibold" }, "Missions"), el("button", { class: "btn", onclick: () => this.close() }, "Close")), body);
    try { this.list ||= await api("missions"); } catch (e) { body.append(el("p", {}, e.message)); return; }
    const card = (title, blurb, status, onclick) => el("button", { class: "glass mb-2.5 block w-full p-4 text-left transition-colors hover:border-tcp", onclick },
      el("span", { class: "flex items-baseline justify-between gap-3" }, el("strong", { class: "text-base font-semibold" }, title), status && el("span", { class: "text-xs text-udp whitespace-nowrap" }, status)),
      el("span", { class: "mt-1 block text-dim" }, blurb));
    body.append(...this.list.map((m) => card(m.title, m.blurb, done[m.id] && "Completed", () => { this.close(); this.start(m.id); })),
      card("Custom PCAP time machine", "Replay a .pcap or .pcapng file at 0.5x, 1x or 5x. Click to choose one, or drop it anywhere.", null, () => this.on.file()));
    body.querySelector("button")?.focus();
  }

  async start(id, loss = 0.1) {
    this.id = id;
    const seed = id === "scan" ? 1 + Math.floor(Math.random() * 99999) : 1, token = (this.token = (this.token || 0) + 1);
    try {
      const data = await api(`missions/${id}?seed=${seed}&loss=${loss}`);
      if (token === this.token) this.on.play(data);
    } catch (e) { this.on.error(e.message); }
  }

  stop() { this.token = (this.token || 0) + 1; this.data = null; this.hud.hidden = true; }

  /** Called when the timeline is loaded, so the panel and the map always describe the same run. */
  begin(data) {
    this.data = data;
    this.step = -1;
    this.answered = null;
    this.hud.hidden = false;
    this.hud.replaceChildren(
      el("div", { class: "flex items-start justify-between gap-3" }, el("h2", { class: "font-semibold" }, data.title), el("button", { class: "text-dim hover:text-ink underline underline-offset-2", onclick: () => this.on.exit() }, "Exit")),
      el("div", { class: "my-3" }, this.mode.control()),
      el("div", { id: "stepBox", "aria-live": "polite" }), el("div", { id: "extra", class: "mt-3" }), el("div", { id: "quiz" }));
    if (data.race) this.race(data.race);
    if (data.ports) $("#extra", this.hud).append(el("div", { class: "grid grid-cols-5 gap-1" }, data.ports.map((p) =>
      el("div", { class: "port", "data-port": p.port, title: p.name }, String(p.port), el("br"), el("span", {}, "\u2013")))));
  }

  race(r) {
    const lane = (name, key) => el("div", { class: `p-${key} mb-2` }, el("p", { class: "mb-1 flex justify-between text-xs" }, name, el("span", { class: "text-dim tabular-nums", id: `n-${key}` })),
      el("div", { class: "flex gap-0.5", id: `c-${key}` }, Array.from({ length: r.n }, () => el("i", { class: "cell" }))));
    const out = el("output", { class: "tabular-nums" }, `${Math.round(r.loss * 100)}%`);
    const slide = el("input", { type: "range", min: 0, max: 50, step: 5, value: Math.round(r.loss * 100), class: "w-full", id: "loss",
      oninput: () => { out.textContent = `${slide.value}%`; }, onchange: () => this.start("race", slide.value / 100) });
    $("#extra", this.hud).append(lane("TCP, delivered in full", "tcp"), lane("UDP, sent once", "udp"),
      el("label", { class: "mt-3 block" }, el("span", { class: "flex justify-between text-xs" }, "Packet loss", out), slide));
  }

  /** Redraw everything from the clock. Works the same forwards, backwards and after a seek. */
  update(now) {
    const d = this.data;
    if (!d) return;
    const step = d.steps.findLastIndex((s) => s.t <= now);
    if (step !== this.step) { this.step = step; this.renderStep(); }
    if (d.race) {
      const state = { tcp: [], udp: [] };
      for (const p of d.packets) {
        if (p.t > now) break;
        const r = p.race;
        if (!r || now < p.t + p.dur * (p.fate ? 0.55 : 1)) continue;
        if (state[r.lane][r.seq] !== "got" && state[r.lane][r.seq] !== "got again") state[r.lane][r.seq] = p.fate ? "lost" : r.again ? "got again" : "got";
      }
      for (const k of ["tcp", "udp"]) {
        const cells = $(`#c-${k}`, this.hud).children, start = k === "tcp" ? 300 : 3000, ended = now - start >= d.race[k].ms;
        for (let i = 0; i < cells.length; i++) { const c = `cell ${state[k][i] || ""}`; if (cells[i].className !== c) cells[i].className = c; }
        const got = state[k].filter((s) => s?.startsWith("got")).length, text = `${got} of ${d.race.n}${ended ? `, ${(d.race[k].ms / 1000).toFixed(1)} s${k === "tcp" ? `, ${d.race.tcp.resent} resent` : `, ${d.race.udp.lost} lost`}` : ""}`;
        const label = $(`#n-${k}`, this.hud);
        if (label.textContent !== text) label.textContent = text;
      }
    }
    if (d.ports) for (const p of d.ports) {
      const box = $(`[data-port="${p.port}"]`, this.hud), s = now >= p.t ? p.state : "";
      if (box.dataset.s !== s) { box.dataset.s = s; box.lastChild.textContent = s || "\u2013"; }
    }
  }

  renderStep() {
    const { steps, quiz } = this.data, i = Math.max(0, this.step), s = steps[i], last = i === steps.length - 1;
    $("#stepBox", this.hud).replaceChildren(
      el("p", { class: "text-xs text-dim" }, `Step ${i + 1} of ${steps.length}`),
      el("h3", { class: "text-base font-semibold" }, s.title),
      el("p", { class: "mt-1 leading-relaxed" }, ...rich(s[this.mode.value])),
      el("div", { class: "mt-3 flex gap-2" },
        el("button", { class: "btn", disabled: i === 0, onclick: () => this.on.seek(steps[i - 1].t) }, "Previous step"),
        !last && el("button", { class: "btn btn-go", onclick: () => this.on.seek(steps[i + 1].t) }, "Next step")));
    $("#quiz", this.hud).replaceChildren(...(last ? [this.quiz(quiz)] : []));
  }

  quiz(q) {
    const a = this.answered;
    return el("div", { class: "mt-4 border-t border-line pt-3" }, el("h3", { class: "mb-2 font-semibold" }, q.q),
      q.options.map((o, i) => el("button", { class: `btn mb-1.5 w-full whitespace-normal! text-left ${a === i ? (i === q.answer ? "border-udp!" : "border-icmp!") : ""}`, onclick: () => {
        this.answered = i;
        if (i === q.answer) store.set("done", { ...store.get("done", {}), [this.id]: true });
        $("#quiz", this.hud).replaceChildren(this.quiz(q));
      } }, o)),
      a != null && el("p", { class: "mt-1 leading-relaxed", role: "status" }, a === q.answer ? `Correct. ${q.why} Mission complete.` : "Not that one. Have another look."));
  }
}

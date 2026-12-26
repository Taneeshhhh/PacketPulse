import { $, api, bytes, el } from "./util.js";
import { npcap, rich } from "./help.js";
import { LAYERS, say } from "./plain.js";

const OPEN = "A packet is a letter inside several envelopes. Open one below, then point at a line to see what it does.";
const HINT = "Point at a field, a flag or a byte to see what it does.";

/** The packet inspector. `mode` is shared with the mission panel. */
export class Xray {
  constructor(root, mode, onClose) {
    Object.assign(this, { root, mode, onClose, data: null, packet: null, active: null, token: 0 });
    // Simple and Hacker show different things, so rebuild instead of patching.
    mode.watch(() => this.packet && this.open(this.packet));
  }

  close() {
    if (!this.root.classList.contains("open")) return;
    this.root.classList.remove("open");
    this.packet = null;
    // Focus left inside a hidden panel would swallow the Space shortcut.
    if (this.root.contains(document.activeElement)) document.activeElement.blur();
    this.token++;
    this.onClose();
  }

  async open(p) {
    this.packet = p;
    this.active = null;
    this.data = null;
    const simple = this.mode.value === "eli5", token = ++this.token, body = el("div", { class: "min-h-0 flex-1 overflow-y-auto px-4 pb-6" });
    const end = (ip, port) => el("span", { class: "break-all" }, port ? (ip.includes(":") ? `[${ip}]:${port}` : `${ip}:${port}`) : ip);
    this.root.replaceChildren(
      el("div", { class: "border-b border-line px-4 pt-3 pb-3" },
        el("div", { class: "flex items-start gap-3" },
          el("div", { class: "min-w-0 flex-1" },
            el("h2", { class: "flex items-center gap-2 text-lg font-semibold" }, el("i", { class: `dot p-${p.proto}` }), `${p.svc} packet`),
            el("p", { class: simple ? "break-words leading-snug" : "text-dim break-words" }, ...(simple ? rich(`${say(p).text}.`) : [p.info]))),
          el("button", { class: "btn", onclick: () => this.close() }, "Close")),
        el("p", { class: "mt-2 font-mono text-xs" }, end(p.src, p.sport), el("span", { class: "text-dim" }, " to "), end(p.dst, p.dport)),
        el("p", { class: "mt-1 text-xs text-dim" }, `${p.app}, ${p.dir === "out" ? "sent to" : "received from"} ${p.host}${p.len ? `, ${bytes(p.len)}` : ""}`)),
      el("div", { class: "border-b border-line px-4 py-3" },
        this.mode.control(),
        el("p", { class: "mt-2 min-h-15 leading-snug", id: "why", "aria-live": "polite" }, simple ? OPEN : HINT)),
      body);
    this.root.classList.add("open");
    if (!p.raw) {
      body.append(el("p", { class: "mt-4 leading-relaxed" }, "This is a real connection, but its packets weren't captured, so there are no headers or bytes to take apart."),
        el("p", { class: "mt-2 leading-relaxed text-dim" }, "Without packet capture, PacketPulse can only see which connections are open. Sizes are an even share of the measured total, not a measurement of this connection. To see real packets, install Npcap on Windows or run PacketPulse with administrator rights elsewhere, or open the Playground."), npcap());
      return;
    }
    try {
      const data = await api("dissect", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ raw: p.raw, link: p.link }) });
      if (token !== this.token) return;
      this.data = data;
      this.render(body, p);
    } catch (e) {
      if (token === this.token) body.append(el("p", { class: "mt-4" }, e.message));
    }
  }

  render(body, p) {
    const simple = this.mode.value === "eli5", raw = p.raw.match(/../g), { layers, flags } = this.data, owner = [];
    const stack = el("div", { class: "mt-3" });
    layers.forEach((l, i) => {
      l.fields.forEach((f) => {
        f.uid = `${i}:${f.id}:${f.off}`;
        for (let b = f.off; b < f.off + f.len && b < raw.length; b++) (owner[b] ||= []).push(f);
      });
      const [nick, job] = LAYERS[l.n], fields = el("div", { class: "pb-2", hidden: simple });
      if (l.n === 4 && flags) fields.append(el("div", { class: "flex flex-wrap gap-1.5 px-3 pb-2 pt-0.5" }, Object.entries(flags).reverse().map(([name, on]) =>
        el("button", { class: `flag ${on ? "lit" : ""}`, "data-flag": name, "aria-label": `${name}, ${on ? "set" : "not set"}` }, name))));
      for (const f of l.fields) fields.append(el("button", { class: "field", "data-f": f.uid }, el("span", {}, f.k), el("span", {}, f.v)));
      const head = el("button", { "aria-expanded": String(!simple), onclick: () => { fields.hidden = !fields.hidden; head.setAttribute("aria-expanded", String(!fields.hidden)); } },
        ...(simple ? [el("span", { class: "min-w-0 flex-1" }, el("strong", { class: "block font-semibold" }, nick), el("span", { class: "text-dim" }, job)), el("span", { class: "text-xs text-dim" }, l.name)]
          : [el("span", { class: "text-dim" }, `Layer ${l.n}`), el("strong", { class: "font-semibold" }, l.name), el("span", { class: "ml-auto text-xs text-dim" }, `${l.len} bytes`)]));
      stack.append(el("div", { class: `slab l${l.n}`, style: simple ? `margin-left:${i * 14}px` : "" }, head, fields));
    });

    const hex = el("div", { class: "hex" });
    for (let row = 0; row < raw.length; row += 16) {
      hex.append(el("b", {}, row.toString(16).padStart(4, "0")));
      const cell = (i, asc) => {
        if (i >= raw.length) return el("i", { class: asc ? "asc" : "" });
        const l = layers.find((x) => i >= x.off && i < x.off + x.len), code = parseInt(raw[i], 16);
        return el("i", { "data-b": i, class: `${asc ? "asc " : ""}${l ? `l${l.n}` : ""}` }, asc ? (code > 32 && code < 127 ? String.fromCharCode(code) : "·") : raw[i]);
      };
      for (let i = row; i < row + 16; i++) hex.append(cell(i, false));
      hex.append(el("b", { class: "asc" }));
      for (let i = row; i < row + 16; i++) hex.append(cell(i, true));
    }
    const bytesBox = el(simple ? "details" : "section", { class: "mt-4" }, el(simple ? "summary" : "h3", { class: "mb-1 cursor-default font-semibold" }, simple ? "Show the raw bytes" : "Bytes"),
      el("p", { class: "mb-2 text-xs text-dim" }, raw.length < p.len ? `First ${raw.length} of ${p.len.toLocaleString()} bytes` : `All ${raw.length} bytes`), hex);
    body.append(stack, bytesBox);

    const all = new Map(layers.flatMap((l) => l.fields).map((f) => [f.uid, f]));
    const show = (e) => {
      const t = e.target.closest?.("[data-f],[data-flag],[data-b]");
      if (!t) return;
      const { f, flag, b } = t.dataset;
      // A byte can sit in several fields (version and header length share one), so take the narrowest.
      if (flag) this.set({ flag, field: [...all.values()].find((x) => x.id === "flags") });
      else this.set({ field: f ? all.get(f) : [...(owner[b] || [])].sort((x, y) => x.len - y.len)[0] });
    };
    body.addEventListener("pointerover", show);
    body.addEventListener("focusin", show);
    body.addEventListener("click", show);
  }

  set(active) {
    if (active.field === this.active?.field && active.flag === this.active?.flag) return;
    this.active = active;
    const f = active.field;
    for (const n of this.root.querySelectorAll(".on")) n.classList.remove("on");
    if (f) {
      this.root.querySelector(`[data-f="${CSS.escape(f.uid)}"]`)?.classList.add("on");
      for (const n of this.root.querySelectorAll("[data-b]")) if (+n.dataset.b >= f.off && +n.dataset.b < f.off + f.len) n.classList.add("on");
    }
    this.explain();
  }

  explain() {
    const box = $("#why", this.root), a = this.active;
    if (!box || !this.data) return;
    const text = a?.flag ? this.data.flagText[a.flag] : this.data.explain[a?.field?.id];
    if (!text) { box.textContent = this.mode.value === "eli5" ? OPEN : HINT; return; }
    box.replaceChildren(el("strong", { class: "font-semibold" }, a.flag || a.field.k), ": ", ...rich(text[this.mode.value]));
  }
}

import { $, bytes, el, store } from "./util.js";
import { TERMS, about, place, siteName } from "./plain.js";

const LINK = new RegExp(`\\b(?:${TERMS.map((t) => t.find).sort((a, b) => b.length - a.length).join("|")})\\b`, "gi");
const BY_WORD = TERMS.map((t) => [new RegExp(`^(?:${t.find})$`, "i"), t]);
const termFor = (word) => BY_WORD.find(([re]) => re.test(word))[1];

/** Text with each known word explained on hover, focus or tap. Only the first use of a word is linked. */
export function rich(text, skip) {
  const out = [], seen = new Set([skip]);
  let at = 0;
  for (const m of text.matchAll(LINK)) {
    const t = termFor(m[0]);
    if (seen.has(t.id)) continue;
    seen.add(t.id);
    out.push(text.slice(at, m.index), el("button", { class: "term", "data-term": t.id }, m[0]));
    at = m.index + m[0].length;
  }
  return [...out, text.slice(at)];
}

export const npcap = () => el("a", { class: "btn mt-3", href: "https://npcap.com/#download", target: "_blank", rel: "noopener noreferrer" }, "Get Npcap from npcap.com");

/** Word pop-ups, the help drawer, "who is this" cards, experiments and the tour. */
export class Help {
  constructor(on) {
    this.on = on;
    this.trying = null;
    this.words();
  }

  // -- word pop-ups --

  words() {
    const pop = $("#term");
    let timer, open = null;
    const hide = () => { pop.hidden = true; open?.removeAttribute("aria-describedby"); open = null; };
    const later = () => { clearTimeout(timer); timer = setTimeout(hide, 220); };
    const show = (b) => {
      clearTimeout(timer);
      if (open === b) return;
      const t = TERMS.find((x) => x.id === b.dataset.term), r = b.getBoundingClientRect();
      open?.removeAttribute("aria-describedby");
      open = b;
      b.setAttribute("aria-describedby", "term");
      pop.replaceChildren(...[el("strong", { class: "block font-semibold" }, t.name), el("p", { class: "mt-0.5 leading-snug" }, t.text),
        t.proto && el("button", { class: "btn mt-2 py-1!", onclick: () => { hide(); this.on.spotlight(t.proto, t.name); } }, "Show me on the map")].filter(Boolean));
      pop.hidden = false;
      const below = r.bottom + 6 + pop.offsetHeight < innerHeight;
      pop.style.left = `${Math.max(8, Math.min(r.left, innerWidth - pop.offsetWidth - 8))}px`;
      pop.style.top = `${below ? r.bottom + 6 : Math.max(8, r.top - 6 - pop.offsetHeight)}px`;
    };
    const find = (e) => e.target.closest?.("[data-term]");
    for (const type of ["pointerover", "focusin", "click"]) document.addEventListener(type, (e) => {
      const b = find(e);
      if (b) show(b);
      else if (pop.contains(e.target)) clearTimeout(timer);
      else if (open) later();
    });
    addEventListener("scroll", () => open && !open.isConnected && hide(), true);
    this.hideWord = () => { if (pop.hidden) return false; hide(); return true; };
  }

  // -- drawer pages --

  page(title, ...body) {
    const close = el("button", { class: "btn", onclick: () => this.on.closeDrawer() }, "Close");
    $("#drawer").replaceChildren(el("div", { class: "flex items-center justify-between gap-3 border-b border-line px-4 py-3" }, el("h2", { class: "min-w-0 truncate text-lg font-semibold" }, title), close),
      el("div", { class: "min-h-0 flex-1 overflow-y-auto p-4 leading-relaxed" }, ...body));
    this.on.openDrawer();
    close.focus({ preventScroll: true });
  }

  open() {
    const done = store.get("tried", {});
    const list = el("dl", {}), draw = (q) => {
      const hits = TERMS.filter((t) => `${t.name} ${t.text}`.toLowerCase().includes(q.trim().toLowerCase()));
      list.replaceChildren(...(hits.length ? hits.flatMap((t) => [el("dt", { class: "mt-3 font-semibold" }, t.name), el("dd", { class: "text-dim" }, ...rich(t.text, t.id))]) : [el("p", { class: "mt-3 text-dim" }, "No word matches that. Try a shorter one.")]));
    };
    draw("");
    this.page("Help",
      el("p", {}, "Everything your computer does online is a conversation. PacketPulse shows who is talking, and you can stop time to look inside."),
      el("button", { class: "btn btn-go mt-3", onclick: () => this.tour() }, "Show me around"),
      el("h3", { class: "mt-6 mb-2 text-base font-semibold" }, "Things to try"),
      ...this.experiments().map((x) => el("button", { class: "glass mb-2 flex w-full items-baseline justify-between gap-3 px-3 py-2.5 text-left hover:border-tcp", onclick: () => this.start(x) }, x.name, done[x.id] && el("span", { class: "text-xs text-udp" }, "Done"))),
      el("h3", { class: "mt-6 mb-2 text-base font-semibold" }, "Word list"),
      el("input", { type: "search", class: "w-full rounded-md border border-line bg-void px-3 py-2", placeholder: "Search, for example port", "aria-label": "Search the word list", oninput: (e) => draw(e.target.value) }), list);
  }

  /** Who a station on the map is, in everyday terms. */
  who(host, seen) {
    if (host === "me") {
      return this.page("My machine", el("p", {}, ...rich("This is your computer. Every line on the map starts or ends here. The rings turn faster when more packets are moving.")),
        el("p", { class: "mt-3" }, ...rich("127.0.0.1 is the IP address every computer uses for itself, a bit like the word \"me\". Other computers know yours by a different address.")));
    }
    const apps = [...(seen?.apps || [])], kinds = seen?.svcs || new Set(), locked = ["TLS", "QUIC", "SSH"].some((x) => kinds.has(x)), open = kinds.has("HTTP");
    const part = (title, ...text) => el("section", { class: "mt-5" }, el("h3", { class: "font-semibold" }, title), ...text);
    const secret = open ? "Some of it isn't encrypted, so anyone between you and them could read that part." : locked ? "It's using a kind of connection that is normally encrypted. Others can see that you're talking to them, but not what you say."
      : kinds.has("DNS") ? "Address lookups like these usually aren't encrypted, so your internet provider can see which names you ask for." : "PacketPulse can't tell from what it has seen so far.";
    this.page(place(host), el("p", {}, ...rich(about(host))),
      part("Who's talking to it", el("p", {}, apps.length ? apps.join(", ") : "No packets seen yet.")),
      part("Can others read it?", el("p", {}, ...rich(secret))),
      seen?.ips.size ? part("Its address", el("p", { class: "font-mono text-xs break-all" }, [...seen.ips].slice(0, 5).join(", ")), el("p", { class: "mt-1 text-dim" }, seen.ips.size > 5 ? `And ${seen.ips.size - 5} more. ` : "", ...rich("Big services answer from many IP addresses."))) : null);
  }

  /** Web version only: a website can't see anyone's traffic, so offer the program that can. */
  own(url) {
    const windows = /Windows/.test(navigator.userAgent), step = (title, ...text) => el("li", { class: "mt-3" }, el("strong", { class: "block font-semibold" }, title), el("span", { class: "text-dim" }, ...text));
    this.page("See my own traffic",
      el("p", {}, "The traffic on this page is made up. Browsers don't let any website look at your network, and that's a good thing."),
      el("p", { class: "mt-3" }, "To see your own, run PacketPulse on your computer. It's this same map, showing what your apps are doing right now."),
      windows ? el("a", { class: "btn btn-go mt-4", href: url, rel: "noopener" }, "Download for Windows")
        : el("p", { class: "glass mt-4 p-3" }, "The program is only for Windows so far. Open this page on a Windows computer to download it."),
      el("h3", { class: "mt-6 text-base font-semibold" }, "How it works"),
      el("ol", { class: "list-decimal pl-5" },
        step("Open the downloaded file", "A small window appears and PacketPulse opens in your browser. There's nothing to set up."),
        step("Windows may stop you first", "It warns about programs from publishers it doesn't know, and PacketPulse isn't signed yet. Only continue if you downloaded it from this page and trust whoever sent you here."),
        step("For full detail, add Npcap", ...rich("Without it you see which apps are connected and to whom. With it you also see each packet. Npcap is a free, separate program that Wireshark uses too.")),
        step("Close the small window to stop", "Nothing stays running, and you can delete the file whenever you like.")),
      el("h3", { class: "mt-6 text-base font-semibold" }, "Your privacy"),
      el("p", { class: "mt-1" }, "Your traffic is read and shown on your own computer. It isn't sent to this website or anyone else."),
      el("p", { class: "mt-2 text-dim" }, "Only use it on a computer that's yours, or where you have permission."));
  }

  /** Shown once when packets can't be captured, so people know why the view is simpler and what to do. */
  limited() {
    if (this.trying || store.get("limited", false) || !store.get("toured", false)) return;
    store.set("limited", true);
    this.card("You're seeing the simple view", "PacketPulse can see which apps are connected and to whom, but not each packet. On Windows, the free Npcap program adds that. Install it, then start PacketPulse again.",
      npcap(), el("button", { class: "btn mt-3", onclick: () => this.stop() }, "Close"));
  }

  // -- experiments: PacketPulse waits for the thing to happen and says when it does --

  experiments() {
    const live = this.on.source() === "live", names = new Set();
    let first;
    return [
      live && { id: "site", name: "Visit a website and catch the moment", ask: "Open a website in your browser that you haven't visited today. I'm watching for it.",
        see: (e) => {
          const name = e.packet && siteName(e.packet);
          if (name) { names.add(name); first ??= performance.now(); }
          // Collect for a while, and wait until they are back on this page, so their site is likely in the list.
          return first && !document.hidden && performance.now() - first > 5000 && [...names].slice(-8);
        },
        won: (list) => `Your computer just reached out for: ${list.join(", ")}. Look for the site you opened. The others are extra parts of that page, or apps working in the background.` },
      live && { id: "video", name: "Play a video and watch the flood", ask: "Play an online video. I'm watching the download speed.",
        see: (e) => e.stats && e.stats.down > 400000 && `${bytes(e.stats.down)}/s`, won: (v) => `Download just jumped to ${v}. Video comes in bursts: a big chunk arrives, then it's quiet while you watch it.` },
      !live && { id: "storm", name: "Make a DNS storm", ask: "Choose DNS storm at the top of the map, then wait a few seconds.",
        see: (e) => e.stats?.mood.id === "storm", won: () => "The map fills with lookups, and the status at the top left notices. One page packed with ads can cause a small storm like this." },
      !live && { id: "probe", name: "Catch someone trying doors", ask: "Choose Port probe at the top of the map, then wait a few seconds.",
        see: (e) => e.stats?.mood.id === "probe", won: () => "One machine is knocking on door after door. Each \"nobody here\" is a closed port. An open one would answer \"come in!\"" },
      { id: "inside", name: "Stop time and open a packet", ask: "Press Freeze stream, then click any moving shape.",
        see: (e) => e.opened, won: () => "You're looking inside a packet. It's a letter in an envelope, inside another envelope. Open each layer to see what it's for." },
      { id: "who", name: "Find out who your computer talks to", ask: "Click one of the round stations on the map.",
        see: (e) => e.who, won: (name) => `That's ${name}. The panel says what it is, which apps use it and whether others can read the conversation.` },
    ].filter(Boolean);
  }

  start(x) {
    this.on.closeDrawer();
    this.trying = { ...x, from: performance.now() };
    this.card(x.name, x.ask, el("button", { class: "btn", onclick: () => this.stop() }, "Stop"));
  }

  stop() { this.trying = null; $("#try").hidden = true; }

  card(title, text, ...buttons) {
    $("#try").replaceChildren(el("h2", { class: "font-semibold" }, title), el("p", { class: "mt-1 leading-snug" }, ...rich(text)), el("div", { class: "mt-3 flex flex-wrap gap-2" }, ...buttons));
    $("#try").hidden = false;
  }

  saw(event) {
    const x = this.trying;
    // A short pause first, so something already on its way doesn't count.
    if (!x || performance.now() - x.from < 1500) return;
    const hit = x.see(event);
    if (!hit) return;
    this.trying = null;
    store.set("tried", { ...store.get("tried", {}), [x.id]: true });
    const next = this.experiments().find((e) => !store.get("tried", {})[e.id]);
    this.card("Spotted it", x.won(hit), next && el("button", { class: "btn btn-go", onclick: () => this.start(next) }, `Next: ${next.name}`), el("button", { class: "btn", onclick: () => this.stop() }, "Close"));
  }

  // -- tour: offered once, never forced --

  offer() {
    if (store.get("toured", false)) return;
    const done = () => { store.set("toured", true); this.stop(); };
    this.card("New to this?", "You don't need to know anything about networks. The tour takes under a minute.",
      el("button", { class: "btn btn-go", onclick: () => { done(); this.tour(); } }, "Show me around"), el("button", { class: "btn", onclick: done }, "No thanks"));
  }

  tour() {
    this.on.closeDrawer();
    this.on.simple();
    this.stop();
    store.set("toured", true);
    const steps = [
      ["#map", "This is your computer, talking", "The glowing core is your computer. The round stations are websites and services. Each moving shape is a packet, a small parcel of data. Click a station to find out who it is."],
      ["#shapes", "Four shapes, four jobs", "Every kind of packet has its own shape and color. Click one to hide it or bring it back."],
      ["#logBox", "The same thing in sentences", "This list describes what's happening as it happens. Click a line to look inside that packet."],
      ["#mood", "Is this normal?", "PacketPulse sums up your traffic here and tells you whether it's worth a second look."],
      ["#freeze", "Stop time", "Freeze everything, then click any shape to open it. The space bar does the same."],
      ["#missions", "Learn by playing", "Missions replay classic moments step by step. Life of a URL is a good first one. Words with a dotted line under them explain themselves when you point at them."],
    ];
    const box = $("#tour"), ring = $("#tourRing");
    let i = 0;
    const end = () => { box.hidden = ring.hidden = true; removeEventListener("resize", put); this.endTour = null; };
    const put = () => {
      const r = $(steps[i][0]).getBoundingClientRect(), gap = 10, w = box.offsetWidth, h = box.offsetHeight, big = r.height > innerHeight * 0.5;
      Object.assign(ring.style, { left: `${r.left - 4}px`, top: `${r.top - 4}px`, width: `${r.width + 8}px`, height: `${r.height + 8}px` });
      const top = big ? r.bottom - h - 16 : r.bottom + gap + h < innerHeight ? r.bottom + gap : Math.max(8, r.top - gap - h);
      Object.assign(box.style, { left: `${Math.max(8, Math.min(big ? r.left + (r.width - w) / 2 : r.left, innerWidth - w - 8))}px`, top: `${Math.max(8, Math.min(top, innerHeight - h - 8))}px` });
    };
    const show = () => {
      const [sel, title, text] = steps[i], last = i === steps.length - 1;
      const next = el("button", { class: "btn btn-go", onclick: () => { if (last) return end(); i++; show(); } }, last ? "Finish" : "Next");
      box.replaceChildren(el("p", { class: "text-xs text-dim" }, `${i + 1} of ${steps.length}`), el("h2", { class: "text-base font-semibold" }, title), el("p", { class: "mt-1 leading-relaxed" }, text),
        el("div", { class: "mt-3 flex gap-2" }, next, i > 0 && el("button", { class: "btn", onclick: () => { i--; show(); } }, "Back"), !last && el("button", { class: "btn ml-auto", onclick: end }, "Skip")));
      box.hidden = ring.hidden = false;
      $(sel).scrollIntoView({ block: "nearest" });
      put();
      next.focus({ preventScroll: true });
    };
    this.endTour = end;
    addEventListener("resize", put);
    show();
  }
}

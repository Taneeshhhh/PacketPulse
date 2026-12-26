export const $ = (s, root = document) => root.querySelector(s);

/** Build an element. Strings always become text nodes, so packet data can never become markup. */
export function el(tag, props = {}, ...kids) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (k === "class") node.className = v;
    else if (k.startsWith("on")) node.addEventListener(k.slice(2), v);
    else if (k === "style") node.style.cssText = v;
    else if (v !== false && v != null) node.setAttribute(k, v === true ? "" : v);
  }
  node.append(...kids.flat().filter((x) => x != null && x !== false));
  return node;
}

export const COLORS = { tcp: "#00f0ff", udp: "#00ff88", dns: "#ffb800", icmp: "#ff2a85" };
export const PROTOS = { tcp: "TCP", udp: "UDP and QUIC", dns: "DNS", icmp: "ICMP" };

export function bytes(n) {
  if (n < 1000) return `${Math.round(n)} B`;
  const i = Math.min(3, Math.floor(Math.log10(n) / 3)), v = n / 1000 ** i;
  return `${v < 100 ? (Math.floor(v * 10) / 10).toFixed(1) : Math.floor(v)} ${["", "KB", "MB", "GB"][i]}`;
}
export const clock = (ms) => `${Math.floor(ms / 60000)}:${String(Math.floor(ms / 1000) % 60).padStart(2, "0")}.${Math.floor((ms % 1000) / 100)}`;

export async function api(path, options) {
  let res;
  try { res = await fetch(`/api/${path}`, options); } catch { throw new Error("PacketPulse's server isn't answering. Check that it's still running."); }
  const body = await res.json().catch(() => null);
  if (!res.ok) throw new Error(typeof body?.detail === "string" ? body.detail : `The server returned an error (${res.status}).`);
  return body;
}

export const store = {
  get(key, fallback) { try { return JSON.parse(localStorage.getItem(`pp.${key}`)) ?? fallback; } catch { return fallback; } },
  set(key, value) { try { localStorage.setItem(`pp.${key}`, JSON.stringify(value)); } catch { /* private mode */ } },
};

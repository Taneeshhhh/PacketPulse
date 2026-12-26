// Everything that turns network data into everyday language. Pure text, no DOM.

/** The word list. `find` is what gets linked inside explanations; `proto` lets a word light up on the map. */
export const TERMS = [
  { id: "packet", name: "Packet", find: "packets?", text: "A small parcel of data. Everything you send or receive online is cut into packets, sent separately and put back together at the other end." },
  { id: "ip", name: "IP address", find: "IP address(?:es)?|IPv4|IPv6", text: "A computer's address on a network, like a postal address. 142.250.70.46 is one. IPv6 is the newer, longer kind, made because the short ones were running out." },
  { id: "server", name: "Server", find: "servers?", text: "A computer somewhere else whose job is to answer requests, such as sending you a web page or a song." },
  { id: "router", name: "Router", find: "routers?", text: "A sorting office for packets. The box in your home is one. A packet usually passes through several on its way." },
  { id: "dns", name: "DNS", find: "DNS|resolvers?", proto: "dns", text: "The internet's phone book. You know the name, like github.com. DNS tells your computer the number to call." },
  { id: "tcp", name: "TCP", find: "TCP", proto: "tcp", text: "Delivery with a signature. The receiver confirms what arrived, and anything missing is sent again. Used for web pages, email and downloads." },
  { id: "udp", name: "UDP", find: "UDP", proto: "udp", text: "Delivery without a signature. It's quick and nobody checks what got lost, which suits calls, games and live video." },
  { id: "quic", name: "QUIC", find: "QUIC", proto: "udp", text: "A newer way to load websites. It travels over UDP for speed, and does its own checking and encryption on top." },
  { id: "icmp", name: "ICMP and ping", find: "ICMP|pings?", proto: "icmp", text: "Short service messages between machines, such as \"are you there?\" and \"that address can't be reached\". A ping is the \"are you there?\" one." },
  { id: "protocol", name: "Protocol", find: "protocols?", text: "An agreed set of rules for a conversation, like saying \"hello\" before you start talking on the phone." },
  { id: "port", name: "Port", find: "ports?", text: "A numbered door on a computer. The address gets you to the building, and the port gets you to the right door. Secure websites use door 443." },
  { id: "handshake", name: "Handshake", find: "handshake|handshakes", text: "The short greeting before data flows. For TCP it's three packets: \"knock knock\", \"come in\", \"thanks\"." },
  { id: "syn", name: "SYN", find: "SYN", proto: "tcp", text: "The knock on the door. It's the first packet of a TCP conversation." },
  { id: "acknowledge", name: "ACK", find: "ACK|ACKs", proto: "tcp", text: "Short for \"acknowledged\". It means \"got it\". These tiny packets are why traffic flows both ways, even during a download." },
  { id: "rst", name: "RST", find: "RST", proto: "tcp", text: "Short for \"reset\". The door is slammed: nobody is listening, or the conversation was cut off." },
  { id: "fin", name: "FIN", find: "FIN", proto: "tcp", text: "Short for \"finish\". It's a polite goodbye." },
  { id: "encryption", name: "Encryption", find: "encryption|encrypted|encrypts", text: "Scrambling a message so only the two ends can read it. People in between can see that you're talking, and to whom, but not what you say." },
  { id: "tls", name: "TLS", find: "TLS", text: "The lock behind the padlock in your browser and the \"s\" in https. It sets up the encryption for a conversation." },
  { id: "http", name: "HTTP", find: "HTTP", text: "The language browsers use to ask for pages. On its own it can be read by anyone in between. HTTPS is the same thing with encryption." },
  { id: "ttl", name: "TTL", find: "TTL|hop limit", text: "Short for \"time to live\". A packet starts with a number of lives and loses one at each router. At zero it's thrown away, so lost packets can't circle forever." },
  { id: "loss", name: "Packet loss", find: "packet loss", text: "When packets don't arrive, often because a link is busy or the Wi-Fi is weak. It's what makes calls crackle and games jump." },
  { id: "scan", name: "Port scan", find: "port scan|port probe", text: "Trying many doors on one computer to see which are open. Administrators do it to check their own machines, and attackers do it to look for a way in." },
  { id: "mac", name: "MAC address", find: "MAC address(?:es)?", text: "A label on a device's network hardware, used only to pass packets between devices close by. It has nothing to do with Apple Macs." },
  { id: "bandwidth", name: "KB, MB and speed", find: "bandwidth", text: "KB and MB measure how much data moved. A photo is a few MB. KB/s and MB/s are how fast it's moving." },
];

export const PLAIN_PROTOS = {
  tcp: ["Careful delivery", "TCP. Every parcel is signed for."],
  udp: ["Fast delivery", "UDP and QUIC. Quick, good for video."],
  dns: ["Address lookup", "DNS. The internet's phone book."],
  icmp: ["Are you there?", "ICMP. Pings and status notes."],
};

const SERVICES = {
  google: ["Google", "Runs Search, Gmail, Maps and Chrome, plus ads and statistics on many other websites. That's why it shows up even when you aren't on a Google page."],
  youtube: ["YouTube", "Google's video service. Video arrives in bursts: a lot at once, then a pause while you watch it."],
  github: ["GitHub", "Where programmers store and share code. Coding apps check it for updates."],
  cloudflare: ["Cloudflare", "A company that delivers and protects a large share of the world's websites. The site you're visiting is often standing behind it."],
  spotify: ["Spotify", "Music streaming. Songs are fetched ahead of time, so you'll see short bursts and not a steady flow."],
  microsoft: ["Microsoft", "Windows updates, Office, OneDrive, Teams and sign-in. Windows talks to it regularly in the background."],
  anthropic: ["Anthropic", "The company that makes Claude, the AI that built this app."],
  openai: ["OpenAI", "The company that makes ChatGPT."],
  discord: ["Discord", "Chat and voice calls. It keeps a line open so messages arrive at once."],
  whatsapp: ["WhatsApp", "Messages and calls. It keeps a line open so messages arrive at once."],
  meta: ["Meta", "Facebook and Instagram, plus their buttons and trackers on other websites."],
  apple: ["Apple", "iCloud, updates and Apple's app stores."],
  aws: ["Amazon Web Services", "Computers that Amazon rents to other companies. It could be almost any app or website."],
  amazon: ["Amazon", "The shop, and the pictures and scripts that go with it."],
  netflix: ["Netflix", "Film and series streaming. Video arrives in bursts."],
  docker: ["Docker", "Where programmers download ready-made software packages."],
  steam: ["Steam", "Games, updates and friends lists. Updates can be very large."],
  akamai: ["Akamai", "Keeps copies of popular websites and downloads close to you, so they load faster."],
  fastly: ["Fastly", "Keeps copies of popular websites close to you, so they load faster."],
  slack: ["Slack", "Work chat. It keeps a line open so messages arrive at once."],
  zoom: ["Zoom", "Video calls."],
  "unknown-ip": ["No known name", "Servers PacketPulse has only seen as numbers. That isn't a warning sign by itself: many apps use servers without a recognizable name. The app names below are the best clue to what this is."],
  "local network": ["Your own network", "Devices near you, such as your router, printer, TV or phone. This traffic stays inside your home or office."],
  broadcast: ["Everyone nearby", "Messages called out to every device on your network at once, like asking \"is there a printer here?\""],
  localhost: ["This computer", "Programs on your computer talking to each other. Nothing leaves the machine."],
  "DNS resolver": ["Address book", "A DNS server. Your computer asks it which number belongs to a name like github.com."],
  "other services": ["Everyone else", "The map only has room for so many stations, so the rest share this one."],
  "home router": ["Home router", "The box in your home. It's the first stop for everything you send."],
  "your provider": ["Your provider", "The company that sells you your internet connection."],
  "city exchange": ["City exchange", "A building where networks meet and pass packets to each other."],
  backbone: ["Backbone", "The long-distance lines between cities and countries."],
  destination: ["Destination", "The computer you wanted to reach."],
  "practice server": ["Practice server", "A pretend computer to scan. Nothing real is being touched."],
  "TCP server": ["Careful server", "The practice server that signs for every parcel."],
  "UDP server": ["Fast server", "The practice server that takes whatever arrives."],
};
export const place = (host) => SERVICES[host]?.[0] || host;
export const about = (host) => SERVICES[host]?.[1] || "A website or online service. PacketPulse learned this name because your computer looked it up or asked for it.";

const APPS = { "Unknown app": "Something on your computer", System: "Your computer", "Windows services": "Windows", "Not in capture": "This computer" };
const who = (app) => APPS[app] || app;
const where = (host) => ({ "unknown-ip": "a server with no known name", "local network": "a device on your network", broadcast: "every device nearby", "DNS resolver": "the address book" })[host] || place(host);
const cap = (s) => (s.includes(".") ? s : s[0].toUpperCase() + s.slice(1)); // leave domain names as they are

const lookup = (p) => /^(Query|Answer) \S* ?(\S+?)(?: is (\S+))?$/.exec(p.info);
/** The site name a packet reveals, if it reveals one. */
export function siteName(p) {
  if (p.dir !== "out") return null;
  if (p.svc === "DNS" && p.info.startsWith("Query")) return lookup(p)?.[2] || null;
  if (p.info.startsWith("ClientHello for ")) return p.info.slice(16);
  return p.info === "New connection" && p.host !== "unknown-ip" ? place(p.host) : null;
}

/** One packet as a sentence. `key` groups packets that belong to the same story. */
export function say(p) {
  const a = who(p.app), h = place(p.host) === p.app ? `${p.app}'s servers` : where(p.host), out = p.dir === "out", f = p.flags || [], has = (x) => f.includes(x);
  const from = out ? a : cap(h), to = out ? h : APPS[p.app] && a !== "Windows" ? a[0].toLowerCase() + a.slice(1) : a, one = (kind, text) => ({ key: `${kind}|${p.app}|${p.host}|${p.dir}`, text });
  if (p.fate === "lost") return one("lost", `A packet got lost on its way to ${to}`);
  if (p.proto === "dns") {
    const [, kind, name, ip] = lookup(p) || [];
    if (p.svc !== "DNS") return one("near", out ? `${a} asked the devices nearby who's around` : "A device nearby said hello to the network");
    if (!name) return one("dns", `${a} is using the address book`);
    return kind === "Query" ? { key: `q|${name}`, text: `${p.app === "Unknown app" ? "Your computer" : a} asked for the address of ${name}` } : { key: `a|${name}`, text: ip ? `The answer came back: ${name} is at ${ip}` : `The address book answered about ${name}` };
  }
  if (p.proto === "icmp") {
    if (p.info === "Echo request") return one("ping", `${from} asked ${to}: are you there?`);
    if (p.info === "Echo reply") return one("pong", `${from} answered: I'm here`);
    if (p.info === "Time exceeded") return one("ttl", "A router threw a packet away because it ran out of lives");
    if (p.info === "Destination unreachable") return one("unreach", "A packet couldn't be delivered, and the sender was told");
    return one("icmp", "Devices on your network are checking who's around");
  }
  if (p.est) return p.info === "New connection" ? one("new", `${a} connected to ${h}`) : { key: `est|${p.app}|${p.host}`, text: `${a} has an open connection to ${h}` };
  if (has("SYN") && has("ACK")) return one("synack", `${from} opened the door for ${to}`);
  if (has("SYN")) return p.app === "Scanner" ? { key: `syn|${p.dport}`, text: `${a} knocked on door ${p.dport}` } : one("syn", `${from} is knocking on the door of ${to}`);
  if (has("RST")) return one("rst", `${from} cut the conversation with ${to} short`);
  if (has("FIN")) return one("fin", `${from} said goodbye to ${to}`);
  if (p.info.startsWith("ClientHello")) return one("hello", `${from} asked ${p.info.startsWith("ClientHello for ") ? p.info.slice(16) : to} for a private conversation`);
  if (p.info.startsWith("ServerHello")) return one("agree", `${from} agreed on a secret code with ${to}`);
  const chat = (kind, text) => ({ key: `${kind}|${p.app}|${p.host}`, text });
  if (p.svc === "HTTP") return chat("http", `${a} and ${h} are talking without encryption, so others on the way could read it`);
  if (p.svc === "TLS") return chat("tls", `${a} and ${h} are exchanging scrambled data that only they can read`);
  if (p.svc === "QUIC") return chat("quic", `${a} and ${h} are exchanging scrambled data in the fast lane`);
  if (p.svc === "SSH") return chat("ssh", `${a} is controlling a computer remotely through ${h}`);
  if (p.svc === "NTP") return chat("ntp", `${a} checked the exact time`);
  if (p.svc === "SSDP") return chat("ssdp", "A device is looking for TVs, speakers and other smart devices nearby");
  if (p.svc === "DHCP") return chat("dhcp", "A device is asking the router for an address");
  if (p.proto === "udp") return chat("udp", `${a} and ${h} are swapping quick messages`);
  return chat("tcp", `${a} and ${h} are exchanging data`);
}

/** What a packet would say out loud. Only for moments worth noticing, so most packets stay silent. */
export function bubble(p) {
  const f = p.flags || [], short = (s) => (s.length > 26 ? `${s.slice(0, 25)}…` : s);
  if (p.svc === "DNS") {
    const [, kind, name, ip] = lookup(p) || [];
    return !name ? null : kind === "Query" ? `where is ${short(name)}?` : ip ? `it's at ${short(ip)}` : null;
  }
  if (p.proto === "icmp") return { "Echo request": "are you there?", "Echo reply": "I'm here!", "Time exceeded": "out of lives" }[p.info] || null;
  if (f.includes("SYN")) return f.includes("ACK") ? "come in!" : "knock knock";
  if (f.includes("RST")) return p.dir === "in" ? "nobody here" : "never mind";
  if (f.includes("FIN")) return "bye!";
  if (p.info.startsWith("ClientHello")) return "let's talk in secret";
  if (p.info.startsWith("ServerHello")) return "deal!";
  return null;
}

export const MOODS = {
  zen: "All calm. A few packets now and then is normal, even when you aren't doing anything.",
  chatty: "Normal. Apps check for messages, sync files and send statistics even when you aren't using them.",
  surge: "Something big is moving, like a video, an update or a backup. The app at the top of the list below is the likely cause.",
  storm: "Many address lookups at once. Opening a page full of ads and trackers can do this. If it goes on for minutes, check which app is busy.",
  probe: "One machine is trying many doors on another. Expected if you started a scan. If you didn't, look at who's knocking.",
};

/** Speed compared with something familiar. Rough on purpose. */
export function feels(rate) {
  if (rate < 2000) return "Barely a whisper";
  if (rate < 20000) return "About as much as sending messages";
  if (rate < 200000) return "About as much as streaming music";
  if (rate < 1500000) return "About as much as watching a video";
  return `Enough for a 4 MB song every ${Math.max(1, Math.round(4e6 / rate))} s`;
}

export const LAYERS = {
  2: ["Outer envelope", "Gets it to the next device nearby"],
  3: ["Address label", "Gets it to the right computer in the world"],
  4: ["Door number", "Gets it to the right app, in the right order"],
  7: ["The letter inside", "The actual message"],
};

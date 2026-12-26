# PacketPulse

Interactive network-traffic visualizer and networking lab. FastAPI backend, vanilla JS + Canvas frontend, no JS build step.

## Commands
- Setup: `py -3.12 -m venv .venv` then `.venv\Scripts\python -m pip install -r requirements.txt`
- Run: `.venv\Scripts\python -m backend` → http://localhost:8000
- Test: `.venv\Scripts\python -m unittest discover -s tests`
- Build the Windows program: `.venv\Scripts\python -m pip install -r desktop\requirements.txt -c desktop\constraints.txt` (in a separate environment), then `.venv\Scripts\python -m PyInstaller desktop\packetpulse.spec --noconfirm` → `dist\PacketPulse.exe`. Pushing a `v*` tag builds and publishes it on GitHub (`.github/workflows/release.yml`)
- Deploy the website: `npx vercel deploy --prod --scope taneesh1` → https://packetpulse-beige.vercel.app
- Rebuild CSS after changing classes or `frontend/app.css`: `cd frontend; npm install; npm run css`

## Environment
- `MODE=local|vercel` (default local; `VERCEL=1` forces vercel). Vercel mode has no `/api/ws` and starts in the playground.
- `PACKETPULSE_CAPTURE=auto|scapy|psutil` (default auto: scapy, then psutil if capture fails or sees nothing).
- `PACKETPULSE_DOWNLOAD_URL` (https, set on Vercel): where `PacketPulse.exe` is hosted. The "See my own traffic" button stays hidden without it.
- `PACKETPULSE_NO_BROWSER=1` stops the Windows program opening a browser (for tests).

## Map
- `desktop/` launcher, icon and PyInstaller spec for the Windows program. Same backend and frontend, local mode only. Npcap can't be bundled (its license), so the UI links to it.
- `backend/app.py` routes, host/origin checks, static files. `api/index.py` is the Vercel entrypoint.
- `backend/wire.py` the only packet parser: `summarize()` for the stream, `dissect()` for the X-ray (byte offsets).
- `backend/craft.py` builds real packet bytes for simulations. `backend/explain.py` ELI5 and RFC text.
- `backend/capture.py` live hub (scapy thread, psutil fallback, sampling). `backend/names.py` IP → service, port → app.
- `backend/telemetry.py` rolling stats and mood rules, shared by live, missions, playground and PCAP.
- `backend/labs.py` missions, playground, PCAP parsing. All return the same timeline shape.
- `public/js/plain.js` all beginner wording: word list, service descriptions, packet sentences (`say`), speech bubbles (`bubble`), mood advice. No DOM.
- `public/js/help.js` word pop-ups (`rich`), help drawer, "who is this" cards, experiments, tour.
- `public/js/main.js` state, clock, sources, panels. `highway.js` canvas. `xray.js` inspector. `missions.js` drawer. `audio.js` sound.

## Contracts
- Packet: `{id,t,proto,svc,dir,src,dst,sport,dport,len,host,app,info,flags,raw,link}`; `t` is ms. Optional: `from`/`to` (node names), `dur`, `fate:"lost"`, `est` (psutil estimate, no `raw`).
- Timeline: `{packets, stats, duration, notice, me, nodes?, steps?, quiz?}`. The X-ray posts `raw` to stateless `/api/dissect`.
- `proto` is one of tcp, udp, dns, icmp. QUIC is udp with `svc:"QUIC"`.

## Rules
- The app has to make sense to someone who knows nothing about networks. Simple mode (`eli5`, the default) uses plain sentences; Hacker mode keeps the technical view. Every new feature needs both, and new jargon needs a `TERMS` entry.
- Help is offered, never forced. The tour appears only when asked for.
- Packet data is attacker-controlled: render it with `textContent`, never `innerHTML`.
- Keep the server on 127.0.0.1 and keep the Host and Origin checks. The stream contains private traffic.
- Label estimates and simulations as such in the UI. Never present sampled counts as totals.
- Only the four runtime dependencies. Import scapy lazily (slow cold start).
- Canvas: no `shadowBlur`, no per-frame allocation-heavy work. Use the cached glow sprites.
- Vercel limits request and response bodies to 4.5 MB.

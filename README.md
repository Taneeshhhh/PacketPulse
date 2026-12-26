# PacketPulse

See what your computer is saying to the internet, in plain language.

![PacketPulse showing simulated traffic](docs/screenshot.png)

Every moving shape is a packet. Freeze time, click one, and unfold it layer by layer. Simple mode explains everything in everyday words. Hacker mode shows headers, flags, hex and RFC notes.

## Try it

- **On the web:** [packetpulse-beige.vercel.app](https://packetpulse-beige.vercel.app) has missions, simulated traffic and `.pcap` replay. A website can't see your own traffic.
- **On Windows:** download `PacketPulse.exe` from the [latest release](https://github.com/Taneeshhhh/PacketPulse/releases/latest) to see your own live traffic. It isn't signed, so Windows may warn you. Add [Npcap](https://npcap.com/#download) to see individual packets and not just connections.
- **From source:** needs Python 3.12 or newer.

  ```
  python -m venv .venv
  .venv\Scripts\python -m pip install -r requirements.txt
  .venv\Scripts\python -m backend
  ```

  Then open http://localhost:8000. On macOS and Linux, use `.venv/bin/python`. Seeing individual packets there usually needs `sudo`.

## Privacy

Live traffic is read and shown on your own computer. The server listens only on 127.0.0.1 and uploads nothing. Files you replay on the web version are sent to its server to be decoded, and aren't stored. Only watch networks and computers you own or have permission to monitor.

## Development

[CLAUDE.md](CLAUDE.md) has the commands, file map and rules.

## License

GPL-2.0-only, see [LICENSE](LICENSE). PacketPulse uses [Scapy](https://scapy.net), which has the same license. The fonts, JetBrains Mono and Space Grotesk, are under the SIL Open Font License (see `public/fonts`).

"""Entry point of the Windows download: starts PacketPulse on this computer and opens it in the browser."""
import json
import os
import socket
import sys
import threading
import time
import urllib.request
import webbrowser
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
for name in ("VERCEL", "MODE"):  # the download always runs in local mode
    os.environ.pop(name, None)


def already_running(port):
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/status", timeout=1) as r:
            return json.load(r).get("app") == "packetpulse"
    except (OSError, ValueError, AttributeError):
        return False


def listen(port):
    """Bind to this computer only, so nobody else on the network can open the page."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
    try:
        sock.bind(("127.0.0.1", port))
    except OSError:
        sock.close()
        return None
    return sock


def show(url):
    if not os.environ.get("PACKETPULSE_NO_BROWSER"):
        webbrowser.open(url)


def main():
    port = int(os.environ.get("PORT", "8000"))
    if already_running(port):
        print("PacketPulse is already running. Opening it in your browser.")
        return show(f"http://localhost:{port}")
    sock = listen(port) or listen(0)
    port = sock.getsockname()[1]
    url = f"http://localhost:{port}"
    print("Starting PacketPulse...", flush=True)

    import uvicorn

    from backend.app import app

    server = uvicorn.Server(uvicorn.Config(app, log_level="warning"))

    def announce():
        while not server.started:
            time.sleep(0.1)
        print(f"\n  PacketPulse is running at {url}\n\n"
              "  Your traffic is read and shown on this computer only. Nothing is uploaded.\n"
              "  Close this window to stop PacketPulse.\n", flush=True)
        show(url)

    threading.Thread(target=announce, daemon=True).start()
    server.run(sockets=[sock])


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
    except Exception as e:  # keep the window open, or a double-click would just flash and vanish
        print(f"\n  PacketPulse couldn't start: {e}")
        if sys.stdin and sys.stdin.isatty():
            input("  Press Enter to close this window.")
        sys.exit(1)

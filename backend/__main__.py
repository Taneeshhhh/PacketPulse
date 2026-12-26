import os

import uvicorn

if __name__ == "__main__":
    port = int(os.environ.get("PORT", "8000"))
    print(f"PacketPulse is running at http://localhost:{port}")
    # Localhost only: the live stream carries this machine's private traffic.
    uvicorn.run("backend.app:app", host="127.0.0.1", port=port, log_level="warning")

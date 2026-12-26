"""HTTP and WebSocket routes."""
import asyncio
import os
from pathlib import Path
from urllib.parse import urlsplit

from fastapi import FastAPI, HTTPException, Query, Request, WebSocket, WebSocketDisconnect
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from . import explain, labs
from .wire import dissect

VERCEL = os.environ.get("VERCEL") == "1" or os.environ.get("MODE") == "vercel"
MAX_UPLOAD = 4_000_000 if VERCEL else 50_000_000  # Vercel rejects bodies over 4.5 MB
# Where the Windows program is hosted. The web version hides its button until this is set.
DOWNLOAD = os.environ.get("PACKETPULSE_DOWNLOAD_URL", "").strip()
DOWNLOAD = DOWNLOAD if DOWNLOAD.startswith("https://") else None
MAX_PACKETS = 4_000 if VERCEL else 20_000

app = FastAPI(title="PacketPulse", docs_url=None, redoc_url=None, openapi_url=None)
app.add_middleware(GZipMiddleware, minimum_size=2000, compresslevel=5)
if not VERCEL:
    # Blocks DNS rebinding, where a website points its own name at this machine to read the stream.
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=["localhost", "127.0.0.1"])


@app.get("/api/status")
def status():
    return {"app": "packetpulse", "mode": "vercel" if VERCEL else "local", "live": not VERCEL, "maxUpload": MAX_UPLOAD,
            "download": DOWNLOAD if VERCEL else None}


@app.get("/api/missions")
def missions():
    return [{"id": k, "title": t, "blurb": b} for k, (t, b, _) in labs.MISSIONS.items()]


@app.get("/api/missions/{key}")
def mission(key: str, seed: int = 1, loss: float = Query(0.1, ge=0, le=0.5)):
    if key not in labs.MISSIONS:
        raise HTTPException(404, "There is no mission with that name.")
    return labs.mission(key, seed, loss)


@app.get("/api/playground")
def playground(weather: str = Query("calm", pattern="^(calm|busy|storm|surge|probe)$"), seed: int = 1):
    return labs.playground(weather, seed)


@app.post("/api/pcap")
async def pcap(request: Request):
    data = bytearray()
    async for chunk in request.stream():
        data += chunk
        if len(data) > MAX_UPLOAD:
            raise HTTPException(413, f"That file is too big. The limit here is {MAX_UPLOAD // 1_000_000} MB.")
    try:
        return await asyncio.to_thread(labs.replay, bytes(data), MAX_PACKETS)
    except labs.BadCapture as e:
        raise HTTPException(422, str(e)) from e


class Raw(BaseModel):
    raw: str = Field(max_length=4000, pattern="^([0-9a-f]{2})*$")
    link: str = Field("eth", pattern="^(eth|ip)$")


@app.post("/api/dissect")
def xray(body: Raw):
    result = dissect(bytes.fromhex(body.raw), body.link)
    ids = {f["id"] for layer in result["layers"] for f in layer["fields"]}
    return {**result, "explain": explain.as_json(explain.FIELDS, ids),
            "flagText": explain.as_json(explain.FLAGS, explain.FLAGS) if result.get("flags") else {}}


if not VERCEL:
    from .capture import Hub

    hub = Hub()

    @app.websocket("/api/ws")
    async def stream(ws: WebSocket):
        # Browsers let any site open a WebSocket to localhost, so only accept our own page.
        origin = ws.headers.get("origin")
        if origin and urlsplit(origin).netloc != ws.headers.get("host"):
            await ws.close(1008)
            return
        await ws.accept()
        await hub.join(ws)
        try:
            while True:
                await ws.receive_text()
        except WebSocketDisconnect:
            pass
        finally:
            hub.leave(ws)

    @app.middleware("http")
    async def no_stale_assets(request, call_next):
        response = await call_next(request)
        response.headers.setdefault("Cache-Control", "no-cache")
        return response

    app.mount("/", StaticFiles(directory=Path(__file__).resolve().parent.parent / "public", html=True))

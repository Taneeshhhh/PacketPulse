# Build from the project folder: .venv\Scripts\python -m PyInstaller desktop/packetpulse.spec --noconfirm
from pathlib import Path

from PyInstaller.utils.hooks import collect_submodules

root = Path(SPECPATH).parent
a = Analysis(
    [str(root / "desktop" / "launcher.py")],
    pathex=[str(root)],
    datas=[(str(root / "public"), "public")],
    # Scapy and uvicorn load these by name at runtime, so they can't be found automatically.
    hiddenimports=collect_submodules("scapy.layers") + collect_submodules("scapy.arch") + collect_submodules("uvicorn"),
    excludes=["tkinter", "matplotlib", "numpy", "IPython", "cryptography", "PIL"],
)
exe = EXE(
    PYZ(a.pure), a.scripts, a.binaries, a.datas,
    name="PacketPulse",
    icon=str(root / "desktop" / "packetpulse.ico"),
    console=True,  # closing this window is how people stop the program
    upx=False,  # compressed programs trigger more antivirus false alarms
)

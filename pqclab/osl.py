"""Locate OpenSSL 3.5+ (with ML-KEM / ML-DSA / SLH-DSA) and run it."""
import os
import shutil
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUTPUT = ROOT / "output"

_CANDIDATES = [
    os.environ.get("PQC_OPENSSL", ""),
    shutil.which("openssl") or "",
    r"C:\Program Files\Git\ucrt64\bin\openssl.exe",
    r"C:\Program Files\Git\mingw64\bin\openssl.exe",
    r"C:\Program Files\OpenSSL-Win64\bin\openssl.exe",
]


def _version(exe):
    try:
        out = subprocess.run([exe, "version"], capture_output=True, text=True, timeout=10).stdout
        parts = out.split()[1].split(".")
        return tuple(int(p) for p in parts[:2]), out.strip()
    except Exception:
        return (0, 0), ""


def find_openssl():
    for c in _CANDIDATES:
        if c and Path(c).exists():
            ver, text = _version(c)
            if ver >= (3, 5):
                return str(Path(c)), text
    raise RuntimeError("OpenSSL 3.5 or newer was not found. Install Git for Windows (it ships OpenSSL 3.5) "
                       "or set the PQC_OPENSSL environment variable to an openssl.exe that is 3.5+.")


OPENSSL, OPENSSL_VERSION = find_openssl()
OPENSSL_DIR = str(Path(OPENSSL).parent)


def run(args, cwd=None, input_bytes=None, check=True, timeout=60):
    """Run openssl with the given arguments; return CompletedProcess (bytes)."""
    p = subprocess.run([OPENSSL, *args], cwd=cwd, input=input_bytes, capture_output=True, timeout=timeout)
    if check and p.returncode != 0:
        raise RuntimeError("openssl " + " ".join(args) + "\n" + p.stderr.decode(errors="replace"))
    return p


def text(args, cwd=None):
    return run(args, cwd=cwd).stdout.decode(errors="replace")


def find_wireshark():
    for d in [os.environ.get("ProgramFiles", r"C:\Program Files") + r"\Wireshark",
              r"C:\Program Files (x86)\Wireshark"]:
        if Path(d, "tshark.exe").exists():
            return str(Path(d, "Wireshark.exe")), str(Path(d, "tshark.exe"))
    return None, None

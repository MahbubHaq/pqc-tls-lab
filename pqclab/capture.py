"""Live packet capture with Wireshark's tshark, decoded into PQC-aware trace lines.

Two capture processes run side by side on the Npcap loopback adapter:
  * dumpcap  -> output/captures/<time>.pcapng  (open it in Wireshark afterwards)
  * tshark   -> live TLS handshake fields, streamed to the GUI
Npcap is often installed in "Administrators only" mode, so the lab must run elevated to capture.
"""
import ctypes
import subprocess
import threading
from collections import deque
from datetime import datetime
from pathlib import Path

from . import osl
from .tlsserver import KEYLOG

WIRESHARK, TSHARK = osl.find_wireshark()
DUMPCAP = str(Path(TSHARK).with_name("dumpcap.exe")) if TSHARK else None
LOOPBACK = r"\Device\NPF_Loopback"
CAPTURES = osl.OUTPUT / "captures"

GROUP_NAMES = {0x11EC: "X25519MLKEM768", 0x11EB: "SecP256r1MLKEM768", 0x11ED: "SecP384r1MLKEM1024",
               0x0200: "MLKEM512", 0x0201: "MLKEM768", 0x0202: "MLKEM1024",
               0x001D: "x25519", 0x001E: "x448", 0x0017: "secp256r1", 0x0018: "secp384r1", 0x0019: "secp521r1"}
SIG_NAMES = {0x0904: "mldsa44", 0x0905: "mldsa65", 0x0906: "mldsa87", 0x0403: "ecdsa_secp256r1_sha256",
             0x0503: "ecdsa_secp384r1_sha384", 0x0603: "ecdsa_secp521r1_sha512", 0x0807: "ed25519", 0x0808: "ed448",
             0x0804: "rsa_pss_rsae_sha256", 0x0805: "rsa_pss_rsae_sha384", 0x0401: "rsa_pkcs1_sha256"}
OID_NAMES = {"2.16.840.1.101.3.4.3.17": "ML-DSA-44", "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
             "2.16.840.1.101.3.4.3.19": "ML-DSA-87", "2.16.840.1.101.3.4.4.1": "ML-KEM-512",
             "2.16.840.1.101.3.4.4.2": "ML-KEM-768", "2.16.840.1.101.3.4.4.3": "ML-KEM-1024",
             "1.2.840.10045.4.3.2": "ecdsa-with-SHA256", "1.2.840.10045.2.1": "EC public key"}
_SLH = ["SHA2-128s", "SHA2-128f", "SHA2-192s", "SHA2-192f", "SHA2-256s", "SHA2-256f",
        "SHAKE-128s", "SHAKE-128f", "SHAKE-192s", "SHAKE-192f", "SHAKE-256s", "SHAKE-256f"]
OID_NAMES.update({f"2.16.840.1.101.3.4.3.{20 + i}": "SLH-DSA-" + n for i, n in enumerate(_SLH)})
HS_TYPES = {1: "ClientHello", 2: "ServerHello", 4: "NewSessionTicket", 8: "EncryptedExtensions",
            11: "Certificate", 13: "CertificateRequest", 15: "CertificateVerify", 20: "Finished",
            25: "CompressedCertificate"}
FIELDS = ["frame.number", "frame.time_relative", "tcp.srcport", "tcp.dstport", "tls.handshake.type",
          "tls.handshake.extensions_supported_group", "tls.handshake.extensions_key_share_group",
          "tls.handshake.extensions_key_share_key_exchange_length", "tls.handshake.sig_hash_alg",
          "x509af.algorithm.id", "tls.handshake.length", "http.request.line", "http.response.code"]


def is_admin():
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _num(v):
    v = v.strip()
    try:
        return int(v, 16) if v.lower().startswith("0x") else int(v)
    except ValueError:
        return None


def _names(raw, table):
    out = []
    for v in filter(None, raw.split(",")):
        n = _num(v)
        out.append(table.get(n, v) if n is not None else v)
    return out


def _pq(name):
    return "MLKEM" in name.upper().replace("-", "") or "MLDSA" in name.upper().replace("-", "") or "SLH" in name.upper()


def decode_line(line, port):
    f = line.rstrip("\r\n").split(";")
    if len(f) < len(FIELDS):
        return None
    d = dict(zip(FIELDS, f))
    src, dst = d["tcp.srcport"], d["tcp.dstport"]
    direction = "client → server" if dst == str(port) else "server → client"
    types = [HS_TYPES.get(_num(t), t) for t in filter(None, d["tls.handshake.type"].split(","))]
    details, pq = [], False
    if "ClientHello" in types:
        offered = _names(d["tls.handshake.extensions_supported_group"], GROUP_NAMES)
        shares = _names(d["tls.handshake.extensions_key_share_group"], GROUP_NAMES)
        sizes = d["tls.handshake.extensions_key_share_key_exchange_length"].split(",")
        sigs = _names(d["tls.handshake.sig_hash_alg"], SIG_NAMES)
        details.append("offers groups: " + ", ".join(offered))
        details.append("key share: " + ", ".join(f"{g} ({s} bytes)" for g, s in zip(shares, sizes)))
        details.append("signature algorithms: " + ", ".join(sigs[:8]) + (" …" if len(sigs) > 8 else ""))
        pq = any(_pq(x) for x in offered + sigs)
    if "ServerHello" in types:
        shares = _names(d["tls.handshake.extensions_key_share_group"], GROUP_NAMES)
        sizes = d["tls.handshake.extensions_key_share_key_exchange_length"].split(",")
        if shares:
            details.append("selected key exchange: " + ", ".join(f"{g} ({s} bytes)" for g, s in zip(shares, sizes)))
            pq = pq or any(_pq(x) for x in shares)
    if "CertificateRequest" in types:
        details.append("server asks for a client certificate (mutual TLS)")
    if "CertificateVerify" in types:
        # In a CertificateVerify the sig_hash_alg field is the scheme actually used.
        sigs = _names(d["tls.handshake.sig_hash_alg"], SIG_NAMES)
        if sigs:
            details.append("handshake signed with: " + sigs[-1])
            pq = pq or _pq(sigs[-1])
    if "Certificate" in types or "CompressedCertificate" in types:
        algs = sorted(set(OID_NAMES.get(o, o) for o in filter(None, d["x509af.algorithm.id"].split(","))))
        if algs:
            details.append("certificate algorithms: " + ", ".join(algs))
            pq = pq or any(_pq(a) for a in algs)
        elif "CompressedCertificate" in types:
            details.append("certificate is compressed (RFC 8879)")
    if d["http.request.line"] or d["http.response.code"]:
        details.append("HTTP " + (d["http.response.code"] or "request"))
    if not types and not details:
        return None
    return {"frame": d["frame.number"], "t": d["frame.time_relative"][:8], "direction": direction,
            "conn": src if dst == str(port) else dst, "messages": types, "details": details, "post_quantum": pq}


class Capture:
    def __init__(self):
        self.events = deque(maxlen=500)
        self.seq = 0
        self.proc = None
        self.dump = None
        self.file = None
        self.port = 8443
        self.error = ""

    def running(self):
        return bool(self.proc and self.proc.poll() is None)

    def start(self, port=8443):
        if not TSHARK:
            raise RuntimeError("Wireshark (tshark) was not found.")
        if not is_admin():
            raise RuntimeError("Npcap on this PC only lets administrators capture. Close the lab and start it "
                               "again with run.ps1, and approve the Windows administrator prompt.")
        self.stop()
        self.port = int(port)
        CAPTURES.mkdir(parents=True, exist_ok=True)
        KEYLOG.touch()
        self.file = CAPTURES / f"pqc-{datetime.now():%Y%m%d-%H%M%S}.pcapng"
        flt = f"tcp port {self.port}"
        flags = subprocess.CREATE_NO_WINDOW
        self.dump = subprocess.Popen([DUMPCAP, "-i", LOOPBACK, "-f", flt, "-w", str(self.file), "-q"],
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, creationflags=flags)
        args = [TSHARK, "-i", LOOPBACK, "-f", flt, "-l", "-n", "-o", f"tls.keylog_file:{KEYLOG}",
                "-d", f"tcp.port=={self.port},tls", "-Y", "tls.handshake or http",
                "-T", "fields", "-E", "separator=;", "-E", "occurrence=a", "-E", "aggregator=,"]
        for fld in FIELDS:
            args += ["-e", fld]
        self.proc = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                                     encoding="utf-8", errors="replace", creationflags=flags)
        self.error = ""
        threading.Thread(target=self._read, daemon=True).start()
        threading.Thread(target=self._read_err, daemon=True).start()
        self._add({"system": f"Capturing on the loopback adapter, port {self.port}. Saving to {self.file.name}"})

    def _add(self, ev):
        self.seq += 1
        ev["seq"] = self.seq
        self.events.append(ev)

    def _read(self):
        for line in self.proc.stdout:
            ev = decode_line(line, self.port)
            if ev:
                self._add(ev)

    def _read_err(self):
        for line in self.proc.stderr:
            if "Capturing on" not in line and line.strip():
                self.error = line.strip()

    def stop(self):
        for p in (self.proc, self.dump):
            if p and p.poll() is None:
                p.terminate()
        if self.proc:
            self._add({"system": "Capture stopped" + (f" - saved {self.file.name}" if self.file else "")})
        self.proc = self.dump = None

    def since(self, seq):
        return {"running": self.running(), "file": self.file.name if self.file else None, "error": self.error,
                "admin": is_admin(), "events": [e for e in self.events if e["seq"] > seq]}

    def open_wireshark(self, port=8443, file=None):
        if not WIRESHARK:
            raise RuntimeError("Wireshark was not found.")
        args = [WIRESHARK, "-o", f"tls.keylog_file:{KEYLOG}", "-d", f"tcp.port=={port},tls",
                "-Y", "tls.handshake or http"]
        if file:
            args += ["-r", str(CAPTURES / Path(file).name)]
        else:
            args += ["-k", "-i", LOOPBACK, "-f", f"tcp port {port}"]
        subprocess.Popen(args)


CAPTURE = Capture()

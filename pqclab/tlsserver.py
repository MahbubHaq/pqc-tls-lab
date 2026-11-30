"""A small HTTPS web server that runs TLS 1.3 on OpenSSL 3.5 (libssl-3-x64.dll) through ctypes.

Why ctypes: Python's built-in ssl module on Windows ships OpenSSL 3.0, which has no ML-KEM / ML-DSA.
This server loads the OpenSSL 3.5 libraries directly, so it can:
  * serve ML-DSA certificates (and an ECDSA certificate side by side for browsers),
  * negotiate post-quantum / hybrid key exchange groups (X25519MLKEM768, MLKEM768, ...),
  * require client certificates (mutual TLS),
  * verify PQC tokens on /api/secure,
  * write an SSLKEYLOGFILE so Wireshark can decrypt the handshake.
"""
import ctypes as C
import html
import json
import os
import socket
import struct
import threading
import time
from collections import deque
from datetime import datetime
from pathlib import Path

from . import osl, tokens

KEYLOG = osl.OUTPUT / "sslkeylog.txt"

GROUPS = ["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "MLKEM512", "MLKEM768", "MLKEM1024",
          "X25519", "secp256r1"]
PQ_GROUPS = {g for g in GROUPS if "MLKEM" in g}

_lib = None


def _load():
    global _lib
    if _lib:
        return _lib
    os.add_dll_directory(osl.OPENSSL_DIR)
    crypto = C.CDLL(str(Path(osl.OPENSSL_DIR, "libcrypto-3-x64.dll")))
    ssl = C.CDLL(str(Path(osl.OPENSSL_DIR, "libssl-3-x64.dll")))
    P, I, L, S = C.c_void_p, C.c_int, C.c_long, C.c_char_p

    def f(lib, name, res, *args):
        fn = getattr(lib, name)
        fn.restype, fn.argtypes = res, list(args)
        return fn

    class Lib:
        pass
    L_ = Lib()
    L_.OPENSSL_init_ssl = f(ssl, "OPENSSL_init_ssl", I, C.c_uint64, P)
    L_.TLS_server_method = f(ssl, "TLS_server_method", P)
    L_.SSL_CTX_new = f(ssl, "SSL_CTX_new", P, P)
    L_.SSL_CTX_free = f(ssl, "SSL_CTX_free", None, P)
    L_.SSL_CTX_ctrl = f(ssl, "SSL_CTX_ctrl", L, P, I, L, P)
    L_.SSL_CTX_use_certificate_chain_file = f(ssl, "SSL_CTX_use_certificate_chain_file", I, P, S)
    L_.SSL_CTX_use_PrivateKey_file = f(ssl, "SSL_CTX_use_PrivateKey_file", I, P, S, I)
    L_.SSL_CTX_check_private_key = f(ssl, "SSL_CTX_check_private_key", I, P)
    L_.SSL_CTX_load_verify_locations = f(ssl, "SSL_CTX_load_verify_locations", I, P, S, S)
    L_.SSL_CTX_set_verify = f(ssl, "SSL_CTX_set_verify", None, P, I, P)
    L_.KEYLOG_CB = C.CFUNCTYPE(None, P, S)
    L_.SSL_CTX_set_keylog_callback = f(ssl, "SSL_CTX_set_keylog_callback", None, P, L_.KEYLOG_CB)
    L_.SSL_new = f(ssl, "SSL_new", P, P)
    L_.SSL_free = f(ssl, "SSL_free", None, P)
    L_.SSL_set_fd = f(ssl, "SSL_set_fd", I, P, I)
    L_.SSL_accept = f(ssl, "SSL_accept", I, P)
    L_.SSL_read = f(ssl, "SSL_read", I, P, P, I)
    L_.SSL_write = f(ssl, "SSL_write", I, P, P, I)
    L_.SSL_shutdown = f(ssl, "SSL_shutdown", I, P)
    L_.SSL_get_error = f(ssl, "SSL_get_error", I, P, I)
    L_.SSL_ctrl = f(ssl, "SSL_ctrl", L, P, I, L, P)
    L_.SSL_get_version = f(ssl, "SSL_get_version", S, P)
    L_.SSL_get_current_cipher = f(ssl, "SSL_get_current_cipher", P, P)
    L_.SSL_CIPHER_get_name = f(ssl, "SSL_CIPHER_get_name", S, P)
    L_.SSL_group_to_name = f(ssl, "SSL_group_to_name", S, P, I)
    L_.SSL_get0_group_name = f(ssl, "SSL_get0_group_name", S, P)
    L_.SSL_get_signature_type_nid = f(ssl, "SSL_get_signature_type_nid", I, P, C.POINTER(I))
    L_.SSL_get_peer_signature_type_nid = f(ssl, "SSL_get_peer_signature_type_nid", I, P, C.POINTER(I))
    L_.OBJ_nid2sn = f(crypto, "OBJ_nid2sn", S, I)
    L_.SSL_get1_peer_certificate = f(ssl, "SSL_get1_peer_certificate", P, P)
    L_.SSL_get_verify_result = f(ssl, "SSL_get_verify_result", L, P)
    L_.X509_get_subject_name = f(crypto, "X509_get_subject_name", P, P)
    L_.X509_NAME_oneline = f(crypto, "X509_NAME_oneline", P, P, P, I)
    L_.X509_free = f(crypto, "X509_free", None, P)
    L_.ERR_get_error = f(crypto, "ERR_get_error", C.c_ulong)
    L_.ERR_error_string_n = f(crypto, "ERR_error_string_n", None, C.c_ulong, P, C.c_size_t)
    L_.ERR_clear_error = f(crypto, "ERR_clear_error", None)
    L_.OPENSSL_init_ssl(0, None)
    _lib = L_
    return L_


def _errors(L):
    out = []
    while True:
        e = L.ERR_get_error()
        if not e:
            break
        buf = C.create_string_buffer(256)
        L.ERR_error_string_n(e, buf, 256)
        out.append(buf.value.decode(errors="replace"))
    return "; ".join(out) or "unknown error"


SSL_CTRL_SET_GROUPS_LIST = 92
SSL_CTRL_GET_GROUPS = 90
SSL_CTRL_SET_MIN_PROTO_VERSION = 123
TLS1_3_VERSION = 0x0304
SSL_VERIFY_PEER, SSL_VERIFY_FAIL_IF_NO_PEER_CERT = 1, 2


class PQCServer:
    def __init__(self):
        self.lock = threading.Lock()
        self.events = deque(maxlen=200)
        self.running = False
        self.config = {}
        self._sock = None
        self._ctx = None
        self._keylog_cb = None
        self._bundle_dir = None

    # ---- lifecycle -------------------------------------------------------------------------------------------
    def start(self, bundle, group="X25519MLKEM768", port=8443, mtls="off", browser=True):
        if self.running:
            self.stop()
        from .generate import load_manifest
        manifest, d = load_manifest(bundle)
        L = _load()
        L.ERR_clear_error()
        ctx = L.SSL_CTX_new(L.TLS_server_method())
        L.SSL_CTX_ctrl(ctx, SSL_CTRL_SET_MIN_PROTO_VERSION, TLS1_3_VERSION, None)
        groups = [g for g in group.split(":") if g]
        if any(g not in GROUPS for g in groups):
            raise ValueError("Unknown TLS group")
        if L.SSL_CTX_ctrl(ctx, SSL_CTRL_SET_GROUPS_LIST, 0, C.c_char_p(":".join(groups).encode())) != 1:
            raise RuntimeError("Could not set TLS groups: " + _errors(L))
        # Primary certificate: ML-DSA (PQC). Secondary: ECDSA for browsers. OpenSSL picks per client.
        certs = [("server-chain.crt", "server.key")]
        if browser and (d / "browser-ecdsa.crt").exists():
            certs.append(("browser-ecdsa.crt", "browser-ecdsa.key"))
        for crt, key in certs:
            if L.SSL_CTX_use_certificate_chain_file(ctx, str(d / crt).encode()) != 1 or \
               L.SSL_CTX_use_PrivateKey_file(ctx, str(d / key).encode(), 1) != 1 or \
               L.SSL_CTX_check_private_key(ctx) != 1:
                raise RuntimeError(f"Could not load {crt}: " + _errors(L))
        if mtls in ("request", "require"):
            L.SSL_CTX_load_verify_locations(ctx, str(d / "root-ca.crt").encode(), None)
            mode = SSL_VERIFY_PEER | (SSL_VERIFY_FAIL_IF_NO_PEER_CERT if mtls == "require" else 0)
            L.SSL_CTX_set_verify(ctx, mode, None)

        KEYLOG.parent.mkdir(parents=True, exist_ok=True)

        def keylog(_ssl, line):
            with open(KEYLOG, "ab") as fh:
                fh.write(line + b"\n")
        self._keylog_cb = L.KEYLOG_CB(keylog)
        L.SSL_CTX_set_keylog_callback(ctx, self._keylog_cb)

        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        s.bind(("127.0.0.1", int(port)))
        s.listen(16)
        self._sock, self._ctx, self._bundle_dir = s, ctx, d
        self.config = {"bundle": bundle, "group": ":".join(groups), "port": int(port), "mtls": mtls,
                       "browser_cert": len(certs) > 1, "server_cert": manifest["algorithms"]["server_and_client"],
                       "audience": f"https://{manifest['common_name']}:{int(port)}",
                       "url": f"https://{manifest['common_name']}:{int(port)}/", "started": datetime.now().isoformat(timespec="seconds")}
        self.running = True
        self._log("server", f"Listening on 127.0.0.1:{port} - groups {self.config['group']}, "
                            f"certificate {self.config['server_cert']}" + (" + ECDSA (browsers)" if len(certs) > 1 else "")
                  + (f", mutual TLS {mtls}" if mtls != "off" else ""))
        threading.Thread(target=self._accept_loop, daemon=True).start()
        return self.config

    def stop(self):
        self.running = False
        if self._sock:
            try:
                self._sock.close()
            except OSError:
                pass
        self._sock = None
        self._log("server", "Stopped")

    def status(self):
        return {"running": self.running, "config": self.config if self.running else {}, "events": list(self.events)[-60:]}

    def _log(self, kind, msg, **extra):
        with self.lock:
            self.events.append(dict(time=datetime.now().strftime("%H:%M:%S"), kind=kind, msg=msg, **extra))

    # ---- connections -----------------------------------------------------------------------------------------
    def _accept_loop(self):
        while self.running:
            try:
                conn, addr = self._sock.accept()
            except OSError:
                break
            threading.Thread(target=self._handle, args=(conn, addr), daemon=True).start()

    def _handle(self, conn, addr):
        L = _load()
        conn.setblocking(True)
        conn.setsockopt(socket.SOL_SOCKET, socket.SO_RCVTIMEO, struct.pack("I", 15000))
        ssl = L.SSL_new(self._ctx)
        try:
            L.SSL_set_fd(ssl, conn.fileno())
            if L.SSL_accept(ssl) != 1:
                err = _errors(L)
                group = L.SSL_get0_group_name(ssl)
                hint = ""
                if group and "unexpected eof" in err:
                    hint = " (key exchange done; the client closed - a browser does this when it doesn't trust the certificate)"
                self._log("error", f"Handshake failed from {addr[0]}:{addr[1]}"
                                   + (f" after agreeing {group.decode()}" if group else "") + f" - {err}{hint}")
                return
            info = self._tls_info(L, ssl)
            info["client"] = f"{addr[0]}:{addr[1]}"
            req = self._read_request(L, ssl)
            if req is None:
                self._log("tls", "Handshake only (no HTTP request)", tls=info)
                return
            method, path, headers = req
            status, ctype, body = self._route(method, path, headers, info)
            head = (f"HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {len(body)}\r\n"
                    f"Connection: close\r\nX-PQC-Group: {info['group']}\r\nCache-Control: no-store\r\n\r\n").encode()
            data = head + body
            L.SSL_write(ssl, data, len(data))
            L.SSL_shutdown(ssl)
            self._log("request", f"{method} {path} -> {status.split()[0]}", tls=info)
        except Exception as e:  # keep the server alive
            self._log("error", f"{type(e).__name__}: {e}")
        finally:
            L.SSL_free(ssl)
            try:
                conn.close()
            except OSError:
                pass

    def _tls_info(self, L, ssl):
        def signame(fn):
            nid = C.c_int(0)
            if fn(ssl, C.byref(nid)) == 1 and nid.value:
                n = L.OBJ_nid2sn(nid.value)
                return {b"id-ecPublicKey": b"ecdsa", b"rsaEncryption": b"rsa"}.get(n, n)
            return None
        sig = signame(L.SSL_get_signature_type_nid)
        psig = signame(L.SSL_get_peer_signature_type_nid)
        group = (L.SSL_get0_group_name(ssl) or b"?").decode()
        n = L.SSL_ctrl(ssl, SSL_CTRL_GET_GROUPS, 0, None)
        offered = []
        if n > 0:
            arr = (C.c_int * n)()
            L.SSL_ctrl(ssl, SSL_CTRL_GET_GROUPS, 0, C.cast(arr, C.c_void_p))
            for gid in arr:
                nm = L.SSL_group_to_name(ssl, gid)
                offered.append(nm.decode() if nm else hex(gid))
        client_cert = None
        x = L.SSL_get1_peer_certificate(ssl)
        if x:
            buf = C.create_string_buffer(512)
            L.X509_NAME_oneline(L.X509_get_subject_name(x), buf, 512)
            client_cert = {"subject": buf.value.decode(errors="replace"), "verified": L.SSL_get_verify_result(ssl) == 0,
                           "signature": psig.decode() if psig else None}
            L.X509_free(x)
        return {
            "protocol": L.SSL_get_version(ssl).decode(),
            "cipher": L.SSL_CIPHER_get_name(L.SSL_get_current_cipher(ssl)).decode(),
            "group": group,
            "post_quantum_key_exchange": group in PQ_GROUPS,
            "client_offered_groups": offered,
            "server_signature": sig.decode() if sig else "?",
            "post_quantum_signature": bool(sig and b"MLDSA" in sig.upper().replace(b"-", b"")),
            "client_certificate": client_cert,
        }

    def _read_request(self, L, ssl):
        buf = b""
        chunk = C.create_string_buffer(16384)
        while b"\r\n\r\n" not in buf and len(buf) < 65536:
            n = L.SSL_read(ssl, chunk, 16384)
            if n <= 0:
                return None if not buf else self._parse(buf)
            buf += chunk.raw[:n]
        return self._parse(buf)

    @staticmethod
    def _parse(buf):
        head = buf.split(b"\r\n\r\n", 1)[0].decode("latin-1")
        lines = head.split("\r\n")
        parts = lines[0].split()
        if len(parts) < 2:
            return None
        headers = {}
        for ln in lines[1:]:
            if ":" in ln:
                k, v = ln.split(":", 1)
                headers[k.strip().lower()] = v.strip()
        return parts[0], parts[1], headers

    def _route(self, method, path, headers, info):
        path = path.split("?", 1)[0]
        if path == "/api/info":
            return "200 OK", "application/json", json.dumps(info, indent=2).encode()
        if path == "/api/secure":
            auth = headers.get("authorization", "")
            if not auth.lower().startswith("bearer "):
                return "401 Unauthorized", "application/json", json.dumps(
                    {"error": "Send 'Authorization: Bearer <token.jwt>'"}).encode()
            ok, detail = tokens.verify(auth[7:].strip(), self._bundle_dir, self.config.get("audience"))
            self._log("token", ("Token accepted: " if ok else "Token rejected: ") + (detail.get("method") or detail.get("error", "")))
            body = {"authorized": ok, "token": detail, "tls": info}
            if ok:
                body["message"] = "Hello from the post-quantum protected API."
            return ("200 OK" if ok else "401 Unauthorized"), "application/json", json.dumps(body, indent=2).encode()
        if path in ("/", "/index.html"):
            return "200 OK", "text/html; charset=utf-8", self._page(info).encode()
        return "404 Not Found", "text/plain", b"Not found"

    def _page(self, i):
        def row(k, v, good=None):
            badge = "" if good is None else (' <b class="ok">post-quantum</b>' if good else ' <b class="no">classical</b>')
            return f"<tr><th>{html.escape(k)}</th><td>{html.escape(str(v))}{badge}</td></tr>"
        cc = i["client_certificate"]
        return f"""<!doctype html><html><head><meta charset="utf-8"><title>PQC TLS server</title>
<style>body{{font-family:Segoe UI,Arial;margin:40px;background:#f6f8fb;color:#1b2430}}table{{border-collapse:collapse;background:#fff}}
th,td{{text-align:left;padding:8px 14px;border-bottom:1px solid #e3e8ef}}th{{color:#55657a;font-weight:600}}
.ok{{background:#d9f5e3;color:#11643a;padding:2px 8px;border-radius:10px;font-size:12px}}
.no{{background:#fde8e8;color:#8a1c1c;padding:2px 8px;border-radius:10px;font-size:12px}}</style></head><body>
<h1>Connected to the PQC lab web server</h1><table>
{row("Protocol", i["protocol"])}{row("Cipher", i["cipher"])}
{row("Key exchange group", i["group"], i["post_quantum_key_exchange"])}
{row("Server signature (CertificateVerify)", i["server_signature"], i["post_quantum_signature"])}
{row("Groups your client offered", ", ".join(i["client_offered_groups"]) or "-")}
{row("Client certificate", (cc["subject"] + (" (verified)" if cc["verified"] else " (NOT verified)")) if cc else "none")}
</table><p>JSON: <a href="/api/info">/api/info</a> &middot; token-protected API: <code>/api/secure</code></p></body></html>"""


SERVER = PQCServer()

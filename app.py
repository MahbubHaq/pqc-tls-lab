"""PQC TLS Lab - GUI (http://127.0.0.1:8088).

Python standard library only. Requires OpenSSL 3.5+ (Git for Windows ships it) and, for capture, Wireshark + Npcap.
"""
import json
import mimetypes
import os
import re
import sys
import threading
import traceback
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from pqclab import capture, client, generate, osl, tlsserver

GUI_PORT = int(os.environ.get("PQC_GUI_PORT", "8088"))
WEB = Path(__file__).resolve().parent / "web"
SAFE = re.compile(r"^[A-Za-z0-9._-]+$")


def meta():
    return {
        "openssl": osl.OPENSSL_VERSION,
        "openssl_path": osl.OPENSSL,
        "families": generate.FAMILIES,
        "groups": tlsserver.GROUPS,
        "pq_groups": sorted(tlsserver.PQ_GROUPS),
        "wireshark": capture.WIRESHARK,
        "admin": capture.is_admin(),
        "keylog": str(tlsserver.KEYLOG),
        "output": str(osl.OUTPUT),
    }


def bundle_files(name):
    if not SAFE.match(name):
        raise ValueError("bad bundle name")
    _, d = generate.load_manifest(name)
    return [{"name": p.name, "bytes": p.stat().st_size} for p in sorted(d.iterdir()) if p.is_file()]


def view_file(name, fname):
    if not (SAFE.match(name) and SAFE.match(fname)):
        raise ValueError("bad file name")
    d = osl.OUTPUT / name
    p = d / fname
    if not p.is_file():
        raise FileNotFoundError(fname)
    if fname.endswith(".crt") and fname not in ("server-chain.crt", "client-trust.crt"):
        return osl.text(["x509", "-in", str(p), "-noout", "-text"])
    if fname.endswith(".pub"):
        t = osl.text(["pkey", "-pubin", "-in", str(p), "-noout", "-text"])
        return t if len(t) < 20000 else t[:20000] + "\n…"
    if fname.endswith(".key"):
        return ("Private key - kept on this PC only.\n\n"
                + osl.text(["pkey", "-in", str(p), "-noout", "-text_pub"])[:8000])
    if fname == "token.jwt":
        from pqclab import tokens
        tok = p.read_text().strip()
        return json.dumps(tokens.decode(tok), indent=2) + "\n\nRaw token (" + str(len(tok)) + " characters):\n" + tok
    return p.read_text(encoding="utf-8", errors="replace")[:60000]


class Handler(BaseHTTPRequestHandler):
    server_version = "PQCLab/1.0"

    def log_message(self, *a):
        pass

    def _send(self, code, body, ctype="application/json"):
        if not isinstance(body, (bytes, bytearray)):
            body = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _json(self):
        n = int(self.headers.get("Content-Length") or 0)
        return json.loads(self.rfile.read(n) or b"{}")

    def do_GET(self):
        try:
            path = self.path.split("?", 1)[0]
            q = dict(re.findall(r"([^=&?]+)=([^&]*)", self.path.split("?", 1)[1])) if "?" in self.path else {}
            if path in ("/", "/index.html"):
                return self._send(200, (WEB / "index.html").read_bytes(), "text/html; charset=utf-8")
            if path == "/api/meta":
                return self._send(200, meta())
            if path == "/api/bundles":
                return self._send(200, generate.list_bundles())
            m = re.match(r"^/api/bundles/([^/]+)/files$", path)
            if m:
                return self._send(200, bundle_files(m.group(1)))
            m = re.match(r"^/api/bundles/([^/]+)/view/([^/]+)$", path)
            if m:
                return self._send(200, view_file(m.group(1), m.group(2)).encode(), "text/plain; charset=utf-8")
            m = re.match(r"^/download/([^/]+)/([^/]+)$", path)
            if m and SAFE.match(m.group(1)) and SAFE.match(m.group(2)):
                p = osl.OUTPUT / m.group(1) / m.group(2)
                if p.is_file():
                    self.send_response(200)
                    self.send_header("Content-Type", mimetypes.guess_type(p.name)[0] or "application/octet-stream")
                    self.send_header("Content-Disposition", f'attachment; filename="{p.name}"')
                    self.send_header("Content-Length", str(p.stat().st_size))
                    self.end_headers()
                    self.wfile.write(p.read_bytes())
                    return
            if path == "/api/server/status":
                return self._send(200, tlsserver.SERVER.status())
            if path == "/api/capture/events":
                return self._send(200, capture.CAPTURE.since(int(q.get("since", 0))))
            return self._send(404, {"error": "not found"})
        except Exception as e:
            return self._send(400, {"error": str(e)})

    def do_POST(self):
        # JSON only: a cross-site HTML form cannot send application/json, which blocks drive-by requests.
        if not (self.headers.get("Content-Type") or "").startswith("application/json"):
            return self._send(415, {"error": "JSON required"})
        try:
            body = self._json()
            path = self.path
            if path == "/api/generate":
                return self._send(200, generate.generate(body))
            if path == "/api/server/start":
                cfg = tlsserver.SERVER.start(body["bundle"], group=":".join(body.get("groups") or ["X25519MLKEM768"]),
                                             port=int(body.get("port") or 8443), mtls=body.get("mtls", "off"),
                                             browser=bool(body.get("browser", True)))
                return self._send(200, cfg)
            if path == "/api/server/stop":
                tlsserver.SERVER.stop()
                return self._send(200, {"ok": True})
            if path == "/api/client/test":
                port = tlsserver.SERVER.config.get("port", 8443) if tlsserver.SERVER.running else 8443
                return self._send(200, client.run_test(body["bundle"], group=body.get("group", "X25519MLKEM768"),
                                                       path=body.get("path", "/api/secure"),
                                                       use_token=bool(body.get("token", True)),
                                                       use_client_cert=bool(body.get("client_cert", False)),
                                                       sigalgs=body.get("sigalgs", "pqc"), port=port))
            if path == "/api/capture/start":
                capture.CAPTURE.start(port=int(body.get("port") or 8443))
                return self._send(200, {"ok": True})
            if path == "/api/capture/stop":
                capture.CAPTURE.stop()
                return self._send(200, {"ok": True})
            if path == "/api/wireshark":
                capture.CAPTURE.open_wireshark(port=int(body.get("port") or 8443), file=body.get("file"))
                return self._send(200, {"ok": True})
            if path == "/api/browser":
                url = tlsserver.SERVER.config.get("url") if tlsserver.SERVER.running else None
                if not url:
                    raise RuntimeError("Start the web server first.")
                webbrowser.open(url)
                return self._send(200, {"ok": True, "url": url})
            if path == "/api/openfolder":
                os.startfile(str(osl.OUTPUT / body["bundle"]) if SAFE.match(body.get("bundle", "")) else str(osl.OUTPUT))
                return self._send(200, {"ok": True})
            return self._send(404, {"error": "not found"})
        except Exception as e:
            traceback.print_exc()
            return self._send(400, {"error": str(e)})


def main():
    osl.OUTPUT.mkdir(exist_ok=True)
    httpd = ThreadingHTTPServer(("127.0.0.1", GUI_PORT), Handler)
    url = f"http://127.0.0.1:{GUI_PORT}/"
    print(f"PQC TLS Lab is running at {url}")
    print(f"OpenSSL: {osl.OPENSSL_VERSION}  ({osl.OPENSSL})")
    print("Administrator (needed for packet capture):", "yes" if capture.is_admin() else "no")
    print("Press Ctrl+C to stop.")
    if "--no-browser" not in sys.argv:
        threading.Timer(1.0, lambda: webbrowser.open(url)).start()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        capture.CAPTURE.stop()
        tlsserver.SERVER.stop()


if __name__ == "__main__":
    main()

"""Test client: OpenSSL 3.5 s_client sends a real HTTPS request to the lab server."""
import re
import subprocess

from . import osl
from .tlsserver import KEYLOG


SIGALG_PROFILES = {
    # A PQC-capable client: offers ML-DSA first, so the server answers with its ML-DSA certificate.
    # (RSA is left out: with OpenSSL 3.5.9, offering rsa_pss_* together with X25519MLKEM768 made the
    #  server reject ML-DSA with "no suitable signature algorithm".)
    "pqc": "mldsa65:mldsa87:mldsa44:ecdsa_secp256r1_sha256:ecdsa_secp384r1_sha384:ed25519",
    # Behaves like today's browsers: no ML-DSA, so the server falls back to its ECDSA certificate.
    "classical": "ecdsa_secp256r1_sha256:ecdsa_secp384r1_sha384:ed25519",
}


def run_test(bundle, group="X25519MLKEM768", path="/api/secure", use_token=True, use_client_cert=False,
             port=8443, host="localhost", sigalgs="pqc"):
    sigalgs = SIGALG_PROFILES.get(sigalgs, sigalgs)
    from .generate import load_manifest
    manifest, d = load_manifest(bundle)
    # Trust the PQC root CA, plus the self-signed browser certificate (used when the client offers no ML-DSA).
    trust = d / "client-trust.crt"
    trust.write_bytes((d / "root-ca.crt").read_bytes() +
                      ((d / "browser-ecdsa.crt").read_bytes() if (d / "browser-ecdsa.crt").exists() else b""))
    args = [osl.OPENSSL, "s_client", "-connect", f"127.0.0.1:{port}", "-servername", host, "-tls1_3",
            "-groups", group, "-CAfile", str(trust), "-verify_return_error", "-ign_eof",
            "-keylogfile", str(KEYLOG)]
    if sigalgs:
        args += ["-sigalgs", sigalgs]
    if use_client_cert and (d / "client.crt").exists():
        args += ["-cert", str(d / "client.crt"), "-key", str(d / "client.key")]
    headers = [f"GET {path} HTTP/1.1", f"Host: {host}:{port}", "User-Agent: openssl-s_client-pqc-lab", "Connection: close"]
    if use_token and (d / "token.jwt").exists():
        headers.append("Authorization: Bearer " + (d / "token.jwt").read_text().strip())
    req = ("\r\n".join(headers) + "\r\n\r\n").encode()
    shown = " ".join(a if " " not in a else f'"{a}"' for a in args).replace(osl.OPENSSL, "openssl")
    try:
        p = subprocess.run(args, input=req, capture_output=True, timeout=30)
    except subprocess.TimeoutExpired:
        return {"ok": False, "command": shown, "error": "Timed out - is the server running?"}
    out = p.stdout.decode(errors="replace")
    err = p.stderr.decode(errors="replace")

    def grab(pat):
        m = re.search(pat, out)
        v = m.group(1).strip() if m else None
        return None if v in ("<NULL>", "(NONE)", "") else v
    body = out.split("\r\n\r\n", 1)[1] if "\r\n\r\n" in out else ""
    status = grab(r"(HTTP/1\.1 \d+ [^\r\n]*)")
    return {
        "ok": p.returncode == 0 and bool(status),
        "command": shown,
        "group": grab(r"Negotiated TLS1\.3 group:\s*(\S+)") or grab(r"(?:Peer|Server) Temp Key:\s*([^,\r\n]+)"),
        "peer_signature": grab(r"Peer signature type:\s*(\S+)"),
        "protocol_cipher": grab(r"(New, TLSv1\.3, Cipher is \S+)"),
        "verification": grab(r"Verification:\s*(.+)") or grab(r"Verify return code:\s*(.+)"),
        "server_cert_bytes": grab(r"read (\d+) bytes and written"),
        "http_status": status,
        "body": body[:4000],
        "stderr": err.strip()[-1500:] if p.returncode else "",
    }

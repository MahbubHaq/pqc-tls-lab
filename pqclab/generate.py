"""Generate a PQC bundle: CA, server/client certificates, keys and a token.

Algorithm families
  ML-DSA  (FIPS 204)  - signatures. Used for the CA, server, client and token.
  SLH-DSA (FIPS 205)  - hash-based signatures. Used for the offline root CA and the token.
                        TLS 1.3 in OpenSSL 3.5 cannot use SLH-DSA for the handshake signature,
                        so the server/client leaf keys are ML-DSA-65, signed by the SLH-DSA root.
  ML-KEM  (FIPS 203)  - key encapsulation (cannot sign). The CA/leafs use ML-DSA-65; an ML-KEM
                        key pair and an ML-KEM certificate are issued, and the token is protected
                        with a secret encapsulated to the server's ML-KEM public key.
TLS key exchange (X25519MLKEM768, MLKEM768, ...) is chosen when the server starts.
"""
import json
import re
import time
from datetime import datetime
from pathlib import Path

from . import osl, tokens

FAMILIES = {
    "ML-DSA": ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"],
    "SLH-DSA": ["SLH-DSA-SHA2-128s", "SLH-DSA-SHA2-128f", "SLH-DSA-SHA2-192s", "SLH-DSA-SHA2-256s",
                "SLH-DSA-SHAKE-128s", "SLH-DSA-SHAKE-128f"],
    "ML-KEM": ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"],
}
TLS_LEAF_DEFAULT = "ML-DSA-65"


def _safe(s, default="bundle"):
    s = re.sub(r"[^A-Za-z0-9._-]+", "-", (s or "").strip()).strip("-.")
    return s[:60] or default


def _subj(cn, org, country):
    def esc(v):
        return v.replace("\\", "\\\\").replace("/", "\\/").replace("=", "\\=")
    parts = []
    if country:
        parts.append("C=" + esc(country[:2].upper()))
    if org:
        parts.append("O=" + esc(org))
    parts.append("CN=" + esc(cn))
    return "/" + "/".join(parts)


def _san_line(sans):
    items = []
    for s in sans:
        s = s.strip()
        if not s:
            continue
        if re.fullmatch(r"[0-9.]+|[0-9a-fA-F:]+:[0-9a-fA-F:]*", s):
            items.append("IP:" + s)
        else:
            items.append("DNS:" + s)
    return ",".join(items)


def _ext(path, lines):
    Path(path).write_text("\n".join(lines) + "\n", encoding="ascii")
    return str(path)


def _key(alg, path):
    osl.run(["genpkey", "-algorithm", alg, "-out", str(path)])
    osl.run(["pkey", "-in", str(path), "-pubout", "-out", str(path).replace(".key", ".pub")])


def _leaf(d, name, alg, subj, ca, days, ext_lines):
    key = d / f"{name}.key"
    _key(alg, key)
    osl.run(["req", "-new", "-key", str(key), "-subj", subj, "-out", str(d / f"{name}.csr")])
    ext = _ext(d / f"{name}.ext", ext_lines)
    osl.run(["x509", "-req", "-in", str(d / f"{name}.csr"), "-CA", str(d / f"{ca}.crt"), "-CAkey",
             str(d / f"{ca}.key"), "-days", str(days), "-extfile", ext, "-out", str(d / f"{name}.crt")])
    (d / f"{name}.csr").unlink()
    (d / f"{name}.ext").unlink()


def describe_cert(path):
    t = osl.text(["x509", "-in", str(path), "-noout", "-subject", "-issuer", "-enddate", "-text"])
    def grab(label):
        m = re.search(label + r":\s*(.+)", t)
        return m.group(1).strip() if m else ""
    return {
        "subject": grab("subject"),
        "issuer": grab("issuer"),
        "not_after": grab("notAfter"),
        "public_key_algorithm": grab("Public Key Algorithm"),
        "signature_algorithm": grab("Signature Algorithm"),
        "size_bytes": Path(path).stat().st_size,
    }


def generate(form):
    """form: dict of strings from the GUI. Returns the manifest dict."""
    family = form.get("family", "ML-DSA")
    if family not in FAMILIES:
        raise ValueError("Unknown algorithm family")
    variant = form.get("variant") or FAMILIES[family][1 if family != "SLH-DSA" else 0]
    if variant not in FAMILIES[family]:
        raise ValueError(f"{variant} is not part of {family}")
    cn = (form.get("cn") or "localhost").strip()
    org = (form.get("org") or "PQC Lab").strip()
    country = (form.get("country") or "US").strip()
    days = max(1, min(3650, int(form.get("days") or 90)))
    sans = [s for s in re.split(r"[,\s]+", form.get("sans") or "localhost,127.0.0.1") if s]
    if cn not in sans:
        sans.insert(0, cn)
    want_client = form.get("client_cert") == "on"
    want_browser = form.get("browser_cert") == "on"

    name = _safe(form.get("bundle") or f"{variant}-{datetime.now():%Y%m%d-%H%M%S}")
    d = osl.OUTPUT / name
    if d.exists():
        name = f"{name}-{int(time.time())}"
        d = osl.OUTPUT / name
    d.mkdir(parents=True)

    # Which key types go where
    if family == "ML-DSA":
        root_alg = leaf_alg = token_alg = variant
    elif family == "SLH-DSA":
        root_alg, leaf_alg, token_alg = variant, TLS_LEAF_DEFAULT, variant
    else:  # ML-KEM
        root_alg = leaf_alg = TLS_LEAF_DEFAULT
        token_alg = variant

    t0 = time.perf_counter()
    # 1. Root CA (self-signed)
    _key(root_alg, d / "root-ca.key")
    osl.run(["req", "-x509", "-new", "-key", str(d / "root-ca.key"), "-subj", _subj(f"{org} PQC Root CA", org, country),
             "-days", str(max(days, 3650)),
             "-addext", "basicConstraints=critical,CA:TRUE",
             "-addext", "keyUsage=critical,keyCertSign,cRLSign",
             "-addext", "subjectKeyIdentifier=hash",
             "-out", str(d / "root-ca.crt")])

    # 2. Server certificate
    _leaf(d, "server", leaf_alg, _subj(cn, org, country), "root-ca", days, [
        "basicConstraints=critical,CA:FALSE",
        "keyUsage=critical,digitalSignature",
        "extendedKeyUsage=serverAuth",
        "subjectAltName=" + _san_line(sans),
        "authorityKeyIdentifier=keyid",
    ])
    (d / "server-chain.crt").write_bytes((d / "server.crt").read_bytes() + (d / "root-ca.crt").read_bytes())

    # 3. Client certificate (mutual TLS)
    if want_client:
        _leaf(d, "client", leaf_alg, _subj(f"{cn}-client", org, country), "root-ca", days, [
            "basicConstraints=critical,CA:FALSE",
            "keyUsage=critical,digitalSignature",
            "extendedKeyUsage=clientAuth",
            "authorityKeyIdentifier=keyid",
        ])

    # 4. Browser-compatible certificate (ECDSA P-256) - browsers do not accept ML-DSA certificates yet,
    #    but they do use the hybrid X25519MLKEM768 key exchange.
    if want_browser:
        osl.run(["genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", str(d / "browser-ecdsa.key")])
        osl.run(["req", "-x509", "-new", "-key", str(d / "browser-ecdsa.key"), "-subj", _subj(cn, org, country),
                 "-days", str(min(days, 397)),
                 "-addext", "basicConstraints=critical,CA:FALSE",
                 "-addext", "keyUsage=critical,digitalSignature",
                 "-addext", "extendedKeyUsage=serverAuth",
                 "-addext", "subjectAltName=" + _san_line(sans),
                 "-out", str(d / "browser-ecdsa.crt")])

    # 5. ML-KEM key pair + KEM certificate (public key certified by the CA; KEM keys cannot self-sign)
    if family == "ML-KEM":
        _key(variant, d / "server-kem.key")
        ext = _ext(d / "kem.ext", ["basicConstraints=critical,CA:FALSE", "keyUsage=critical,keyEncipherment",
                                   "subjectAltName=" + _san_line(sans), "authorityKeyIdentifier=keyid"])
        osl.run(["x509", "-new", "-subj", _subj(f"{cn} KEM", org, country), "-force_pubkey", str(d / "server-kem.pub"),
                 "-CA", str(d / "root-ca.crt"), "-CAkey", str(d / "root-ca.key"), "-days", str(days),
                 "-extfile", ext, "-out", str(d / "server-kem.crt")])
        (d / "kem.ext").unlink()

    # 6. Token
    claims = {
        "iss": f"{org} PQC Lab",
        "sub": (form.get("token_sub") or "lab-user").strip(),
        "aud": f"https://{cn}:8443",
        "scope": (form.get("token_scope") or "read:secure").strip(),
    }
    ttl = max(1, min(60 * 24 * 30, int(form.get("token_ttl") or 60)))
    if family == "ML-KEM":
        tok = tokens.make_kem_token(d, variant, claims, ttl)
    else:
        _key(token_alg, d / "token-signer.key")
        tok = tokens.make_signed_token(d, token_alg, claims, ttl)
    (d / "token.jwt").write_text(tok, encoding="ascii")
    (d / "token-decoded.json").write_text(json.dumps(tokens.decode(tok), indent=2), encoding="utf-8")

    elapsed = time.perf_counter() - t0
    manifest = {
        "bundle": name,
        "created": datetime.now().isoformat(timespec="seconds"),
        "openssl": osl.OPENSSL_VERSION,
        "family": family,
        "variant": variant,
        "algorithms": {"root_ca": root_alg, "server_and_client": leaf_alg, "token": token_alg},
        "common_name": cn,
        "sans": sans,
        "days": days,
        "generation_seconds": round(elapsed, 2),
        "certificates": {p.name: describe_cert(p) for p in sorted(d.glob("*.crt")) if p.name != "server-chain.crt"},
        "files": {p.name: p.stat().st_size for p in sorted(d.iterdir())},
    }
    if family == "SLH-DSA":
        manifest["note"] = ("SLH-DSA signs the offline root CA and the token. OpenSSL 3.5 TLS 1.3 handshakes "
                            "support ML-DSA signatures only, so the server/client keys are ML-DSA-65.")
    if family == "ML-KEM":
        manifest["note"] = ("ML-KEM cannot sign, so certificates are signed with ML-DSA-65. The server's ML-KEM key "
                            "is certified in server-kem.crt and protects the token (KEM + HMAC). Choose an ML-KEM "
                            "TLS group (e.g. X25519MLKEM768 or MLKEM768) when you start the server.")
    (d / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    manifest["files"]["manifest.json"] = (d / "manifest.json").stat().st_size
    return manifest


def list_bundles():
    out = []
    if osl.OUTPUT.exists():
        for d in sorted(osl.OUTPUT.iterdir(), key=lambda p: p.stat().st_mtime, reverse=True):
            m = d / "manifest.json"
            if m.exists():
                try:
                    out.append(json.loads(m.read_text(encoding="utf-8")))
                except Exception:
                    pass
    return out


def load_manifest(name):
    d = osl.OUTPUT / _safe(name)
    return json.loads((d / "manifest.json").read_text(encoding="utf-8")), d

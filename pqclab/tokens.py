"""PQC tokens (JWT format) for the lab.

Signed tokens (ML-DSA / SLH-DSA)
    header.payload.signature  -  "alg" is the algorithm name, e.g. "ML-DSA-65"
    (names follow the IETF JOSE drafts for post-quantum signatures).

ML-KEM tokens
    ML-KEM cannot sign, so the issuer encapsulates a fresh secret to the server's ML-KEM public key.
    The ciphertext travels in the header ("kem_ct"); the token is authenticated with HMAC-SHA256 under
    that secret. Only the holder of the ML-KEM private key (the server) can recover the secret and
    verify the token.  alg = "ML-KEM-768+HS256" (lab construction, not a standard).
"""
import base64
import hashlib
import hmac
import json
import tempfile
import time
import uuid
from pathlib import Path

from . import osl


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def unb64u(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def _claims(claims, ttl_min):
    now = int(time.time())
    c = dict(claims)
    c.update({"iat": now, "nbf": now, "exp": now + ttl_min * 60, "jti": str(uuid.uuid4())})
    return c


def make_signed_token(d: Path, alg, claims, ttl_min):
    header = {"alg": alg, "typ": "JWT", "kid": "token-signer"}
    signing_input = b64u(json.dumps(header, separators=(",", ":")).encode()) + "." + \
        b64u(json.dumps(_claims(claims, ttl_min), separators=(",", ":")).encode())
    with tempfile.TemporaryDirectory() as td:
        msg, sig = Path(td, "m"), Path(td, "s")
        msg.write_bytes(signing_input.encode("ascii"))
        osl.run(["pkeyutl", "-sign", "-rawin", "-inkey", str(d / "token-signer.key"), "-in", str(msg), "-out", str(sig)])
        return signing_input + "." + b64u(sig.read_bytes())


def make_kem_token(d: Path, kem_alg, claims, ttl_min):
    with tempfile.TemporaryDirectory() as td:
        ct, ss = Path(td, "ct"), Path(td, "ss")
        osl.run(["pkeyutl", "-encap", "-pubin", "-inkey", str(d / "server-kem.pub"), "-out", str(ct), "-secret", str(ss)])
        header = {"alg": f"{kem_alg}+HS256", "typ": "JWT", "kid": "server-kem", "kem_ct": b64u(ct.read_bytes())}
        signing_input = b64u(json.dumps(header, separators=(",", ":")).encode()) + "." + \
            b64u(json.dumps(_claims(claims, ttl_min), separators=(",", ":")).encode())
        mac = hmac.new(ss.read_bytes(), signing_input.encode("ascii"), hashlib.sha256).digest()
        return signing_input + "." + b64u(mac)


def decode(token):
    h, p, s = token.split(".")
    header = json.loads(unb64u(h))
    if "kem_ct" in header:
        header = dict(header, kem_ct=f"<{len(unb64u(header['kem_ct']))} bytes of ML-KEM ciphertext>")
    return {"header": header, "payload": json.loads(unb64u(p)), "signature_bytes": len(unb64u(s))}


def verify(token, bundle_dir: Path, audience=None):
    """Return (ok, detail dict)."""
    try:
        h, p, s = token.strip().split(".")
        header, payload, sig = json.loads(unb64u(h)), json.loads(unb64u(p)), unb64u(s)
    except Exception:
        return False, {"error": "Token is not in header.payload.signature format"}
    alg = header.get("alg", "")
    signing_input = (h + "." + p).encode("ascii")
    detail = {"alg": alg, "sub": payload.get("sub"), "scope": payload.get("scope"), "signature_bytes": len(sig)}
    now = int(time.time())
    if payload.get("exp", 0) < now:
        return False, dict(detail, error="Token has expired")
    if audience and payload.get("aud") != audience:
        return False, dict(detail, error=f"Wrong audience (expected {audience})")
    with tempfile.TemporaryDirectory() as td:
        if alg.endswith("+HS256") and "kem_ct" in header:
            ct, ss = Path(td, "ct"), Path(td, "ss")
            ct.write_bytes(unb64u(header["kem_ct"]))
            r = osl.run(["pkeyutl", "-decap", "-inkey", str(bundle_dir / "server-kem.key"), "-in", str(ct),
                         "-secret", str(ss)], check=False)
            if r.returncode != 0:
                return False, dict(detail, error="ML-KEM decapsulation failed")
            good = hmac.compare_digest(hmac.new(ss.read_bytes(), signing_input, hashlib.sha256).digest(), sig)
            detail["method"] = "ML-KEM decapsulation with the server's private key, then HMAC-SHA256"
            return good, detail if good else dict(detail, error="HMAC does not match")
        pub = bundle_dir / "token-signer.pub"
        if not pub.exists():
            return False, dict(detail, error="This bundle has no token-signer.pub")
        msg, sf = Path(td, "m"), Path(td, "s")
        msg.write_bytes(signing_input)
        sf.write_bytes(sig)
        r = osl.run(["pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", str(pub), "-in", str(msg), "-sigfile", str(sf)],
                    check=False)
        detail["method"] = f"{alg} signature verified with token-signer.pub"
        return r.returncode == 0, detail if r.returncode == 0 else dict(detail, error="Signature is not valid")

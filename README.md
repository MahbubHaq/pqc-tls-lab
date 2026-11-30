# PQC TLS Lab

A local lab that runs on Windows for the three NIST post-quantum algorithms:

| Algorithm | Standard | Used in this lab for |
|---|---|---|
| **ML-KEM** (512 / 768 / 1024) | FIPS 203 | TLS 1.3 key exchange (`X25519MLKEM768`, `MLKEM768`, …), an ML-KEM certificate, and KEM-protected tokens |
| **ML-DSA** (44 / 65 / 87) | FIPS 204 | CA, server and client certificates, TLS handshake signatures, signed tokens |
| **SLH-DSA** (SHA2/SHAKE 128s…256s) | FIPS 205 | Offline root CA and signed tokens |

The lab follows a five-step flow:

1. **Generate:** a form takes your details and creates a root CA, server certificate, client certificate (for mutual TLS), keys and a token.
2. **Files:** view each certificate, key or token as text, or download it.
3. **Web server:** an HTTPS server on TLS 1.3 / OpenSSL 3.5 serves the generated certificate. It accepts only the key exchange groups you choose, and `/api/secure` requires the token.
4. **Test client:** OpenSSL 3.5 `s_client` sends real HTTPS requests. You can also use your web browser.
5. **Live trace:** Wireshark/tshark captures the traffic live and labels the PQC algorithm in each handshake message.

Everything runs on your PC: nothing is downloaded, and no cloud resources are used.

![Web server screen](docs/images/gui-srv.png)

![Wireshark showing the X25519MLKEM768 key share](docs/images/wireshark-keyshare.png)

## Requirements (already on this PC)

- **Git for Windows**, which ships **OpenSSL 3.5** with ML-KEM, ML-DSA and SLH-DSA. To use a different OpenSSL 3.5+, set `PQC_OPENSSL` to the path of its `openssl.exe`.
- **Python 3.10+**. The lab uses only the standard library.
- **Wireshark 4.4+ with Npcap**, including loopback capture. Wireshark 4.6 decodes `X25519MLKEM768` and `mldsa65` by name.

## Start

```powershell
cd C:\pqc-tls-lab
.\run.ps1
```

`run.ps1` asks Windows for administrator rights. On this PC, Npcap is set to "administrators only", so packet capture needs them. The GUI then opens at **http://127.0.0.1:8088**.

If you don't need packet capture, run `.\run.ps1 -NoAdmin` instead.

## Demo script (about 5 minutes)

1. **Generate:** choose **ML-DSA → ML-DSA-65** and click **Generate files**. Note the certificate sizes: about 7.8 KB for ML-DSA, compared with about 0.8 KB for ECDSA.
2. **Web server:** keep the PQC groups ticked, set Mutual TLS to **Request**, then click **Start server**.
3. **Live trace:** click **Start live trace** (or **Open Wireshark (live)**).
4. **Test client:** tick **Present the client certificate** and click **Run every PQC group**. The trace shows:
   - `ClientHello`: key share `X25519MLKEM768 (1216 bytes)`, signature algorithms `mldsa65, …`
   - `ServerHello`: selected `X25519MLKEM768 (1120 bytes)`
   - `Certificate`: `ML-DSA-65`. Decrypted with the key log file.
   - `CertificateVerify`: `handshake signed with mldsa65`
   - `CompressedCertificate` from the client: mutual TLS with ML-DSA
5. **Browser:** click **Open in browser**. Browsers use hybrid **X25519MLKEM768** key exchange but don't accept ML-DSA certificates yet, so the server gives them its ECDSA certificate. You'll see a certificate warning because the lab certificate isn't trusted. Continue past it, and the page shows the PQC key exchange.
6. **Different algorithms:** generate an **SLH-DSA** bundle (SLH-DSA root, about 14 KB certificates) and an **ML-KEM** bundle (ML-KEM certificate and KEM-protected token), then repeat.

## Files in a bundle (`output\<bundle>\`)

| File | What it is |
|---|---|
| `root-ca.crt / .key` | Root CA (ML-DSA, or SLH-DSA for the SLH-DSA family) |
| `server.crt / .key`, `server-chain.crt` | Server certificate (ML-DSA) and chain |
| `client.crt / .key` | Client certificate for mutual TLS |
| `browser-ecdsa.crt / .key` | Self-signed ECDSA P-256 certificate for browsers |
| `server-kem.crt / .key / .pub` | ML-KEM key pair, plus a certificate for it signed by the CA (ML-KEM family only) |
| `token.jwt`, `token-decoded.json` | The token (see below) |
| `token-signer.key / .pub` | Token signing key (ML-DSA / SLH-DSA families) |
| `manifest.json` | Algorithms, sizes and certificate details |

`output\sslkeylog.txt` holds the TLS key log. Wireshark uses it to decrypt the handshake. `output\captures\*.pcapng` holds the saved captures.

## Tokens

- **ML-DSA / SLH-DSA:** a JWT signed with the PQC algorithm, for example `"alg": "ML-DSA-65"`. Algorithm names follow the IETF JOSE drafts.
- **ML-KEM:** ML-KEM can't sign. Instead, the issuer encapsulates a fresh secret to the server's ML-KEM public key. The resulting ciphertext goes in the header (`kem_ct`, 1,088 bytes for ML-KEM-768), and the token is protected with HMAC-SHA256 under that secret. Only the server, which holds the ML-KEM private key, can verify it. This construction is for the lab only and isn't a standard.

The server checks the signature or HMAC, the expiry time and the audience.

## Command line (without the GUI)

```powershell
# HTTPS request with hybrid PQC key exchange, ML-DSA, mutual TLS and the token
$b = "output\demo-mldsa87"
"GET /api/secure HTTP/1.1`r`nHost: localhost`r`nAuthorization: Bearer $(Get-Content $b\token.jwt)`r`nConnection: close`r`n`r`n" |
  openssl s_client -connect 127.0.0.1:8443 -tls1_3 -groups X25519MLKEM768 -sigalgs mldsa87:mldsa65:ecdsa_secp256r1_sha256 `
    -CAfile $b\root-ca.crt -cert $b\client.crt -key $b\client.key -ign_eof
```

Useful Wireshark display filters:

- `tls.handshake.extensions_key_share_group == 0x11ec`: X25519MLKEM768
- `tls.handshake.sig_hash_alg == 0x0905`: mldsa65

## How it works

- `pqclab\generate.py`: generates the bundle using the `openssl` command (genpkey, req, x509, pkeyutl).
- `pqclab\tlsserver.py`: the HTTPS server. Python's built-in `ssl` module on Windows uses OpenSSL 3.0, which has no PQC, so the server calls OpenSSL 3.5's `libssl-3-x64.dll` directly through `ctypes`. It supports two certificates (ML-DSA, plus ECDSA for browsers), a chosen list of groups, mutual TLS, key logging and token checks.
- `pqclab\client.py`: the `s_client` test runner.
- `pqclab\capture.py`: runs `dumpcap` (which saves the pcapng file) and `tshark` (which supplies the live fields), and decodes groups, signature schemes and certificate OIDs into readable lines.
- `app.py` + `web\index.html`: the GUI.

## Known limits

- **TLS signatures:** OpenSSL 3.5 supports ML-DSA in TLS 1.3 but not SLH-DSA. That's why SLH-DSA is used for the root CA and the token.
- **Browsers:** Chrome, Edge and Firefox use ML-KEM hybrid key exchange, but they can't verify ML-DSA certificates yet.
- **OpenSSL quirk:** with OpenSSL 3.5.9, a client that offers `rsa_pss_*` signature algorithms together with `X25519MLKEM768` caused the server to reject ML-DSA. The lab's PQC client profile leaves RSA out for this reason.
- **Lab use only:** private keys are stored unencrypted in `output\`. Don't reuse them anywhere else.

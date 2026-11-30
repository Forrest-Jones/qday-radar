"""Post-quantum exposure scanner for TLS and SSH endpoints you own or operate.

What it does: performs ONE ordinary handshake per endpoint - exactly what a browser or an
`ssh` client does when it connects - and reads the public algorithm choices. It never sends
credentials, never scans port ranges, and never attempts exploitation. Only point it at
hosts you own/operate or public services you are already allowed to connect to.

What it reports: whether traffic recorded today could be decrypted later by a
cryptographically relevant quantum computer ("harvest now, decrypt later"), and whether the
certificate/host key is breakable by Shor's algorithm, mapped to NIST FIPS 203 (ML-KEM),
FIPS 204 (ML-DSA) and FIPS 205 (SLH-DSA) migration steps.
"""
from __future__ import annotations

import re
import shutil
import socket
import ssl
import struct
import subprocess
from datetime import datetime, timezone

PQ_TLS_GROUPS = {
    "x25519mlkem768", "secp256r1mlkem768", "secp384r1mlkem1024", "mlkem512", "mlkem768", "mlkem1024",
    "x25519kyber768draft00", "x25519kyber768", "p256kyber768draft00",
}
PQ_SSH_KEX = {"mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com",
              "mlkem768nistp256-sha256", "mlkem1024nistp384-sha384"}
PQ_SIG_HINTS = ("ml-dsa", "mldsa", "slh-dsa", "slhdsa", "dilithium", "sphincs", "falcon", "fn-dsa")

OFFER_GROUPS = "X25519MLKEM768:SecP256r1MLKEM768:X25519:secp256r1:secp384r1"


# ----------------------------------------------------------------------------- classification
def classify_group(group: str | None) -> dict:
    if not group:
        return {"name": None, "pq": None, "status": "unknown",
                "detail": "Key-exchange group not visible (needs OpenSSL >= 3.5 on the scanning machine)."}
    g = group.lower().replace("_", "").replace("-", "")
    if g in PQ_TLS_GROUPS or "mlkem" in g or "kyber" in g:
        return {"name": group, "pq": True, "status": "safe",
                "detail": "Hybrid post-quantum key exchange (ML-KEM, FIPS 203). Recorded traffic stays confidential even against a future quantum computer."}
    return {"name": group, "pq": False, "status": "exposed",
            "detail": "Classical (EC)DH key exchange. Traffic recorded today can be decrypted once a cryptographically relevant quantum computer exists (Shor). Enable X25519MLKEM768."}


def classify_key(key_type: str | None, bits: int | None) -> dict:
    if not key_type:
        return {"status": "unknown", "detail": "No certificate/host key information."}
    kt = key_type.lower()
    if any(h in kt for h in PQ_SIG_HINTS):
        return {"status": "safe", "detail": f"{key_type}: post-quantum signature (FIPS 204/205)."}
    if kt.startswith("rsa") and bits and bits < 2048:
        return {"status": "weak", "detail": f"RSA-{bits}: weak even classically. Replace now."}
    return {"status": "shor", "detail": f"{key_type}{'-' + str(bits) if bits else ''}: breakable by Shor's algorithm. Impersonation risk only AFTER Q-day (not retroactive), so plan an ML-DSA migration as CAs and browsers ship it."}


def classify_cipher(cipher: str | None) -> dict:
    if not cipher:
        return {"status": "unknown", "detail": ""}
    c = cipher.upper().replace("-", "_")
    if "AES_256" in c or "AES256" in c or "CHACHA20" in c:
        return {"status": "safe", "detail": f"{cipher}: 256-bit symmetric security; Grover leaves ~128-bit, which is fine."}
    if "AES_128" in c or "AES128" in c:
        return {"status": "ok", "detail": f"{cipher}: AES-128 is still accepted by NIST against Grover (impractical at scale); prefer AES-256 for decades-long secrets."}
    return {"status": "weak", "detail": f"{cipher}: legacy cipher; replace."}


def classify_ssh_kex(kex_list: list[str]) -> dict:
    pq = [k for k in kex_list if k in PQ_SSH_KEX or "mlkem" in k or "sntrup" in k]
    if pq:
        return {"status": "safe", "pq_algorithms": pq,
                "detail": f"Server offers post-quantum hybrid key exchange ({', '.join(pq)}). Clients on OpenSSH >= 9.0 use it by default."}
    return {"status": "exposed", "pq_algorithms": [],
            "detail": "Only classical key exchange offered - recorded SSH sessions are harvest-now-decrypt-later exposed. Upgrade to OpenSSH >= 9.9 (mlkem768x25519-sha256)."}


def grade(findings: dict) -> tuple[str, int]:
    """A..F with a 0-100 score. KEX dominates because it is the retroactive (HNDL) risk."""
    score = 100
    kex = findings.get("kex", {}).get("status")
    if kex == "exposed":
        score -= 45
    elif kex == "unknown":
        score -= 20
    key = findings.get("key", {}).get("status")
    if key == "shor":
        score -= 10
    elif key == "weak":
        score -= 35
    ver = findings.get("protocol") or ""
    if ver and ver not in ("TLSv1.3",) and not ver.startswith("SSH"):
        score -= 15 if ver == "TLSv1.2" else 40
    ciph = findings.get("cipher", {}).get("status")
    if ciph == "weak":
        score -= 20
    elif ciph == "ok":
        score -= 3
    score = max(0, score)
    letter = "A" if score >= 85 else "B" if score >= 70 else "C" if score >= 40 else "D" if score >= 25 else "F"
    return letter, score


def advice(findings: dict, kind: str) -> list[str]:
    out = []
    if findings.get("kex", {}).get("status") in ("exposed", "unknown"):
        if kind == "tls":
            out.append("Enable hybrid ML-KEM key exchange: OpenSSL >= 3.5 / BoringSSL / Go >= 1.24 / Cloudflare & most CDNs offer X25519MLKEM768 - in nginx: `ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;`")
        else:
            out.append("Upgrade OpenSSH to >= 9.9 and put `KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256` first in sshd_config.")
    if findings.get("protocol") in ("TLSv1.2", "TLSv1.1", "TLSv1", "SSLv3"):
        out.append("Move to TLS 1.3 - hybrid post-quantum groups are only defined for TLS 1.3.")
    if findings.get("key", {}).get("status") in ("shor", "weak"):
        out.append("Inventory certificates/host keys (crypto-agility). Track ML-DSA (FIPS 204) certificate support at your CA; keep lifetimes short so you can rotate fast.")
    out.append("Prioritise by Mosca's inequality: if (years data must stay secret) + (years to migrate) > (years until a quantum computer), you are already late.")
    return out


# ----------------------------------------------------------------------------- TLS
def parse_openssl_output(text: str) -> dict:
    def grab(pattern):
        m = re.search(pattern, text)
        return m.group(1).strip() if m else None

    group = (grab(r"Negotiated TLS1\.3 group:\s*(\S+)") or grab(r"(?:Server|Peer) Temp Key:\s*([^,\n]+)"))
    return {
        "group": group,
        "protocol": grab(r"Protocol version:\s*(\S+)") or grab(r"Protocol\s*:\s*(\S+)") or grab(r"New, (TLSv[\d.]+)"),
        "cipher": grab(r"Ciphersuite:\s*(\S+)") or grab(r"Cipher is (\S+)") or grab(r"Cipher\s*:\s*(\S+)"),
        "peer_signature": grab(r"(?:Peer signature|Signature) type:\s*(\S+)"),
    }


def _cert_info(der: bytes) -> dict:
    from cryptography import x509
    from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa

    cert = x509.load_der_x509_certificate(der)
    pk = cert.public_key()
    if isinstance(pk, rsa.RSAPublicKey):
        kt, bits = "RSA", pk.key_size
    elif isinstance(pk, ec.EllipticCurvePublicKey):
        kt, bits = f"ECDSA {pk.curve.name}", pk.key_size
    elif isinstance(pk, ed25519.Ed25519PublicKey):
        kt, bits = "Ed25519", 256
    elif isinstance(pk, ed448.Ed448PublicKey):
        kt, bits = "Ed448", 456
    elif isinstance(pk, dsa.DSAPublicKey):
        kt, bits = "DSA", pk.key_size
    else:
        kt, bits = cert.public_key_algorithm_oid._name if hasattr(cert, "public_key_algorithm_oid") else "unknown", None
    try:
        sig = cert.signature_algorithm_oid._name
    except Exception:
        sig = None
    try:
        subj = cert.subject.rfc4514_string()
        issuer = cert.issuer.rfc4514_string()
    except Exception:
        subj = issuer = None
    return {"key_type": kt, "key_bits": bits, "signature_algorithm": sig, "subject": subj, "issuer": issuer,
            "not_after": cert.not_valid_after_utc.isoformat()}


def scan_tls(host: str, port: int = 443, timeout: float = 8.0) -> dict:
    report: dict = {"target": f"{host}:{port}", "kind": "tls", "scanned_at": datetime.now(timezone.utc).isoformat(timespec="seconds")}
    ctx = ssl.create_default_context()
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as tls:
            der = tls.getpeercert(binary_form=True)
            report["protocol"] = tls.version()
            cipher = tls.cipher()[0]
            group = None
            if hasattr(tls, "group"):
                try:
                    group = tls.group()
                except Exception:
                    group = None
    report["certificate"] = _cert_info(der)
    tool = "python-ssl"
    if not group and shutil.which("openssl"):
        try:
            out = subprocess.run(["openssl", "s_client", "-connect", f"{host}:{port}", "-servername", host,
                                  "-groups", OFFER_GROUPS, "-brief"], input="", capture_output=True, text=True, timeout=timeout)
            parsed = parse_openssl_output(out.stdout + out.stderr)
            if not parsed["group"]:
                out = subprocess.run(["openssl", "s_client", "-connect", f"{host}:{port}", "-servername", host],
                                     input="", capture_output=True, text=True, timeout=timeout)
                parsed = parse_openssl_output(out.stdout + out.stderr)
            group = parsed["group"]
            if parsed.get("cipher"):
                cipher = parsed["cipher"]
            tool = "openssl " + subprocess.run(["openssl", "version"], capture_output=True, text=True).stdout.split()[1]
        except Exception:
            pass
    report["tool"] = tool
    findings = {
        "protocol": report["protocol"],
        "kex": classify_group(group),
        "key": classify_key(report["certificate"]["key_type"], report["certificate"]["key_bits"]),
        "cipher": classify_cipher(cipher),
    }
    report["findings"] = findings
    report["grade"], report["score"] = grade(findings)
    report["advice"] = advice(findings, "tls")
    return report


# ----------------------------------------------------------------------------- SSH
def _namelists(payload: bytes) -> list[list[str]]:
    if not payload or payload[0] != 20:
        raise ValueError("not an SSH_MSG_KEXINIT packet")
    i = 17
    lists = []
    for _ in range(10):
        (n,) = struct.unpack(">I", payload[i:i + 4])
        i += 4
        lists.append([x for x in payload[i:i + n].decode().split(",") if x])
        i += n
    return lists


def parse_kexinit(payload: bytes) -> dict:
    nl = _namelists(payload)
    return {"kex": nl[0], "host_keys": nl[1], "ciphers": nl[2], "macs": nl[4]}


def scan_ssh(host: str, port: int = 22, timeout: float = 8.0) -> dict:
    report: dict = {"target": f"{host}:{port}", "kind": "ssh", "scanned_at": datetime.now(timezone.utc).isoformat(timespec="seconds")}
    with socket.create_connection((host, port), timeout=timeout) as s:
        s.settimeout(timeout)
        buf = b""
        while b"\n" not in buf:
            chunk = s.recv(256)
            if not chunk:
                break
            buf += chunk
        banner, _, rest = buf.partition(b"\n")
        report["banner"] = banner.decode(errors="replace").strip()
        s.sendall(b"SSH-2.0-QDayRadar_1.0\r\n")
        data = rest
        while len(data) < 5:
            data += s.recv(4096)
        (plen,) = struct.unpack(">I", data[:4])
        while len(data) < 4 + plen:
            data += s.recv(4096)
        pad = data[4]
        payload = data[5:4 + plen - pad]
    algs = parse_kexinit(payload)
    report["algorithms"] = algs
    findings = {
        "protocol": "SSH-2.0",
        "kex": classify_ssh_kex(algs["kex"]),
        "key": classify_key(", ".join(algs["host_keys"][:3]), None),
        "cipher": classify_cipher(algs["ciphers"][0] if algs["ciphers"] else None),
    }
    report["findings"] = findings
    report["grade"], report["score"] = grade(findings)
    report["advice"] = advice(findings, "ssh")
    return report


def mosca(shelf_life_years: float, migration_years: float, years_to_crqc: float) -> dict:
    gap = shelf_life_years + migration_years - years_to_crqc
    return {"x_shelf_life": shelf_life_years, "y_migration": migration_years, "z_threat": years_to_crqc,
            "late_by_years": max(0.0, gap), "at_risk": gap > 0}

import struct

from qdayradar import scanner

OPENSSL_BRIEF_PQ = """CONNECTION ESTABLISHED
Protocol version: TLSv1.3
Ciphersuite: TLS_AES_256_GCM_SHA384
Signature type: ecdsa_secp256r1_sha256
Negotiated TLS1.3 group: X25519MLKEM768
"""
OPENSSL_BRIEF_CLASSIC = """Protocol version: TLSv1.2
Ciphersuite: ECDHE-RSA-AES128-GCM-SHA256
Peer Temp Key: X25519, 253 bits
"""


def test_parse_openssl():
    p = scanner.parse_openssl_output(OPENSSL_BRIEF_PQ)
    assert p["group"] == "X25519MLKEM768" and p["protocol"] == "TLSv1.3"
    q = scanner.parse_openssl_output(OPENSSL_BRIEF_CLASSIC)
    assert q["group"] == "X25519" and q["protocol"] == "TLSv1.2"


def test_classification_and_grades():
    pq = {"protocol": "TLSv1.3", "kex": scanner.classify_group("X25519MLKEM768"),
          "key": scanner.classify_key("ECDSA secp256r1", 256), "cipher": scanner.classify_cipher("TLS_AES_256_GCM_SHA384")}
    classic = {"protocol": "TLSv1.2", "kex": scanner.classify_group("X25519"),
               "key": scanner.classify_key("RSA", 2048), "cipher": scanner.classify_cipher("ECDHE-RSA-AES128-GCM-SHA256")}
    assert pq["kex"]["status"] == "safe" and classic["kex"]["status"] == "exposed"
    assert scanner.classify_cipher("TLS_AES_128_GCM_SHA256")["status"] == "ok"  # SHA256 must not fool it
    assert scanner.grade(pq)[0] == "A"
    assert scanner.grade(classic)[0] in ("D", "F")
    assert scanner.classify_key("ML-DSA-65", None)["status"] == "safe"
    assert scanner.classify_key("RSA", 1024)["status"] == "weak"


def _kexinit(kex):
    lists = [",".join(kex), "ssh-ed25519,rsa-sha2-512", "chacha20-poly1305@openssh.com", "chacha20-poly1305@openssh.com",
             "hmac-sha2-256", "hmac-sha2-256", "none", "none", "", ""]
    body = bytes([20]) + b"\x00" * 16
    for l in lists:
        b = l.encode()
        body += struct.pack(">I", len(b)) + b
    return body + b"\x00" + b"\x00" * 4


def test_ssh_kexinit_parsing():
    algs = scanner.parse_kexinit(_kexinit(["mlkem768x25519-sha256", "curve25519-sha256"]))
    assert algs["kex"][0] == "mlkem768x25519-sha256"
    assert scanner.classify_ssh_kex(algs["kex"])["status"] == "safe"
    assert scanner.classify_ssh_kex(["curve25519-sha256", "diffie-hellman-group14-sha256"])["status"] == "exposed"


def test_ssh_scan_against_local_server():
    import socket
    import threading

    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]
    payload = _kexinit(["sntrup761x25519-sha512@openssh.com", "curve25519-sha256"])
    pad = 4
    packet = struct.pack(">IB", len(payload) + pad + 1, pad) + payload + b"\x00" * pad

    def serve():
        c, _ = srv.accept()
        c.sendall(b"SSH-2.0-OpenSSH_9.9\r\n" + packet)
        c.recv(100)
        c.close()

    threading.Thread(target=serve, daemon=True).start()
    r = scanner.scan_ssh("127.0.0.1", port, timeout=5)
    srv.close()
    assert r["banner"] == "SSH-2.0-OpenSSH_9.9"
    assert r["findings"]["kex"]["status"] == "safe"


def test_mosca():
    assert scanner.mosca(10, 5, 10)["at_risk"]
    assert not scanner.mosca(1, 1, 10)["at_risk"]

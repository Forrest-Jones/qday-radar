"""`qday` command-line interface."""
from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime, timezone

SCOPE_NOTICE = ("Q-Day Radar performs one normal handshake per target. Only scan hosts you own/operate "
                "or public services you are allowed to connect to.")


def _dump(obj, path: str | None):
    text = json.dumps(obj, indent=2, default=str)
    if path:
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        with open(path, "w") as f:
            f.write(text + "\n")
        print(f"wrote {path}", file=sys.stderr)
    else:
        print(text)


def _stamp(d: dict, mode: str) -> dict:
    d["generated_at"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
    d["label"] = {"ideal": "SIMULATOR (noiseless)", "fake": "SIMULATOR (IBM device noise model)",
                  "ibm": "REAL IBM QUANTUM HARDWARE"}[mode]
    return d


def cmd_scan(a):
    from . import scanner

    print(SCOPE_NOTICE, file=sys.stderr)
    reports = []
    for t in a.targets:
        host, _, port = t.partition(":")
        try:
            if a.ssh:
                reports.append(scanner.scan_ssh(host, int(port or 22)))
            else:
                reports.append(scanner.scan_tls(host, int(port or 443)))
        except Exception as e:
            reports.append({"target": t, "error": str(e)})
    if a.json or a.out:
        _dump(reports, a.out)
        return
    for r in reports:
        if "error" in r:
            print(f"{r['target']}: ERROR {r['error']}")
            continue
        f = r["findings"]
        print(f"\n{r['target']}  grade {r['grade']} ({r['score']}/100)  {f.get('protocol')}")
        for k in ("kex", "key", "cipher"):
            print(f"  [{f[k]['status']:>8}] {k}: {f[k]['detail']}")
        for tip in r["advice"]:
            print(f"   -> {tip}")


def cmd_shor(a):
    from . import shor

    _dump(_stamp(shor.run(a.a, a.n_count, a.backend, a.shots, a.device), a.backend), a.out)


def cmd_grover(a):
    from . import grover

    _dump(_stamp(grover.run(a.marked, a.backend, a.shots, a.device), a.backend), a.out)


def cmd_qrng(a):
    from . import qrng

    _dump(_stamp(qrng.run(a.qubits, a.shots, a.backend, a.device), a.backend), a.out)


def cmd_qml(a):
    from . import qml

    d = qml.run(n_qubits=a.qubits)
    d["label"] = "SIMULATOR (exact statevector kernel)"
    _dump(d, a.out)


def cmd_mosca(a):
    from . import scanner

    _dump(scanner.mosca(a.shelf_life, a.migration, a.threat), None)


def cmd_ibm_login(a):
    token = a.token or os.environ.get("IBM_QUANTUM_TOKEN")
    if not token:
        import getpass

        token = getpass.getpass("IBM Quantum API key (from https://quantum.cloud.ibm.com): ")
    from qiskit_ibm_runtime import QiskitRuntimeService

    kw = {"channel": "ibm_quantum_platform", "token": token, "overwrite": True, "set_as_default": True}
    if a.instance:
        kw["instance"] = a.instance
    QiskitRuntimeService.save_account(**kw)
    print("Saved to ~/.qiskit/qiskit-ibm.json (outside the repo). Now run: qday demo --backend ibm")


def cmd_demo(a):
    """Run the hardware-sized demo set and write JSON for the web front end."""
    from . import grover, qrng, shor

    out = a.out_dir
    mode = a.backend
    shots = a.shots or (1024 if mode == "ibm" else 4096)
    suffix = {"ideal": "ideal", "fake": "fake", "ibm": "ibm"}[mode]
    _dump(_stamp(shor.run(7, 3, mode, shots, a.device), mode), os.path.join(out, f"shor_{suffix}.json"))
    _dump(_stamp(grover.run("101", mode, shots, a.device), mode), os.path.join(out, f"grover_{suffix}.json"))
    _dump(_stamp(qrng.run(8, shots, mode, a.device), mode), os.path.join(out, f"qrng_{suffix}.json"))
    write_manifest(out)


def write_manifest(out_dir: str):
    files = sorted(f for f in os.listdir(out_dir) if f.endswith(".json") and f != "manifest.json")
    with open(os.path.join(out_dir, "manifest.json"), "w") as f:
        json.dump({"files": files}, f, indent=1)


def main(argv=None):
    p = argparse.ArgumentParser(prog="qday", description="Q-Day Radar: quantum-readiness toolkit")
    sub = p.add_subparsers(dest="cmd", required=True)

    def backend_args(sp):
        sp.add_argument("--backend", choices=["ideal", "fake", "ibm"], default="ideal",
                        help="ideal simulator, fake (IBM noise model), or real IBM hardware")
        sp.add_argument("--device", default=None, help="fake device (brisbane/sherbrooke/torino/kyiv) or IBM backend name")
        sp.add_argument("--shots", type=int, default=1024)
        sp.add_argument("--out", default=None)

    s = sub.add_parser("scan", help="post-quantum exposure scan of TLS/SSH endpoints you own")
    s.add_argument("targets", nargs="+")
    s.add_argument("--ssh", action="store_true")
    s.add_argument("--json", action="store_true")
    s.add_argument("--out", default=None)
    s.set_defaults(fn=cmd_scan)

    s = sub.add_parser("shor", help="Shor period finding for N=15")
    s.add_argument("-a", type=int, default=7)
    s.add_argument("--n-count", type=int, default=3)
    backend_args(s)
    s.set_defaults(fn=cmd_shor)

    s = sub.add_parser("grover", help="3-qubit Grover search")
    s.add_argument("--marked", default="101")
    backend_args(s)
    s.set_defaults(fn=cmd_grover)

    s = sub.add_parser("qrng", help="quantum random seed with health tests")
    s.add_argument("--qubits", type=int, default=8)
    backend_args(s)
    s.set_defaults(fn=cmd_qrng)

    s = sub.add_parser("qml", help="quantum-kernel phishing classifier vs classical")
    s.add_argument("--qubits", type=int, default=4)
    s.add_argument("--out", default=None)
    s.set_defaults(fn=cmd_qml)

    s = sub.add_parser("mosca", help="Mosca's inequality x + y > z")
    s.add_argument("--shelf-life", type=float, required=True, help="years the data must stay secret")
    s.add_argument("--migration", type=float, required=True, help="years your migration will take")
    s.add_argument("--threat", type=float, required=True, help="years until a quantum computer can break RSA/ECC")
    s.set_defaults(fn=cmd_mosca)

    s = sub.add_parser("demo", help="run the full demo set and write web JSON")
    s.add_argument("--backend", choices=["ideal", "fake", "ibm"], default="fake")
    s.add_argument("--device", default=None)
    s.add_argument("--shots", type=int, default=None)
    s.add_argument("--out-dir", default="docs/data")
    s.set_defaults(fn=cmd_demo)

    s = sub.add_parser("ibm-login", help="save your IBM Quantum API key to ~/.qiskit (never the repo)")
    s.add_argument("--token", default=None)
    s.add_argument("--instance", default=None, help="optional instance CRN")
    s.set_defaults(fn=cmd_ibm_login)

    a = p.parse_args(argv)
    a.fn(a)


if __name__ == "__main__":
    main()

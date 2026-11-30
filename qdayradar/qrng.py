"""Quantum random number generator with NIST SP 800-90B-style health tests.

Honesty note: bits come from measuring |+> states on real (or simulated) qubits. On real
hardware they are physically random but *biased* by readout error, so we (1) run health tests,
(2) debias with von Neumann extraction and (3) condition with SHA-256 before minting a seed.
This is a hardware QRNG, NOT "certified" / device-independent randomness - that needs a Bell
test or random-circuit-sampling verification (e.g. Quantinuum/JPMorgan, Nature 2025).
"""
from __future__ import annotations

import hashlib
import math

from qiskit import QuantumCircuit


def qrng_circuit(n_qubits: int = 8) -> QuantumCircuit:
    qc = QuantumCircuit(n_qubits, n_qubits, name="qrng")
    qc.h(range(n_qubits))
    qc.measure(range(n_qubits), range(n_qubits))
    return qc


def monobit(bits: str) -> dict:
    n = len(bits)
    s = sum(1 if b == "1" else -1 for b in bits)
    stat = abs(s) / math.sqrt(n) if n else 0.0
    p = math.erfc(stat / math.sqrt(2))
    return {"ones_fraction": bits.count("1") / n if n else 0, "p_value": p, "pass": p >= 0.01}


def runs_test(bits: str) -> dict:
    n = len(bits)
    pi_ = bits.count("1") / n if n else 0
    if n == 0 or abs(pi_ - 0.5) >= 2 / math.sqrt(n):
        return {"p_value": 0.0, "pass": False, "note": "prerequisite frequency test failed"}
    v = 1 + sum(bits[i] != bits[i + 1] for i in range(n - 1))
    p = math.erfc(abs(v - 2 * n * pi_ * (1 - pi_)) / (2 * math.sqrt(2 * n) * pi_ * (1 - pi_)))
    return {"runs": v, "p_value": p, "pass": p >= 0.01}


def repetition_count(bits: str, h: float = 0.9, alpha_exp: int = 20) -> dict:
    """SP 800-90B 4.4.1: fail if any value repeats C or more times in a row."""
    c = 1 + math.ceil(alpha_exp / h)
    longest = run = 1
    for i in range(1, len(bits)):
        run = run + 1 if bits[i] == bits[i - 1] else 1
        longest = max(longest, run)
    return {"cutoff": c, "longest_run": longest, "pass": longest < c}


def adaptive_proportion(bits: str, window: int = 1024, cutoff: int = 589) -> dict:
    """SP 800-90B 4.4.2 for binary sources (W=1024; cutoff for H~1, alpha=2^-20 is ~589)."""
    worst = 0
    for start in range(0, max(1, len(bits) - window + 1), window):
        w = bits[start:start + window]
        if len(w) < window:
            break
        worst = max(worst, w.count(w[0]))
    return {"window": window, "cutoff": cutoff, "worst_count": worst, "pass": worst < cutoff}


def min_entropy_per_bit(bits: str) -> float:
    if not bits:
        return 0.0
    p = max(bits.count("1"), bits.count("0")) / len(bits)
    return -math.log2(p)


def von_neumann(bits: str) -> str:
    return "".join(bits[i] for i in range(0, len(bits) - 1, 2) if bits[i] != bits[i + 1])


def health_report(bits: str) -> dict:
    return {
        "n_bits": len(bits),
        "min_entropy_per_bit": min_entropy_per_bit(bits),
        "monobit": monobit(bits),
        "runs": runs_test(bits),
        "repetition_count": repetition_count(bits),
        "adaptive_proportion": adaptive_proportion(bits),
    }


def per_qubit_bias(bitstrings: list[str]) -> list[float]:
    if not bitstrings:
        return []
    n = len(bitstrings[0])
    # Qiskit bitstrings are little-endian: rightmost char is qubit 0
    return [sum(s[n - 1 - q] == "1" for s in bitstrings) / len(bitstrings) for q in range(n)]


def mint(bitstrings: list[str]) -> dict:
    raw = "".join(bitstrings)
    vn = von_neumann(raw)
    data = int(vn, 2).to_bytes((len(vn) + 7) // 8, "big") if vn else b""
    seed = hashlib.sha256(b"qday-radar-qrng|" + data).hexdigest()
    return {"raw": health_report(raw), "debiased": health_report(vn), "per_qubit_p1": per_qubit_bias(bitstrings),
            "seed_sha256": seed, "raw_sample": raw[:512]}


def run(n_qubits: int = 8, shots: int = 1024, mode: str = "ideal", backend: str | None = None) -> dict:
    from .backends import run_circuits

    rr = run_circuits([qrng_circuit(n_qubits)], mode=mode, shots=shots, backend_hint=backend,
                      seed=None if mode != "ideal" else None, memory=True)
    out = mint(rr.bitstrings[0])
    run_info = rr.as_dict()
    run_info.pop("counts", None)
    out["run"] = run_info
    return out

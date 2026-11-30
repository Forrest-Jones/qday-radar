"""Shor's period finding for N = 15 on a gate-model quantum computer.

Honesty note
------------
The modular multipliers below are *compiled* for N = 15: because 15 = 2**4 - 1, multiplying
by 2**k mod 15 is a cyclic bit rotation and multiplying by 15 - 2**k is a rotation followed by
a bitwise NOT. Every published "quantum factoring of 15" demo relies on this kind of
shortcut (see Smolin, Smith & Vargo, "Pretending to factor large numbers on a quantum
computer", Nature 499, 163 (2013)). The quantum part that is genuinely demonstrated here is
*phase estimation of the period* via the inverse quantum Fourier transform, plus the classical
continued-fraction post-processing - the exact pipeline that a fault-tolerant machine would run
on RSA-2048 with roughly a million physical qubits (Gidney 2025, arXiv:2505.15917).
"""
from __future__ import annotations

from fractions import Fraction
from math import gcd

from qiskit import QuantumCircuit
from qiskit.circuit.library import QFTGate

N = 15
VALID_A = (2, 4, 7, 8, 11, 13)


def _rotations_and_not(m: int) -> tuple[int, bool]:
    """Express x -> m*x mod 15 as (left-rotation amount k, complement?)."""
    for k in range(4):
        if (1 << k) % 15 == m % 15:
            return k, False
        if (15 - (1 << k)) % 15 == m % 15:
            return k, True
    raise ValueError(f"multiplier {m} not supported for N=15")


def mult_mod15(m: int, controlled: bool = True) -> QuantumCircuit:
    """(Controlled) multiply-by-m mod 15 on a 4-qubit register (qubit 0 = LSB).

    Qubit layout of the returned gate: [control, w0, w1, w2, w3] when controlled.
    """
    k, comp = _rotations_and_not(m)
    nq = 5 if controlled else 4
    qc = QuantumCircuit(nq, name=f"x{m} mod 15")
    off = 1 if controlled else 0
    w = [off + i for i in range(4)]
    for _ in range(k):  # rotate left by one: bit i -> bit i+1, bit 3 -> bit 0
        for a, b in ((2, 3), (1, 2), (0, 1)):
            if controlled:
                qc.cswap(0, w[a], w[b])
            else:
                qc.swap(w[a], w[b])
    if comp:
        for q in w:
            if controlled:
                qc.cx(0, q)
            else:
                qc.x(q)
    return qc


def shor_circuit(a: int = 7, n_count: int = 3) -> QuantumCircuit:
    """Phase-estimation circuit for the order of a mod 15 (n_count counting qubits + 4 work)."""
    if a not in VALID_A:
        raise ValueError(f"a must be one of {VALID_A}")
    qc = QuantumCircuit(n_count + 4, n_count, name=f"shor15_a{a}")
    qc.h(range(n_count))
    qc.x(n_count)  # work register = |1>
    for j in range(n_count):
        m = pow(a, 2**j, N)
        if m == 1:
            continue  # identity: nothing to do (and nothing to pretend)
        qc.compose(mult_mod15(m), [j] + [n_count + i for i in range(4)], inplace=True)
    qc.append(QFTGate(n_count).inverse(), range(n_count))
    qc.measure(range(n_count), range(n_count))
    return qc


def period_from_measurement(bitstring: str, a: int, n_count: int) -> int | None:
    """Continued-fraction recovery of the period r from a measured phase s/2**n."""
    s = int(bitstring, 2)
    if s == 0:
        return None
    frac = Fraction(s, 2**n_count).limit_denominator(N)
    r = frac.denominator
    for mult in range(1, 4):  # also try small multiples of r (standard trick)
        rr = r * mult
        if rr <= N and pow(a, rr, N) == 1:
            return rr
    return None


def factors_from_period(a: int, r: int | None) -> tuple[int, int] | None:
    if not r or r % 2:
        return None
    x = pow(a, r // 2, N)
    if x == N - 1:
        return None
    p, q = gcd(x - 1, N), gcd(x + 1, N)
    for f in (p, q):
        if 1 < f < N:
            return (f, N // f)
    return None


def analyse(counts: dict[str, int], a: int, n_count: int) -> dict:
    total = sum(counts.values()) or 1
    rows = []
    success = 0
    for bs, c in sorted(counts.items(), key=lambda kv: int(kv[0], 2)):
        r = period_from_measurement(bs, a, n_count)
        fac = factors_from_period(a, r)
        if fac:
            success += c
        rows.append({"bits": bs, "phase": int(bs, 2) / 2**n_count, "count": c, "period": r,
                     "factors": list(fac) if fac else None})
    true_r = next(r for r in range(1, N) if pow(a, r, N) == 1)
    ideal = {format(int(round(k * 2**n_count / true_r)) % 2**n_count, f"0{n_count}b") for k in range(true_r)}
    ideal_mass = sum(counts.get(b, 0) for b in ideal) / total
    return {"N": N, "a": a, "n_count": n_count, "true_period": true_r, "outcomes": rows,
            "success_rate": success / total, "ideal_peak_mass": ideal_mass,
            "ideal_peaks": sorted(ideal), "factored": success > 0}


def run(a: int = 7, n_count: int = 3, mode: str = "ideal", shots: int = 1024, backend: str | None = None) -> dict:
    from .backends import run_circuits

    qc = shor_circuit(a, n_count)
    rr = run_circuits([qc], mode=mode, shots=shots, backend_hint=backend)
    out = analyse(rr.counts[0], a, n_count)
    out.update({"run": rr.as_dict(), "logical_qubits": qc.num_qubits})
    return out

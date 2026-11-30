"""Grover search on 3 qubits - the algorithm that halves symmetric-key security (AES-128 -> ~64-bit).

This is why NIST guidance keeps AES but prefers 256-bit keys for long-lived secrets; Grover
gives only a quadratic speed-up and parallelises poorly, so it is *not* an AES-killer.
"""
from __future__ import annotations

from math import floor, pi, sqrt

from qiskit import QuantumCircuit


def oracle(marked: str) -> QuantumCircuit:
    n = len(marked)
    qc = QuantumCircuit(n, name=f"oracle({marked})")
    zeros = [i for i, b in enumerate(reversed(marked)) if b == "0"]
    if zeros:
        qc.x(zeros)
    qc.h(n - 1)
    qc.mcx(list(range(n - 1)), n - 1)
    qc.h(n - 1)
    if zeros:
        qc.x(zeros)
    return qc


def diffuser(n: int) -> QuantumCircuit:
    qc = QuantumCircuit(n, name="diffuser")
    qc.h(range(n))
    qc.x(range(n))
    qc.h(n - 1)
    qc.mcx(list(range(n - 1)), n - 1)
    qc.h(n - 1)
    qc.x(range(n))
    qc.h(range(n))
    return qc


def optimal_iterations(n: int) -> int:
    return max(1, floor(pi / 4 * sqrt(2**n)))


def grover_circuit(marked: str = "101", iterations: int | None = None) -> QuantumCircuit:
    n = len(marked)
    it = optimal_iterations(n) if iterations is None else iterations
    qc = QuantumCircuit(n, n, name=f"grover_{marked}")
    qc.h(range(n))
    for _ in range(it):
        qc.compose(oracle(marked), inplace=True)
        qc.compose(diffuser(n), inplace=True)
    qc.measure(range(n), range(n))
    return qc


def run(marked: str = "101", mode: str = "ideal", shots: int = 1024, backend: str | None = None) -> dict:
    from .backends import run_circuits

    qc = grover_circuit(marked)
    rr = run_circuits([qc], mode=mode, shots=shots, backend_hint=backend)
    counts = rr.counts[0]
    total = sum(counts.values()) or 1
    return {"marked": marked, "iterations": optimal_iterations(len(marked)),
            "success_rate": counts.get(marked, 0) / total, "random_guess": 1 / 2 ** len(marked),
            "counts": counts, "run": rr.as_dict()}

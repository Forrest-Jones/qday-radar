"""Backend selection: ideal simulator, noisy fake IBM device, or real IBM Quantum hardware.

Modes
-----
- ``ideal``: noiseless Aer simulator. No account needed.
- ``fake``:  local snapshot of a real IBM device (default FakeBrisbane, 127 qubits) with its
             calibrated noise model. No account needed.
- ``ibm``:   real IBM Quantum hardware via qiskit-ibm-runtime. Needs ``IBM_QUANTUM_TOKEN``
             (and optionally ``IBM_QUANTUM_INSTANCE`` / ``IBM_QUANTUM_BACKEND``).

Every mode goes through the same path: transpile to the target ISA, then run with SamplerV2.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Any

from qiskit.transpiler import generate_preset_pass_manager


@dataclass
class RunResult:
    counts: list[dict[str, int]]
    backend: str
    mode: str
    shots: int
    job_id: str | None = None
    depths: list[int] = field(default_factory=list)
    two_qubit_gates: list[int] = field(default_factory=list)
    bitstrings: list[list[str]] | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "backend": self.backend,
            "mode": self.mode,
            "shots": self.shots,
            "job_id": self.job_id,
            "transpiled_depth": self.depths,
            "two_qubit_gates": self.two_qubit_gates,
            "counts": self.counts,
        }


FAKE_BACKENDS = {
    "brisbane": "FakeBrisbane",
    "sherbrooke": "FakeSherbrooke",
    "torino": "FakeTorino",
    "kyiv": "FakeKyiv",
}


def get_backend(mode: str = "ideal", name: str | None = None):
    """Return a backend object for the requested mode."""
    mode = (mode or "ideal").lower()
    if mode == "ideal":
        from qiskit_aer import AerSimulator

        return AerSimulator()
    if mode == "fake":
        from qiskit_ibm_runtime import fake_provider

        cls = FAKE_BACKENDS.get((name or "brisbane").lower().replace("fake", "").replace("ibm_", ""), "FakeBrisbane")
        return getattr(fake_provider, cls)()
    if mode == "ibm":
        token = os.environ.get("IBM_QUANTUM_TOKEN")
        from qiskit_ibm_runtime import QiskitRuntimeService

        kwargs: dict[str, Any] = {"channel": "ibm_quantum_platform"}
        if token:
            kwargs["token"] = token
        inst = os.environ.get("IBM_QUANTUM_INSTANCE")
        if inst:
            kwargs["instance"] = inst
        try:
            service = QiskitRuntimeService(**kwargs)
        except Exception as exc:  # pragma: no cover - needs network/account
            raise RuntimeError(
                "Could not connect to IBM Quantum. Set IBM_QUANTUM_TOKEN (API key from "
                "https://quantum.cloud.ibm.com) or save it once with "
                "`qday ibm-login`. Original error: %s" % exc
            ) from exc
        name = name or os.environ.get("IBM_QUANTUM_BACKEND")
        if name:
            return service.backend(name)
        return service.least_busy(operational=True, simulator=False, min_num_qubits=8)
    raise ValueError(f"unknown mode {mode!r}; use ideal, fake or ibm")


def backend_name(backend) -> str:
    n = getattr(backend, "name", None)
    if callable(n):
        n = n()
    return str(n or backend.__class__.__name__)


def run_circuits(circuits, mode: str = "ideal", shots: int = 1024, backend_hint: str | None = None,
                 seed: int | None = 1234, memory: bool = False) -> RunResult:
    """Transpile and sample a list of measured circuits with SamplerV2."""
    from qiskit_ibm_runtime import SamplerV2

    backend = get_backend(mode, backend_hint)
    if mode == "ideal":
        isa = circuits  # Aer accepts abstract circuits; keep them readable
        from qiskit import transpile

        isa = transpile(circuits, backend, optimization_level=1, seed_transpiler=seed)
    else:
        pm = generate_preset_pass_manager(optimization_level=3, backend=backend, seed_transpiler=seed)
        isa = pm.run(circuits)
    sampler = SamplerV2(mode=backend)
    if mode != "ibm" and seed is not None:
        try:
            sampler.options.simulator.seed_simulator = seed
        except Exception:
            pass
    job = sampler.run(isa, shots=shots)
    res = job.result()
    counts = []
    bits = [] if memory else None
    for pub in res:
        data = pub.data
        reg = next(iter(data.keys())) if hasattr(data, "keys") else "c"
        arr = getattr(data, reg)
        counts.append({k: int(v) for k, v in arr.get_counts().items()})
        if memory:
            bits.append(list(arr.get_bitstrings()))
    job_id = None
    if mode == "ibm":
        try:
            job_id = job.job_id()
        except Exception:  # pragma: no cover
            job_id = None
    depths = [c.depth() for c in isa]
    twoq = [sum(1 for ins in c.data if ins.operation.num_qubits >= 2 and ins.operation.name not in ("barrier", "measure"))
            for c in isa]
    return RunResult(counts, backend_name(backend), mode, shots, job_id, depths, twoq, bits)

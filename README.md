# Q-Day Radar

**Is your encryption ready for quantum computers?** Q-Day Radar is a quantum-readiness toolkit built with **Qiskit** for **IBM Quantum** processors:

1. **Post-quantum exposure scanner.** Finds out whether *your* TLS/SSH servers are open to *harvest-now-decrypt-later* attacks, and maps the fixes to NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA) and FIPS 205 (SLH-DSA).
2. **Shor lab.** Quantum period finding factors 15 = 3 × 5 on an IBM device, with the same pipeline that would break RSA-2048 on a fault-tolerant machine.
3. **Grover.** Shows why AES-128 drops to about 64-bit security but is not broken.
4. **Quantum RNG.** Physical randomness from real qubits, checked with NIST SP 800-90B-style health tests, debiased and conditioned into seeds.
5. **Quantum ML vs. classical.** An honest benchmark of a QSVC quantum-kernel phishing detector against classical baselines.

**Live demo:** https://forrest-jones.github.io/qday-radar/

> Every result is labelled **SIMULATOR** (noiseless Aer, or the calibrated noise model of IBM's 127-qubit *Brisbane* device) or **REAL IBM HARDWARE** (with job IDs). Nothing here claims quantum advantage.

## Why this matters now

Nation-state adversaries can record encrypted traffic today and decrypt it once a cryptographically relevant quantum computer (CRQC) exists. The cost estimate for breaking RSA-2048 keeps falling: about 20 million noisy qubits in 2019 (Gidney & Ekerå), and fewer than 1 million in 2025 ([Gidney, arXiv:2505.15917](https://arxiv.org/abs/2505.15917)). NIST published its post-quantum standards in August 2024, and NIST IR 8547 plans to deprecate RSA/ECC key establishment after 2030 and disallow it after 2035. The fix for the retroactive risk is already deployable: **hybrid ML-KEM key exchange** (`X25519MLKEM768`). Most teams just don't know whether they have it. Q-Day Radar tells them in one command.

```mermaid
flowchart LR
  A[Your server] -- one normal handshake --> B(qday scan)
  B --> C{Key exchange}
  C -- X25519MLKEM768 --> D[SAFE vs harvest-now-decrypt-later]
  C -- X25519 / ECDHE --> E[EXPOSED: recorded traffic decryptable after Q-day]
  B --> F{Cert / host key}
  F -- RSA / ECDSA --> G[Shor-breakable: plan ML-DSA]
  B --> H{Cipher}
  H -- AES-128 --> I[Grover: ~64-bit, still OK]
  H -- AES-256 / ChaCha20 --> J[SAFE]
  D & E & G & I & J --> K[Grade A-F + migration steps + Mosca check]
```

```mermaid
flowchart TB
  subgraph Qiskit pipeline
    C1[Build circuit: Shor / Grover / QRNG] --> T[generate_preset_pass_manager<br/>ISA transpile, opt level 3]
    T --> S[SamplerV2]
  end
  S -->|--backend ideal| A1[Aer simulator]
  S -->|--backend fake| A2[FakeBrisbane noise model]
  S -->|--backend ibm + IBM_QUANTUM_TOKEN| A3[Real IBM QPU]
  A1 & A2 & A3 --> P[Post-processing: continued fractions, gcd, health tests]
  P --> W[docs/data/*.json] --> UI[GitHub Pages dashboard]
```

## Quick start (no account needed)

```bash
pip install git+https://github.com/Forrest-Jones/qday-radar
qday scan yourdomain.com                  # PQ exposure report (only hosts you own/operate)
qday scan yourserver.example:22 --ssh     # SSH key-exchange check
qday shor --backend fake                  # factor 15 on a noisy IBM device model
qday grover --backend ideal --marked 110
qday qrng --backend fake --shots 2048     # health-tested quantum seed
qday qml                                  # quantum kernel vs classical on phishing data
qday mosca --shelf-life 10 --migration 5 --threat 10
qday demo --backend fake                  # regenerate the dashboard data
```

Sample scanner output:

```
forrest-jones.github.io:443  grade A (87/100)  TLSv1.3
  [    safe] kex: Hybrid post-quantum key exchange (ML-KEM, FIPS 203). Recorded traffic stays confidential ...
  [    shor] key: RSA-2048: breakable by Shor's algorithm. Impersonation risk only AFTER Q-day ...
  [      ok] cipher: TLS_AES_128_GCM_SHA256: AES-128 is still accepted by NIST against Grover ...
```

The dashboard also has **in-browser** analysers: paste a PEM certificate, `openssl s_client` output or an SSH `KexAlgorithms` line. Parsing happens locally in your browser.

## Run on real IBM quantum hardware (free)

1. Sign up at **https://quantum.cloud.ibm.com**. The free **Open Plan** includes about 10 minutes of QPU time per month.
2. On the dashboard, **create an API key** and copy it. Optionally copy your instance **CRN**.
3. Pick one:
   - **Local:** `qday ibm-login` (saves to `~/.qiskit/qiskit-ibm.json`, outside the repo), or `export IBM_QUANTUM_TOKEN=...`. Then run `qday demo --backend ibm`.
   - **GitHub Actions:** repo **Settings → Secrets and variables → Actions → New repository secret**, named `IBM_QUANTUM_TOKEN` (and optionally `IBM_QUANTUM_INSTANCE`). Then **Actions → "Run on IBM Quantum (real hardware)" → Run workflow**. Results and job IDs are committed to `docs/data/` and appear on the live page.

One demo run is 3 small circuits × 1024 shots. Queue time varies; QPU time is a few seconds per circuit.

## Results so far (simulator + real hardware, Nov 2026)

| Experiment | Ideal simulator | FakeBrisbane noise model | Real IBM QPU (`ibm_marrakesh`, 30 Nov 2026) |
|---|---|---|---|
| Shor N=15, a=7: shots yielding 3×5 | 76% | 70% (201 two-qubit gates after transpile) | **70.1%** (203 two-qubit gates; factored 15 = 3 × 5) |
| Grover 3-qubit: marked state found | 94% | 73% (random = 12.5%) | **76.0%** (778 / 1024 shots on marked state `101`) |
| QRNG raw min-entropy / NIST health tests | 0.997 / pass | 0.9999 / pass | **0.991 / all four health tests pass** |

**Quantum ML (UCI Phishing Websites, 120 train / 120 test, exact statevector kernel):** QSVC with 4 qubits scored **85.8%**, against SVC-RBF on the same 4 features (86.7%), logistic regression (84.2%) and SVC-RBF on all 30 features (91.7%). In plain terms, there is **no quantum advantage on classical tabular data**, which is the honest state of the field. Kernel bandwidth matters a lot: 74% at bandwidth 1.0, 85% at 0.25 ([Shaydulin & Wild 2022](https://doi.org/10.1103/PhysRevA.106.042407)).


## Real hardware run

Ran the three demo circuits on real IBM Quantum hardware on **30 November 2026, 6:48 PM CT** (America/Chicago), using the free Open Plan instance `open-instance` (us-east). The least-busy operational QPU at submit time was **`ibm_marrakesh`** (156 qubits, empty queue). Each circuit used 1024 shots.

| Experiment | Backend | Job ID | Result |
|---|---|---|---|
| Shor period finding, N=15, a=7 | `ibm_marrakesh` | `dc71ifuq4uuc73acddpg` | Factored **15 = 3 × 5**. Success rate **70.1%** (shots whose measured phase yields the true period / factors). Transpiled depth 558, 203 two-qubit gates. |
| Grover 3-qubit search, marked `101` | `ibm_marrakesh` | `dc71iiuq4uuc73acde2g` | Marked state found in **76.0%** of shots (778 / 1024; random guess = 12.5%). Transpiled depth 134, 37 two-qubit gates. |
| QRNG, 8 qubits | `ibm_marrakesh` | `dc71ildhdvas73bt8v50` | Raw min-entropy **0.991** bits/bit (8192 raw bits). NIST SP 800-90B-style monobit, runs, repetition-count and adaptive-proportion tests all **passed**. Transpiled depth 4. |

Job IDs can be looked up on the [IBM Quantum dashboard](https://quantum.cloud.ibm.com). Full counts and health-test details are in `docs/data/shor_ibm.json`, `docs/data/grover_ibm.json` and `docs/data/qrng_ibm.json`, and are shown on the live dashboard.

## Honesty notes

- **Shor on 15 uses compiled multipliers.** Multiplication mod 15 reduces to bit rotations and NOTs, as in every published "factor 15" experiment ([Smolin, Smith & Vargo, Nature 2013](https://doi.org/10.1038/nature12290)). The genuine quantum content is phase estimation with the inverse QFT, followed by classical continued fractions.
- **The QRNG is a hardware QRNG, not certified randomness.** Device-independent certification needs Bell tests or random-circuit-sampling verification.
- **The scanner reads public handshake parameters only.** It makes one connection per target, sends no credentials, and does no port sweeps or exploitation. Use it only on hosts you own or operate.

## Project layout

```
qdayradar/   backends.py (ideal|fake|ibm + SamplerV2)  shor.py  grover.py  qrng.py  qml.py  scanner.py  cli.py
tests/       16 tests: multiplier permutations, continued fractions, simulator runs, KEXINIT parsing, local SSH server, grading
docs/        static GitHub Pages dashboard (vanilla JS, no trackers) + data/*.json results
.github/     ci.yml (pytest on simulators, Python 3.11-3.13) · ibm-hardware.yml (manual real-hardware run)
```

## Data and licence

Code is MIT-licensed (see `LICENSE`). Phishing data: UCI Phishing Websites, CC BY 4.0 (see `data/ATTRIBUTION.md`).

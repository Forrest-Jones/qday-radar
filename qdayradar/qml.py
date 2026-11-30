"""Quantum-kernel phishing classifier vs. classical baselines - an honest benchmark.

Data: UCI "Phishing Websites" (Mohammad, Thabtah & McCluskey), CC BY 4.0. A balanced 600-row
subset ships in data/phishing_subset.csv (label -1 = phishing, 1 = legitimate).

The quantum model is a QSVC whose kernel is the fidelity |<phi(x)|phi(x')>|^2 of a
ZZFeatureMap embedding. We reduce the 30 features to ``n_qubits`` principal components so the
kernel fits on a small device, and we compare it with classical models on the *same* features
and on all 30 features. The point is the comparison, not a claim of quantum advantage: on
classical tabular data, classical models usually match or beat quantum kernels today.
"""
from __future__ import annotations

import csv
import os
import time

import numpy as np

DATA = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data", "phishing_subset.csv")


def load(path: str = DATA):
    with open(path) as f:
        rows = list(csv.reader(f))
    header, body = rows[0], rows[1:]
    X = np.array([[float(v) for v in r[:-1]] for r in body])
    y = np.array([0 if r[-1] == "-1" else 1 for r in body])  # 0 = phishing, 1 = legitimate
    return header[:-1], X, y


BANDWIDTHS = (0.1, 0.25, 0.5, 1.0)


def run(n_qubits: int = 4, n_train: int = 120, n_test: int = 120, reps: int = 1, seed: int = 42) -> dict:
    from sklearn.decomposition import PCA
    from sklearn.linear_model import LogisticRegression
    from sklearn.metrics import accuracy_score, f1_score
    from sklearn.model_selection import train_test_split
    from sklearn.preprocessing import MinMaxScaler
    from sklearn.svm import SVC
    from qiskit.circuit.library import zz_feature_map
    from qiskit_machine_learning.algorithms import QSVC
    from qiskit_machine_learning.kernels import FidelityStatevectorKernel

    names, X, y = load()
    Xtr, Xte, ytr, yte = train_test_split(X, y, train_size=n_train, test_size=n_test, stratify=y, random_state=seed)
    pca = PCA(n_components=n_qubits, random_state=seed).fit(Xtr)
    Ptr, Pte = pca.transform(Xtr), pca.transform(Xte)
    from sklearn.model_selection import cross_val_score

    fmap = zz_feature_map(feature_dimension=n_qubits, reps=reps, entanglement="linear")
    # Kernel bandwidth (feature scaling) is chosen by 5-fold CV on the TRAINING set only
    # (Shaydulin & Wild, PRA 106, 042407 (2022): bandwidth is what makes quantum kernels work).
    sweep = []
    for bw in BANDWIDTHS:
        s = MinMaxScaler((0, np.pi * bw)).fit(Ptr)
        cv = cross_val_score(QSVC(quantum_kernel=FidelityStatevectorKernel(feature_map=fmap)), s.transform(Ptr), ytr, cv=5)
        sweep.append({"bandwidth": bw, "cv_accuracy": float(cv.mean())})
    best_bw = max(sweep, key=lambda r: r["cv_accuracy"])["bandwidth"]
    sc = MinMaxScaler((0, np.pi * best_bw)).fit(Ptr)
    Ztr, Zte = sc.transform(Ptr), sc.transform(Pte)

    results = []

    def score(name, model, A, B, kind):
        t = time.time()
        model.fit(A, ytr)
        p = model.predict(B)
        results.append({"model": name, "kind": kind, "features": A.shape[1],
                        "accuracy": float(accuracy_score(yte, p)), "f1_phishing": float(f1_score(yte, p, pos_label=0)),
                        "seconds": round(time.time() - t, 3)})

    kernel = FidelityStatevectorKernel(feature_map=fmap)
    score(f"QSVC (ZZFeatureMap, {n_qubits} qubits)", QSVC(quantum_kernel=kernel), Ztr, Zte, "quantum")
    score(f"SVC-RBF ({n_qubits} PCA features)", SVC(kernel="rbf"), Ztr, Zte, "classical")
    score(f"Logistic regression ({n_qubits} PCA features)", LogisticRegression(max_iter=1000), Ztr, Zte, "classical")
    score("SVC-RBF (all 30 features)", SVC(kernel="rbf"), Xtr, Xte, "classical")

    K = kernel.evaluate(Ztr[:12])
    return {"dataset": "UCI Phishing Websites (CC BY 4.0), balanced subset", "n_train": n_train, "n_test": n_test,
            "n_qubits": n_qubits, "feature_map": f"ZZFeatureMap(reps={reps}, linear entanglement)",
            "bandwidth_sweep": sweep, "chosen_bandwidth": best_bw,
            "pca_explained_variance": float(pca.explained_variance_ratio_.sum()),
            "results": results, "kernel_sample": np.round(K, 3).tolist(),
            "circuit_depth": fmap.decompose().depth(),
            "verdict": _verdict(results)}


def _verdict(results) -> str:
    q = next(r for r in results if r["kind"] == "quantum")
    best_c = max((r for r in results if r["kind"] == "classical" and r["features"] == q["features"]),
                 key=lambda r: r["accuracy"])
    diff = q["accuracy"] - best_c["accuracy"]
    if diff > 0.02:
        return f"Quantum kernel beat the best same-feature classical model by {diff:.1%} on this split - interesting, but small data; not evidence of advantage."
    if diff < -0.02:
        return f"Classical won by {-diff:.1%} on the same features - the usual result today for tabular data."
    return "Quantum kernel and classical baselines are statistically tied on the same features - the usual result today."

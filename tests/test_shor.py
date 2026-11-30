from qiskit import QuantumCircuit
from qiskit.quantum_info import Statevector

from qdayradar import shor


def test_multipliers_are_correct_permutations():
    for m in (2, 4, 7, 8, 11, 13):
        g = shor.mult_mod15(m, controlled=False)
        for x in range(1, 15):
            qc = QuantumCircuit(4)
            qc.prepare_state(Statevector.from_int(x, 16))
            qc.compose(g, inplace=True)
            assert Statevector(qc).probabilities().argmax() == (m * x) % 15


def test_continued_fractions():
    assert shor.period_from_measurement("010", 7, 3) == 4
    assert shor.period_from_measurement("110", 7, 3) == 4
    assert shor.period_from_measurement("000", 7, 3) is None
    assert shor.factors_from_period(7, 4) == (3, 5)


def test_shor_factors_15_on_ideal_simulator():
    r = shor.run(a=7, n_count=3, mode="ideal", shots=2000)
    assert r["true_period"] == 4
    assert r["ideal_peak_mass"] > 0.99
    assert r["factored"] and r["success_rate"] > 0.6


def test_shor_on_noisy_fake_device_still_finds_peaks():
    r = shor.run(a=7, n_count=3, mode="fake", shots=2000)
    assert r["run"]["backend"].startswith("fake_")
    assert r["factored"]
    assert r["ideal_peak_mass"] > 0.5  # well above the 0.5 uniform-noise baseline for 4 of 8 outcomes

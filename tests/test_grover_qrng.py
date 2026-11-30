from qdayradar import grover, qrng


def test_grover_ideal():
    r = grover.run("101", "ideal", 2000)
    assert r["iterations"] == 2
    assert r["success_rate"] > 0.9


def test_grover_noisy_beats_random():
    r = grover.run("110", "fake", 2000)
    assert r["success_rate"] > 3 * r["random_guess"]


def test_health_tests_detect_bias():
    assert not qrng.health_report("1" * 4096)["repetition_count"]["pass"]
    assert not qrng.monobit("1110" * 1000)["pass"]


def test_von_neumann():
    assert qrng.von_neumann("0110001110") == "011"


def test_qrng_ideal_passes_and_mints_seed():
    r = qrng.run(8, 1024, "ideal")
    assert r["raw"]["n_bits"] == 8192
    assert r["raw"]["monobit"]["pass"] and r["raw"]["repetition_count"]["pass"]
    assert len(r["seed_sha256"]) == 64

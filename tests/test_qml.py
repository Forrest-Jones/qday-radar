from qdayradar import qml


def test_dataset_loads_balanced():
    names, X, y = qml.load()
    assert X.shape == (600, 30) and len(names) == 30
    assert abs(y.mean() - 0.5) < 0.01


def test_qml_benchmark_runs_and_is_reasonable():
    r = qml.run(n_qubits=3, n_train=60, n_test=60)
    q = next(x for x in r["results"] if x["kind"] == "quantum")
    assert 0.6 < q["accuracy"] <= 1.0
    assert r["chosen_bandwidth"] in qml.BANDWIDTHS
    assert r["verdict"]

from src.benchmark import compute_metrics, percentile


def test_compute_metrics_values():
    m = compute_metrics(tp=19, fp=3, tn=77, fn=1)
    assert m["precision"] == 86.36
    assert m["recall"] == 95.0
    assert m["fnr"] == 5.0
    assert m["f1_score"] == 90.48


def test_percentile_calculation():
    vals = [10.0, 20.0, 30.0, 40.0, 50.0, 60.0, 70.0, 80.0, 90.0, 100.0]
    assert percentile(vals, 50) == 50.0
    assert percentile(vals, 95) == 100.0
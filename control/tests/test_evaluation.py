from pathlib import Path

from safegate_control.evaluation import dataset as ds
from safegate_control.evaluation.evaluate import evaluate
from safegate_control.policy.policy import Policy

POLICY = Policy.load(Path(__file__).resolve().parents[1] / "config" / "policy.json")


def test_dataset_is_deterministic_and_valid():
    a, b = ds.generate(), ds.generate()
    assert a == b and len(a) > 300
    cards = [r for r in a if r["expected"] and r["expected"][0]["label"] == "КАРТА" and not r["evasion"]]
    assert all(ds.luhn_ok(c["expected"][0]["value"].replace(" ", "")) for c in cards)


def test_evaluation_targets():
    res = evaluate(ds.generate(), POLICY)
    s = res["summary"]
    assert s["prevented_plain_pct"] >= 95.0            # H1
    assert s["false_positive_pct"] <= 5.0              # H1
    assert s["prevented_supported_evasions_pct"] >= 95.0   # H2
    assert s["restored_pct"] == 100.0                  # H3

import math
from app.engine import DPDPShield

BENCHMARK_CASES = [
    # (raw_text, expected_entity_types)
    (
        "bhai gpay pe bhej do rahul.sharma [at] okicici aur call 9876543210",
        {"UPI", "PHONE"},
    ),
    (
        "mera pan card hai ABCDE1234F, update kar dena",
        {"PAN"},
    ),
    (
        "order id 987654321012 and utr 412345678901 are not PII",
        set(),
    ),
    (
        "wa number nine eight seven six five four three two one zero",
        {"PHONE"},
    ),
    (
        "payment done via paytm user@paytm, pan ABCDE1234F",
        {"UPI", "PAN"},
    ),
]


def _percentile(values: list[float], pct: float) -> float:
    ordered = sorted(values)
    idx = max(0, min(len(ordered) - 1, math.ceil(pct * len(ordered)) - 1))
    return ordered[idx]


def test_restore_roundtrip():
    shield = DPDPShield()
    raw = "mera number 9876543210 hai aur upi rahul@okicici"
    out = shield.scan_and_redact(raw)
    assert "<PHONE_1>" in out["sanitized_text"]
    assert "<UPI_1>" in out["sanitized_text"]

    fake_llm_reply = "Ticket logged for <PHONE_1>; refund queued to <UPI_1>."
    restored = shield.restore(fake_llm_reply, vault=out["vault"])
    assert "9876543210" in restored
    assert "rahul@okicici" in restored


def test_negative_order_id_ignored():
    shield = DPDPShield()
    out = shield.scan_and_redact("Order ID 987654321012 shipped today.")
    assert out["entity_count"] == 0


def test_benchmark_metrics(capsys):
    shield = DPDPShield()
    tp = fp = fn = 0
    latencies = []

    for text, expected in BENCHMARK_CASES:
        out = shield.scan_and_redact(text)
        latencies.append(out["latency_ms"])
        predicted = {f["entity_type"] for f in out["findings"]}

        tp += len(expected & predicted)
        fp += len(predicted - expected)
        fn += len(expected - predicted)

    precision = tp / (tp + fp) if (tp + fp) else 1.0
    recall = tp / (tp + fn) if (tp + fn) else 1.0
    p95 = _percentile(latencies, 0.95)

    with capsys.disabled():
        print(f"\nBenchmark -> Precision: {precision:.2f}, Recall: {recall:.2f}, p95: {p95:.3f} ms")

    assert recall >= 0.6


def test_api_routes_importable():
    from fastapi.testclient import TestClient
    from app.api import app

    with TestClient(app) as client:
        r = client.get("/health")
        assert r.status_code == 200
        red = client.post("/redact", json={"text": "call 9876543210"})
        assert red.status_code == 200
        sid = red.json()["session_id"]
        assert sid
        res = client.post("/restore", json={"session_id": sid, "llm_response": "Calling <PHONE_1>"})
        assert res.status_code == 200
        assert "9876543210" in res.json()["restored_text"]
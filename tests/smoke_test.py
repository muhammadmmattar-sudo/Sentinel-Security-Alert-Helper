"""Focused smoke tests for Sentinel FIS engine and Flask API."""

import io
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
BACKEND_DIR = PROJECT_ROOT / "backend"
sys.path.insert(0, str(PROJECT_ROOT))

from backend.app import create_app
from backend.engine import MamdaniSIEMTriage, UNSWNormalizer


def test_mamdani_stability():
    fis = MamdaniSIEMTriage(cutoff=58.5)
    benign = fis.score_one([1.0, 1.0, 1.0, 4.5])
    attack = fis.score_one([8.5, 8.0, 8.2, 9.5])

    assert 0.0 <= benign.score <= 100.0
    assert 0.0 <= attack.score <= 100.0
    assert benign.score < attack.score
    assert benign.queue == "Ignore / Auto-Close"
    assert attack.queue == "Immediate Escalation"
    assert len(fis.y_grid) == 201


def test_normalizer_clamps_and_services():
    normalizer = UNSWNormalizer(rate_q99=1.0, freq_q99=1.0, ttl_max=6.0)
    values = normalizer.normalize({"x1": -4, "x2": 15, "x3": 5, "x4": 9})
    assert values == [0.0, 10.0, 5.0, 9.0]

    unsw = normalizer.normalize({
        "rate": 1.0,
        "ct_srv_src": 1.0,
        "ct_state_ttl": 3.0,
        "service": "ssh",
    })
    assert len(unsw) == 4
    assert unsw[3] == 9.2


def test_api_single_and_batch():
    app = create_app()
    app.config.update(TESTING=True)
    client = app.test_client()

    health = client.get("/health")
    assert health.status_code == 200
    assert health.get_json()["rules"] == 16

    single = client.post("/score", json={"x1": 8.5, "x2": 8.0, "x3": 8.2, "x4": 9.5})
    assert single.status_code == 200
    body = single.get_json()
    assert body["queue"] == "Immediate Escalation"
    assert body["classification"] == "Attack"
    assert len(body["firing_strengths"]) > 0

    batch = client.post("/score/batch", json={"alerts": [
        {"x1": 1.0, "x2": 1.0, "x3": 1.0, "x4": 4.5},
        {"x1": 8.5, "x2": 8.0, "x3": 8.2, "x4": 9.5},
    ]})
    assert batch.status_code == 200
    batch_body = batch.get_json()
    assert batch_body["processed"] == 2
    assert batch_body["failed"] == 0
    assert sum(batch_body["queue_counts"].values()) == 2

    csv_file = (PROJECT_ROOT / "tests" / "sample_alerts.csv").read_bytes()
    csv_batch = client.post(
        "/score/batch",
        data={"file": (io.BytesIO(csv_file), "sample_alerts.csv")},
        content_type="multipart/form-data",
    )
    assert csv_batch.status_code == 200
    assert csv_batch.get_json()["processed"] == 2

    # Verify large datasets (>10,000 rows) are supported without limit and return live benchmark stats
    large_rows = 15000
    large_csv = "x1,x2,x3,x4,label\n" + ("1.0,1.0,1.0,4.5,0\n8.5,8.0,8.2,9.5,1\n" * (large_rows // 2))
    large_batch = client.post(
        "/score/batch?preview_limit=100",
        data={"file": (io.BytesIO(large_csv.encode("utf-8")), "large_alerts.csv")},
        content_type="multipart/form-data",
    )
    assert large_batch.status_code == 200
    large_body = large_batch.get_json()
    assert large_body["total"] == large_rows
    assert large_body["processed"] == large_rows
    assert large_body["failed"] == 0
    assert sum(large_body["queue_counts"].values()) == large_rows
    assert large_body["queue_counts"]["Ignore / Auto-Close"] == large_rows // 2
    assert large_body["queue_counts"]["Immediate Escalation"] == large_rows // 2
    assert len(large_body["results"]) == 100
    assert large_body["results_truncated"] is True

    bench = large_body["benchmark"]
    assert bench["has_labels"] is True
    assert bench["attack_count"] == large_rows // 2
    assert bench["detected_attacks"] == large_rows // 2
    assert bench["models"]["Mamdani"]["f1"] == 100.0
    assert bench["models"]["Crisp"]["f1"] == 100.0
    assert bench["models"]["CART"]["f1"] == 100.0
    assert len(bench["noise"]) == 4
    assert bench["noise"][0]["sigma"] == 0.0
    assert bench["noise"][0]["Mamdani"]["f1"] == bench["models"]["Mamdani"]["f1"]
    assert len(bench["rule_stats"]) == 16
    assert sum(bench["score_histogram"]["total"]) == large_rows
    assert len(bench["feature_means"]) == 4
    assert 0.0 <= bench["mean_score"] <= 100.0

    # Verify paginated filtering by queue and classification across the full cached batch
    batch_id = large_body["batch_id"]
    assert large_body["classification_counts"] == {"Attack": large_rows // 2, "Benign": large_rows // 2}

    atk_page = client.get(f"/score/batch/{batch_id}/rows?classification=Attack&offset=100&limit=50")
    assert atk_page.status_code == 200
    atk_body = atk_page.get_json()
    assert atk_body["total_matching"] == large_rows // 2
    assert len(atk_body["results"]) == 50
    assert all(row["classification"] == "Attack" for row in atk_body["results"])

    ign_page = client.get(f"/score/batch/{batch_id}/rows?queue=Ignore%20/%20Auto-Close&offset=0&limit=25")
    assert ign_page.status_code == 200
    ign_body = ign_page.get_json()
    assert ign_body["total_matching"] == large_rows // 2
    assert len(ign_body["results"]) == 25
    assert all(row["queue"] == "Ignore / Auto-Close" for row in ign_body["results"])


def test_vectorized_matches_single():
    fis = MamdaniSIEMTriage(cutoff=58.5)
    sample = [
        [1.0, 1.0, 1.0, 4.5],
        [6.9, 6.6, 1.8, 6.0],
        [4.4, 6.8, 7.2, 9.2],
        [5.8, 5.2, 6.3, 8.8],
        [8.5, 8.0, 8.2, 9.5],
        [-5.0, 12.0, 5.0, 20.0],
    ]
    vec_scores = fis.score(sample)
    for row, vec_score in zip(sample, vec_scores):
        assert vec_score == fis.score_one(row).score


if __name__ == "__main__":
    test_mamdani_stability()
    test_normalizer_clamps_and_services()
    test_vectorized_matches_single()
    test_api_single_and_batch()
    print("Sentinel FIS smoke tests passed.")

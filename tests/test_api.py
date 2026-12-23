"""Automated tests for the CloudTrail Sentinel FastAPI backend."""

from __future__ import annotations

import json
from pathlib import Path

from fastapi.testclient import TestClient

from api.main import app, create_app

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SAMPLES_DIR = PROJECT_ROOT / "data" / "samples"

client = TestClient(app)


def test_health_endpoint() -> None:
    resp = client.get("/health")
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "ok"
    assert body["models_ready"] is True
    assert body["metrics_ready"] is True
    assert set(body["available_methods"]) == {"heuristic_rules", "isolation_forest", "random_forest"}


def test_models_and_metrics_endpoints() -> None:
    resp_models = client.get("/models")
    assert resp_models.status_code == 200
    models = resp_models.json()["models"]
    assert len(models) == 3

    resp_metrics = client.get("/metrics")
    assert resp_metrics.status_code == 200
    metrics = resp_metrics.json()
    assert "test_dataset" in metrics
    assert set(metrics["models"].keys()) == {"heuristic_rules", "isolation_forest", "random_forest"}


def test_analyze_valid_sample_files() -> None:
    sample_path = SAMPLES_DIR / "mixed_activity.json"
    raw_bytes = sample_path.read_bytes()

    for method in ["heuristic_rules", "isolation_forest", "random_forest"]:
        resp = client.post(
            "/analyze",
            files={"file": ("mixed_activity.json", raw_bytes, "application/json")},
            data={"method": method},
        )
        assert resp.status_code == 200, f"Failed for {method}: {resp.text}"
        body = resp.json()
        assert body["method"] == method
        assert body["filename"] == "mixed_activity.json"
        assert body["validation"]["is_valid"] is True
        assert body["summary"]["total_events"] > 0
        assert isinstance(body["alerts"], list)
        assert isinstance(body["windows"], list)


def test_analyze_invalid_file_and_error_handling(tmp_path: Path) -> None:
    # 1. Empty file -> 400
    resp_empty = client.post(
        "/analyze",
        files={"file": ("empty.json", b"", "application/json")},
        data={"method": "random_forest"},
    )
    assert resp_empty.status_code == 400

    # 2. Malformed JSON -> 400
    resp_bad_json = client.post(
        "/analyze",
        files={"file": ("broken.json", b"{not valid json", "application/json")},
        data={"method": "random_forest"},
    )
    assert resp_bad_json.status_code == 400

    # 3. Unsupported structure (missing Records) -> 422
    resp_no_records = client.post(
        "/analyze",
        files={"file": ("wrong.json", json.dumps({"events": []}).encode(), "application/json")},
        data={"method": "random_forest"},
    )
    assert resp_no_records.status_code == 422

    # 4. Invalid model selection -> 400
    valid_bytes = (SAMPLES_DIR / "normal_activity.json").read_bytes()
    resp_bad_model = client.post(
        "/analyze",
        files={"file": ("normal_activity.json", valid_bytes, "application/json")},
        data={"method": "deep_neural_magic"},
    )
    assert resp_bad_model.status_code == 400

    # 5. Missing trained models -> 503
    untrained_app = create_app(
        models_dir=tmp_path / "no_models",
        metrics_path=tmp_path / "no_metrics.json",
        audit_log_path=tmp_path / "audit_untrained.jsonl",
    )
    untrained_client = TestClient(untrained_app)
    resp_no_models = untrained_client.post(
        "/analyze",
        files={"file": ("normal_activity.json", valid_bytes, "application/json")},
        data={"method": "random_forest"},
    )
    assert resp_no_models.status_code == 503


def test_audit_log_tracing_endpoint(tmp_path: Path) -> None:
    audit_file = tmp_path / "audit_log.jsonl"
    traced_app = create_app(audit_log_path=audit_file)
    traced_client = TestClient(traced_app)

    raw_bytes = (SAMPLES_DIR / "privilege_escalation_demo.json").read_bytes()
    resp = traced_client.post(
        "/analyze",
        files={"file": ("privilege_escalation_demo.json", raw_bytes, "application/json")},
        data={"method": "random_forest"},
    )
    assert resp.status_code == 200
    assert resp.json()["summary"]["anomalies_detected"] >= 1

    audit_resp = traced_client.get("/audit-logs?limit=10")
    assert audit_resp.status_code == 200
    body = audit_resp.json()
    assert body["count"] == 1
    entry = body["entries"][0]
    assert entry["status"] == "analyzed"
    assert entry["filename"] == "privilege_escalation_demo.json"
    assert entry["method"] == "random_forest"
    assert entry["anomalies_detected"] >= 1

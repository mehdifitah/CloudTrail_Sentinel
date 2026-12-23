"""FastAPI backend for CloudTrail Sentinel.

Exposes five lightweight endpoints:
  - GET  /health     : application & model readiness status
  - GET  /models     : supported detection methods and saved thresholds
  - GET  /metrics    : saved test-set evaluation metrics from reports/metrics.json
  - POST /analyze    : upload a CloudTrail JSON file and run anomaly detection
  - GET  /audit-logs : retrieve traced analysis decisions from logs/audit_log.jsonl

Interactive Swagger documentation is available automatically at `/docs`.
"""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any

from fastapi import FastAPI, File, Form, HTTPException, Query, Request, UploadFile

from src.detector import (
    CloudTrailDetector,
    DEFAULT_MODELS_DIR,
    ModelArtifactsNotFoundError,
    PayloadValidationError,
    list_available_models,
)

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_METRICS_PATH = PROJECT_ROOT / "reports" / "metrics.json"
DEFAULT_AUDIT_LOG_PATH = PROJECT_ROOT / "logs" / "audit_log.jsonl"


def _append_audit_entry(audit_log_path: Path, entry: dict[str, Any]) -> None:
    """Append a single structured JSON-Lines audit record to disk."""
    audit_log_path.parent.mkdir(parents=True, exist_ok=True)
    record = {
        "timestamp_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        **entry,
    }
    with audit_log_path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(record, ensure_ascii=False) + "\n")


def _read_audit_entries(audit_log_path: Path, limit: int = 50) -> list[dict[str, Any]]:
    """Read the most recent audit log entries (newest first)."""
    if not audit_log_path.exists():
        return []
    entries: list[dict[str, Any]] = []
    with audit_log_path.open("r", encoding="utf-8") as fh:
        for line in fh:
            text = line.strip()
            if not text:
                continue
            try:
                entries.append(json.loads(text))
            except json.JSONDecodeError:
                continue
    return list(reversed(entries[-limit:]))


def create_app(
    models_dir: Path = DEFAULT_MODELS_DIR,
    metrics_path: Path = DEFAULT_METRICS_PATH,
    audit_log_path: Path = DEFAULT_AUDIT_LOG_PATH,
) -> FastAPI:
    """Create and configure the CloudTrail Sentinel FastAPI application."""
    app = FastAPI(
        title="CloudTrail Sentinel API",
        description="AI-Powered AWS IAM Anomaly Detection for Synthetic CloudTrail Logs",
        version="1.1.0",
    )

    detector = CloudTrailDetector(models_dir=models_dir)

    @app.get("/health")
    def health() -> dict[str, Any]:
        models_info = list_available_models(models_dir=models_dir)
        models_ready = all(m["ready"] for m in models_info)
        return {
            "status": "ok",
            "application": "CloudTrail Sentinel",
            "models_ready": models_ready,
            "metrics_ready": metrics_path.exists(),
            "audit_log_path": str(audit_log_path),
            "available_methods": [m["key"] for m in models_info],
        }

    @app.get("/models")
    def get_models() -> dict[str, Any]:
        return {
            "models": list_available_models(models_dir=models_dir),
        }

    @app.get("/metrics")
    def get_metrics() -> dict[str, Any]:
        if not metrics_path.exists():
            raise HTTPException(
                status_code=404,
                detail="Evaluation metrics not found. Run 'python -m src.evaluate' first.",
            )
        with metrics_path.open("r", encoding="utf-8") as fh:
            return json.load(fh)

    @app.get("/audit-logs")
    def get_audit_logs(limit: int = Query(default=50, ge=1, le=500)) -> dict[str, Any]:
        entries = _read_audit_entries(audit_log_path, limit=limit)
        return {
            "count": len(entries),
            "entries": entries,
        }

    @app.post("/analyze")
    async def analyze_logs(
        request: Request,
        file: UploadFile = File(...),
        method: str = Form("random_forest"),
    ) -> dict[str, Any]:
        selected_method = request.query_params.get("method") or method
        filename = file.filename or "uploaded.json"

        raw_bytes = await file.read()
        if not raw_bytes or not raw_bytes.strip():
            _append_audit_entry(
                audit_log_path,
                {
                    "status": "rejected",
                    "http_status": 400,
                    "filename": filename,
                    "method": selected_method,
                    "reason": "Uploaded file is empty.",
                },
            )
            raise HTTPException(status_code=400, detail="Uploaded file is empty.")

        try:
            payload = json.loads(raw_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            _append_audit_entry(
                audit_log_path,
                {
                    "status": "rejected",
                    "http_status": 400,
                    "filename": filename,
                    "method": selected_method,
                    "reason": f"Invalid JSON file: {exc}",
                },
            )
            raise HTTPException(status_code=400, detail=f"Invalid JSON file: {exc}") from exc

        try:
            result = detector.analyze_payload(payload, method=selected_method)
        except ValueError as exc:
            if isinstance(exc, PayloadValidationError):
                _append_audit_entry(
                    audit_log_path,
                    {
                        "status": "rejected",
                        "http_status": 422,
                        "filename": filename,
                        "method": selected_method,
                        "reason": f"Schema validation failed: {exc}",
                    },
                )
                raise HTTPException(
                    status_code=422,
                    detail={
                        "message": f"CloudTrail schema validation failed: {exc}",
                        "validation": exc.validation_summary,
                    },
                ) from exc
            _append_audit_entry(
                audit_log_path,
                {
                    "status": "rejected",
                    "http_status": 400,
                    "filename": filename,
                    "method": selected_method,
                    "reason": str(exc),
                },
            )
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except ModelArtifactsNotFoundError as exc:
            _append_audit_entry(
                audit_log_path,
                {
                    "status": "error",
                    "http_status": 503,
                    "filename": filename,
                    "method": selected_method,
                    "reason": str(exc),
                },
            )
            raise HTTPException(status_code=503, detail=str(exc)) from exc

        result["filename"] = filename
        summary = result["summary"]
        alerts = result["alerts"]
        _append_audit_entry(
            audit_log_path,
            {
                "status": "analyzed",
                "http_status": 200,
                "filename": filename,
                "method": result["method"],
                "threshold": result["threshold"],
                "total_events": summary["total_events"],
                "total_windows": summary["total_windows"],
                "anomalies_detected": summary["anomalies_detected"],
                "high_risk_alerts": summary["high_risk_alerts"],
                "alerted_identities": sorted({a["identity"] for a in alerts}),
                "max_risk_score": max((a["risk_score"] for a in alerts), default=0.0),
            },
        )
        return result

    return app


app = create_app()

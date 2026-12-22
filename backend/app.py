"""Flask backend for Sentinel Mamdani SOC triage."""

from __future__ import annotations

from collections import OrderedDict
import json
import logging
import os
import time
from typing import Any
import uuid

import numpy as np
import pandas as pd
from flask import Flask, jsonify, request
from flask_cors import CORS

try:
    from .engine import MamdaniSIEMTriage, UNSWNormalizer, evaluate_batch_benchmark
except ImportError:
    from engine import MamdaniSIEMTriage, UNSWNormalizer, evaluate_batch_benchmark


class JsonLogFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload = getattr(record, "structured", None)
        if isinstance(payload, dict):
            return json.dumps(payload, ensure_ascii=False)
        return json.dumps({"level": record.levelname, "message": record.getMessage()})


def create_app() -> Flask:
    app = Flask(__name__)
    CORS(app, resources={r"/*": {"origins": "*"}})

    logger = logging.getLogger("sentinel.fis")
    logger.setLevel(logging.INFO)
    logger.propagate = False
    if not logger.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(JsonLogFormatter())
        logger.addHandler(handler)

    normalizer = UNSWNormalizer()
    training_csv = os.getenv("SENTINEL_TRAINING_CSV")
    if training_csv:
        training_path = os.path.abspath(training_csv)
        if os.path.exists(training_path):
            normalizer.fit(pd.read_csv(training_path))
            app.logger.info("Fitted UNSW normalizer from training CSV: %s", training_path)
        else:
            app.logger.warning("SENTINEL_TRAINING_CSV does not exist: %s", training_path)

    fis = MamdaniSIEMTriage(cutoff=58.5)
    batch_cache: OrderedDict[str, dict[str, Any]] = OrderedDict()
    max_cached_batches = 3

    def normalize_alert(raw: dict[str, Any]) -> list[float]:
        return normalizer.normalize(raw)

    def score_and_log(raw: dict[str, Any]) -> dict[str, Any]:
        try:
            normalized = normalize_alert(raw)
        except (TypeError, ValueError) as exc:
            raise ValueError(str(exc)) from exc

        result = fis.score_one(normalized)
        record = {
            "event": "fis_score",
            "raw_telemetry": raw,
            "normalized_x1_x4": [result.x1, result.x2, result.x3, result.x4],
            "firing_strengths": result.firing_strengths,
            "y_star": result.score,
            "classification": result.classification,
            "queue": result.queue,
        }
        logger.info("alert scored", extra={"structured": record})

        return {
            "score": result.score,
            "y_star": result.score,
            "classification": result.classification,
            "queue": result.queue,
            "x1": result.x1,
            "x2": result.x2,
            "x3": result.x3,
            "x4": result.x4,
            "normalized_x1_x4": [result.x1, result.x2, result.x3, result.x4],
            "firing_strengths": result.firing_strengths,
        }

    @app.get("/health")
    def health():
        return jsonify({
            "status": "ok",
            "engine": "MamdaniSIEMTriage",
            "rules": 16,
            "cutoff": 58.5,
            "normalizer": "UNSW-fitted" if training_csv and os.path.exists(os.path.abspath(training_csv)) else "built-in-default",
        })

    @app.post("/score")
    def score():
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            return jsonify({"error": "JSON body must be an object"}), 400
        try:
            return jsonify(score_and_log(payload))
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400

    @app.post("/score/batch")
    def score_batch():
        preview_limit_raw = request.args.get("preview_limit")
        preview_limit: int | None = None
        if preview_limit_raw is not None:
            try:
                parsed = int(preview_limit_raw)
                if parsed > 0:
                    preview_limit = parsed
            except ValueError:
                return jsonify({"error": "preview_limit must be a positive integer"}), 400

        uploaded = request.files.get("file")
        valid_indices: np.ndarray
        X_valid: np.ndarray
        y_labels: np.ndarray | None = None
        errors: list[dict[str, Any]] = []
        total_alerts = 0
        dataset_name = "JSON batch"

        if uploaded:
            filename = (uploaded.filename or "").lower()
            dataset_name = uploaded.filename or "Uploaded CSV"
            if not filename.endswith(".csv"):
                return jsonify({"error": "Uploaded file must be a CSV"}), 400
            try:
                frame = pd.read_csv(uploaded.stream)
            except Exception as exc:
                return jsonify({"error": f"Could not parse CSV: {exc}"}), 400

            total_alerts = len(frame)
            if total_alerts == 0:
                return jsonify({"error": "No alerts supplied"}), 400

            try:
                valid_indices, X_valid, errors = normalizer.normalize_dataframe(frame)
            except ValueError as exc:
                return jsonify({"error": str(exc)}), 400

            label_col = next((col for col in frame.columns if str(col).strip().lower() == "label"), None)
            if label_col is not None and len(valid_indices):
                y_labels = pd.to_numeric(frame[label_col].iloc[valid_indices], errors="coerce").to_numpy(dtype=float)
        else:
            payload = request.get_json(silent=True)
            if isinstance(payload, dict) and isinstance(payload.get("alerts"), list):
                alerts = payload["alerts"]
            elif isinstance(payload, list):
                alerts = payload
            else:
                return jsonify({"error": "Send JSON alerts or multipart field 'file' containing CSV"}), 400

            total_alerts = len(alerts)
            if total_alerts == 0:
                return jsonify({"error": "No alerts supplied"}), 400

            norm_rows: list[list[float]] = []
            norm_indices: list[int] = []
            raw_labels: list[float] = []
            saw_label = False
            for index, raw in enumerate(alerts):
                if not isinstance(raw, dict):
                    errors.append({"index": index, "error": "Alert must be an object"})
                    continue
                try:
                    norm_rows.append(normalize_alert(raw))
                    norm_indices.append(index)
                    if "label" in raw:
                        saw_label = True
                        try:
                            raw_labels.append(float(raw["label"]))
                        except (TypeError, ValueError):
                            raw_labels.append(float("nan"))
                    else:
                        raw_labels.append(float("nan"))
                except (TypeError, ValueError) as exc:
                    errors.append({"index": index, "error": str(exc)})

            valid_indices = np.array(norm_indices, dtype=int)
            X_valid = np.array(norm_rows, dtype=float) if norm_rows else np.empty((0, 4), dtype=float)
            if saw_label and len(raw_labels):
                y_labels = np.array(raw_labels, dtype=float)

        t_score0 = time.perf_counter()
        scores, rule_stats = fis.score_with_stats(X_valid) if len(X_valid) else (np.empty(0, dtype=float), [])
        mamdani_elapsed = time.perf_counter() - t_score0

        queue_counts = {
            "Ignore / Auto-Close": int(np.sum(scores < 30.0)),
            "L1 Monitor": int(np.sum((scores >= 30.0) & (scores < 48.0))),
            "L1 Investigate": int(np.sum((scores >= 48.0) & (scores < 58.5))),
            "Immediate Escalation": int(np.sum(scores >= 58.5)),
        }
        classification_counts = {
            "Attack": int(np.sum(scores >= fis.cutoff)),
            "Benign": int(np.sum(scores < fis.cutoff)),
        }

        batch_id = uuid.uuid4().hex[:12]
        batch_cache[batch_id] = {
            "dataset": dataset_name,
            "valid_indices": valid_indices,
            "X_valid": X_valid,
            "scores": scores,
        }
        while len(batch_cache) > max_cached_batches:
            batch_cache.popitem(last=False)

        benchmark = evaluate_batch_benchmark(
            fis=fis,
            X_valid=X_valid,
            scores=scores,
            mamdani_elapsed_sec=mamdani_elapsed,
            y_labels=y_labels,
            rule_stats=rule_stats,
        )
        benchmark["dataset"] = dataset_name

        result_count = len(scores) if preview_limit is None else min(len(scores), preview_limit)
        results: list[dict[str, Any]] = []
        for pos in range(result_count):
            detail = fis.score_one(X_valid[pos])
            results.append({
                "index": int(valid_indices[pos]),
                "score": detail.score,
                "y_star": detail.score,
                "classification": detail.classification,
                "queue": detail.queue,
                "x1": detail.x1,
                "x2": detail.x2,
                "x3": detail.x3,
                "x4": detail.x4,
                "normalized_x1_x4": [detail.x1, detail.x2, detail.x3, detail.x4],
                "firing_strengths": detail.firing_strengths,
            })

        returned_errors = errors if preview_limit is None else errors[:preview_limit]

        logger.info(
            "batch scored",
            extra={
                "structured": {
                    "event": "fis_batch_score",
                    "batch_id": batch_id,
                    "dataset": dataset_name,
                    "total": total_alerts,
                    "processed": int(len(scores)),
                    "failed": len(errors),
                    "queue_counts": queue_counts,
                }
            },
        )

        return jsonify({
            "batch_id": batch_id,
            "total": total_alerts,
            "processed": int(len(scores)),
            "failed": len(errors),
            "queue_counts": queue_counts,
            "classification_counts": classification_counts,
            "benchmark": benchmark,
            "results": results,
            "errors": returned_errors,
            "results_truncated": len(scores) > len(results),
        })

    @app.get("/score/batch/<batch_id>/rows")
    def score_batch_rows(batch_id: str):
        cached = batch_cache.get(batch_id)
        if cached is None:
            return jsonify({"error": "Batch not found or expired. Re-upload the CSV to browse entries."}), 404

        queue_param = (request.args.get("queue") or "all").strip()
        class_param = (request.args.get("classification") or "all").strip()
        try:
            offset = max(0, int(request.args.get("offset", "0")))
            limit = int(request.args.get("limit", "100"))
        except ValueError:
            return jsonify({"error": "offset and limit must be integers"}), 400
        limit = max(1, min(limit, 1000))

        scores: np.ndarray = cached["scores"]
        X_valid: np.ndarray = cached["X_valid"]
        valid_indices: np.ndarray = cached["valid_indices"]

        mask = np.ones(len(scores), dtype=bool)
        q_lower = queue_param.lower()
        if q_lower not in ("", "all"):
            if q_lower == "ignore / auto-close":
                mask &= scores < 30.0
            elif q_lower == "l1 monitor":
                mask &= (scores >= 30.0) & (scores < 48.0)
            elif q_lower == "l1 investigate":
                mask &= (scores >= 48.0) & (scores < 58.5)
            elif q_lower == "immediate escalation":
                mask &= scores >= 58.5
            else:
                return jsonify({"error": f"Unknown queue filter: {queue_param}"}), 400

        c_lower = class_param.lower()
        if c_lower not in ("", "all"):
            if c_lower == "attack":
                mask &= scores >= fis.cutoff
            elif c_lower == "benign":
                mask &= scores < fis.cutoff
            else:
                return jsonify({"error": f"Unknown classification filter: {class_param}"}), 400

        matched = np.flatnonzero(mask)
        total_matching = int(len(matched))
        page_positions = matched[offset : offset + limit]

        rows: list[dict[str, Any]] = []
        for pos in page_positions:
            score_val = float(scores[pos])
            x_row = X_valid[pos]
            rows.append({
                "index": int(valid_indices[pos]),
                "score": score_val,
                "y_star": score_val,
                "classification": "Attack" if score_val >= fis.cutoff else "Benign",
                "queue": fis.queue(score_val),
                "x1": float(x_row[0]),
                "x2": float(x_row[1]),
                "x3": float(x_row[2]),
                "x4": float(x_row[3]),
            })

        return jsonify({
            "batch_id": batch_id,
            "dataset": cached["dataset"],
            "queue": queue_param if q_lower != "" else "all",
            "classification": class_param if c_lower != "" else "all",
            "total_matching": total_matching,
            "offset": offset,
            "limit": limit,
            "results": rows,
        })

    return app


app = create_app()


if __name__ == "__main__":
    debug_mode = os.getenv("FLASK_DEBUG", "0").strip().lower() in ("1", "true", "yes")
    app.run(host="127.0.0.1", port=5000, debug=debug_mode)

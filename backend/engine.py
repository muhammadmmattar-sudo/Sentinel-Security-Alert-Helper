"""Mamdani FIS engine and telemetry normalizers for the Sentinel SOC dashboard."""

from __future__ import annotations

from dataclasses import dataclass
import time
from typing import Iterable, Mapping, Sequence

import numpy as np
import pandas as pd


CUTOFF = 58.5
Y_GRID = np.linspace(0.0, 100.0, 201)

RULES = (
    ("high", "any", "med", "high", "Critical"),
    ("any", "any", "high", "high", "Critical"),
    ("med", "high", "med", "high", "Critical"),
    ("high", "high", "med", "any", "Critical"),
    ("high", "any", "high", "any", "Critical"),
    ("med", "any", "high", "med", "High"),
    ("high", "high", "low", "high", "High"),
    ("med", "high", "med", "med", "High"),
    ("low", "high", "high", "high", "High"),
    ("high", "med", "low", "med", "Low"),
    ("med", "med", "low", "any", "Low"),
    ("low", "med", "med", "low", "Low"),
    ("low", "low", "low", "any", "Ignore"),
    ("low", "med", "low", "low", "Ignore"),
    ("med", "low", "low", "low", "Ignore"),
    ("any", "any", "low", "low", "Ignore"),
)


def trapmf(x: np.ndarray, a: float, b: float, c: float, d: float) -> np.ndarray:
    left = np.where(b > a, (x - a) / np.where(b > a, b - a, 1.0), np.where(x >= a, 1.0, 0.0))
    right = np.where(d > c, (d - x) / np.where(d > c, d - c, 1.0), np.where(x <= d, 1.0, 0.0))
    return np.clip(np.minimum(left, right), 0.0, 1.0)


def trimf(x: np.ndarray, a: float, b: float, c: float) -> np.ndarray:
    return trapmf(x, a, b, b, c)


class UNSWNormalizer:
    """Fitted, no-leakage normalizer for UNSW-NB15 raw telemetry.

    The normalizer may be fitted only on explicitly supplied training data.
    Production/incoming batch data is transformed, never used to fit q99 values.
    """

    def __init__(
        self,
        rate_q99: float = 1.0,
        freq_q99: float = 1.0,
        ttl_max: float = 6.0,
    ) -> None:
        self.rate_q99 = max(float(rate_q99), 1e-6)
        self.freq_q99 = max(float(freq_q99), 1e-6)
        self.ttl_max = max(float(ttl_max), 1e-6)

    def fit(self, training_df: pd.DataFrame) -> "UNSWNormalizer":
        required = {"rate", "ct_srv_src", "ct_state_ttl"}
        missing = required - set(training_df.columns)
        if missing:
            raise ValueError(f"Training CSV missing columns: {sorted(missing)}")

        rate = np.log1p(training_df["rate"].astype(float).clip(lower=0))
        freq = np.log1p(training_df["ct_srv_src"].astype(float).clip(lower=0))
        self.rate_q99 = max(float(rate.quantile(0.99)), 1e-6)
        self.freq_q99 = max(float(freq.quantile(0.99)), 1e-6)
        if "ct_state_ttl" in training_df:
            ttl = training_df["ct_state_ttl"].astype(float).clip(lower=0)
            if len(ttl):
                ttl_p99 = float(ttl.quantile(0.99))
                self.ttl_max = max(ttl_p99, 1e-6)
        return self

    @staticmethod
    def service_criticality(service: object) -> float:
        service_map = {
            "dns": 9.5,
            "ssh": 9.2,
            "smtp": 8.5,
            "http": 8.0,
            "ftp": 7.5,
        }
        name = "" if pd.isna(service) else str(service).strip().lower()
        return float(service_map.get(name, 4.5))

    def normalize(self, raw_row: Mapping[str, object]) -> list[float]:
        if all(key in raw_row for key in ("x1", "x2", "x3", "x4")):
            values = [raw_row[key] for key in ("x1", "x2", "x3", "x4")]
            return [float(np.clip(float(value), 0.0, 10.0)) for value in values]

        required = {"rate", "ct_srv_src", "ct_state_ttl", "service"}
        missing = required - set(raw_row.keys())
        if missing:
            raise ValueError(f"Alert missing columns: {sorted(missing)}")

        rate = np.log1p(max(float(raw_row["rate"]), 0.0))
        freq = np.log1p(max(float(raw_row["ct_srv_src"]), 0.0))
        ttl = max(float(raw_row["ct_state_ttl"]), 0.0)

        x1 = np.clip((rate / self.rate_q99) * 10.0, 0.0, 10.0)
        x2 = np.clip((freq / self.freq_q99) * 10.0, 0.0, 10.0)
        x3 = np.clip((ttl / self.ttl_max) * 10.0, 0.0, 10.0)
        x4 = self.service_criticality(raw_row["service"])
        return [float(x1), float(x2), float(x3), float(x4)]


    def normalize_dataframe(self, frame: pd.DataFrame) -> tuple[np.ndarray, np.ndarray, list[dict[str, object]]]:
        """Vectorized normalization for CSV batch DataFrames without refitting."""
        columns = set(frame.columns)
        n_rows = len(frame)
        indices = np.arange(n_rows, dtype=int)

        if {"x1", "x2", "x3", "x4"}.issubset(columns):
            cols = [pd.to_numeric(frame[col], errors="coerce").to_numpy(dtype=float) for col in ("x1", "x2", "x3", "x4")]
            stacked = np.column_stack(cols)
            valid_mask = np.all(np.isfinite(stacked), axis=1)
            valid_indices = indices[valid_mask]
            X_valid = np.clip(stacked[valid_mask], 0.0, 10.0)
            errors = [
                {"index": int(idx), "error": "Invalid numeric value in x1-x4 columns"}
                for idx in indices[~valid_mask]
            ]
            return valid_indices, X_valid, errors

        if {"rate", "ct_srv_src", "ct_state_ttl", "service"}.issubset(columns):
            rate_raw = pd.to_numeric(frame["rate"], errors="coerce").to_numpy(dtype=float)
            freq_raw = pd.to_numeric(frame["ct_srv_src"], errors="coerce").to_numpy(dtype=float)
            ttl_raw = pd.to_numeric(frame["ct_state_ttl"], errors="coerce").to_numpy(dtype=float)
            valid_mask = np.isfinite(rate_raw) & np.isfinite(freq_raw) & np.isfinite(ttl_raw)
            valid_indices = indices[valid_mask]

            rate = np.log1p(np.maximum(rate_raw[valid_mask], 0.0))
            freq = np.log1p(np.maximum(freq_raw[valid_mask], 0.0))
            ttl = np.maximum(ttl_raw[valid_mask], 0.0)

            x1 = np.clip((rate / self.rate_q99) * 10.0, 0.0, 10.0)
            x2 = np.clip((freq / self.freq_q99) * 10.0, 0.0, 10.0)
            x3 = np.clip((ttl / self.ttl_max) * 10.0, 0.0, 10.0)

            service_map = {
                "dns": 9.5,
                "ssh": 9.2,
                "smtp": 8.5,
                "http": 8.0,
                "ftp": 7.5,
            }
            services = frame["service"].iloc[valid_indices].fillna("").astype(str).str.strip().str.lower()
            x4 = services.map(service_map).fillna(4.5).to_numpy(dtype=float)

            X_valid = np.column_stack([x1, x2, x3, x4])
            errors = [
                {"index": int(idx), "error": "Invalid numeric value in UNSW telemetry columns"}
                for idx in indices[~valid_mask]
            ]
            return valid_indices, X_valid, errors

        raise ValueError(
            "CSV missing required columns: provide x1,x2,x3,x4 or rate,ct_srv_src,ct_state_ttl,service"
        )


@dataclass(frozen=True)
class ScoreResult:
    score: float
    classification: str
    queue: str
    x1: float
    x2: float
    x3: float
    x4: float
    firing_strengths: dict[str, float]


class MamdaniSIEMTriage:
    """16-rule Mamdani FIS for SIEM alert triage."""

    def __init__(self, cutoff: float = CUTOFF, n_grid: int = 201) -> None:
        if n_grid != 201:
            raise ValueError("n_grid must be 201 to preserve the specified 201-point grid")
        self.cutoff = cutoff
        self.y_grid = Y_GRID.copy()
        self.out_mfs = {
            "Ignore": trapmf(self.y_grid, 0.0, 0.0, 15.0, 30.0),
            "Low": trimf(self.y_grid, 20.0, 37.5, 55.0),
            "High": trimf(self.y_grid, 45.0, 65.0, 82.0),
            "Critical": trapmf(self.y_grid, 72.0, 85.0, 100.0, 100.0),
        }
        self.rules = RULES

    @staticmethod
    def queue(score: float) -> str:
        if score < 30.0:
            return "Ignore / Auto-Close"
        if score < 48.0:
            return "L1 Monitor"
        if score < 58.5:
            return "L1 Investigate"
        return "Immediate Escalation"

    def score_one(self, values: Sequence[float]) -> ScoreResult:
        if len(values) != 4:
            raise ValueError("Exactly four normalized indicators (x1-x4) are required")

        x = np.array([float(np.clip(float(v), 0.0, 10.0)) for v in values], dtype=float)
        ones = np.ones(1)
        mfs = [
            {
                "low": trapmf(x[i:i + 1], 0.0, 0.0, 2.0, 4.5)[0],
                "med": trimf(x[i:i + 1], 2.5, 5.0, 7.5)[0],
                "high": trapmf(x[i:i + 1], 5.5, 8.0, 10.0, 10.0)[0],
                "any": float(ones[0]),
            }
            for i in range(4)
        ]

        agg = np.zeros_like(self.y_grid)
        strengths: dict[str, float] = {}
        for index, (t1, t2, t3, t4, out) in enumerate(self.rules, start=1):
            rule_strength = min(mfs[0][t1], mfs[1][t2], mfs[2][t3], mfs[3][t4])
            if rule_strength > 0.0:
                strengths[f"R{index:02d}"] = float(rule_strength)
            clipped = np.minimum(rule_strength, self.out_mfs[out])
            agg = np.maximum(agg, clipped)

        numerator = float(np.sum(self.y_grid * agg))
        denominator = float(np.sum(agg))
        score = float(numerator / denominator) if denominator > 1e-9 else 15.0
        score = float(np.clip(score, 0.0, 100.0))

        return ScoreResult(
            score=round(score, 4),
            classification="Attack" if score >= self.cutoff else "Benign",
            queue=self.queue(score),
            x1=float(x[0]),
            x2=float(x[1]),
            x3=float(x[2]),
            x4=float(x[3]),
            firing_strengths=strengths,
        )

    def score_with_stats(self, X: np.ndarray, chunk_size: int = 4096) -> tuple[np.ndarray, list[dict[str, object]]]:
        X = np.asarray(X, dtype=float)
        if X.ndim != 2 or X.shape[1] != 4:
            raise ValueError("X must be a two-dimensional array with shape (n_alerts, 4)")
        n_rows = X.shape[0]
        n_rules = len(self.rules)
        fire_counts = np.zeros(n_rules, dtype=np.int64)
        strength_sums = np.zeros(n_rules, dtype=float)

        if n_rows == 0:
            empty_stats = [
                {
                    "rule": f"R{idx:02d}",
                    "terms": [t1, t2, t3, t4],
                    "output": out,
                    "fire_count": 0,
                    "fire_rate": 0.0,
                    "avg_strength": 0.0,
                }
                for idx, (t1, t2, t3, t4, out) in enumerate(self.rules, start=1)
            ]
            return np.empty(0, dtype=float), empty_stats

        scores = np.empty(n_rows, dtype=float)
        for start in range(0, n_rows, chunk_size):
            end = min(start + chunk_size, n_rows)
            chunk = np.clip(X[start:end], 0.0, 10.0)
            chunk_n = end - start
            ones = np.ones(chunk_n, dtype=float)
            mfs = [
                {
                    "low": trapmf(chunk[:, i], 0.0, 0.0, 2.0, 4.5),
                    "med": trimf(chunk[:, i], 2.5, 5.0, 7.5),
                    "high": trapmf(chunk[:, i], 5.5, 8.0, 10.0, 10.0),
                    "any": ones,
                }
                for i in range(4)
            ]

            out_weights = {name: np.zeros(chunk_n, dtype=float) for name in self.out_mfs}
            for rule_idx, (t1, t2, t3, t4, out) in enumerate(self.rules):
                w = np.minimum(
                    np.minimum(mfs[0][t1], mfs[1][t2]),
                    np.minimum(mfs[2][t3], mfs[3][t4]),
                )
                active_mask = w > 0.001
                fire_counts[rule_idx] += int(np.sum(active_mask))
                strength_sums[rule_idx] += float(np.sum(w[active_mask]))
                out_weights[out] = np.maximum(out_weights[out], w)

            agg = np.zeros((chunk_n, len(self.y_grid)), dtype=float)
            for out_name, w in out_weights.items():
                agg = np.maximum(agg, np.minimum(w[:, None], self.out_mfs[out_name][None, :]))

            numerator = np.sum(agg * self.y_grid, axis=1)
            denominator = np.sum(agg, axis=1)
            safe_den = np.where(denominator > 1e-9, denominator, 1.0)
            chunk_scores = np.where(denominator > 1e-9, numerator / safe_den, 15.0)
            scores[start:end] = np.round(np.clip(chunk_scores, 0.0, 100.0), 4)

        rule_stats = []
        for rule_idx, (t1, t2, t3, t4, out) in enumerate(self.rules):
            fc = int(fire_counts[rule_idx])
            avg_w = (float(strength_sums[rule_idx]) / fc) if fc > 0 else 0.0
            rule_stats.append({
                "rule": f"R{rule_idx + 1:02d}",
                "terms": [t1, t2, t3, t4],
                "output": out,
                "fire_count": fc,
                "fire_rate": round((fc / n_rows) * 100.0, 2),
                "avg_strength": round(avg_w, 3),
            })
        return scores, rule_stats

    def score(self, X: np.ndarray, chunk_size: int = 4096) -> np.ndarray:
        scores, _ = self.score_with_stats(X, chunk_size=chunk_size)
        return scores

    def predict(self, X: np.ndarray) -> np.ndarray:
        return (self.score(X) >= self.cutoff).astype(int)


class CrispRuleEngine:
    """Deterministic SIEM correlation engine using hard binary thresholds."""

    def predict(self, X: np.ndarray) -> np.ndarray:
        X = np.clip(np.asarray(X, dtype=float), 0.0, 10.0)
        if X.ndim != 2 or X.shape[1] != 4:
            raise ValueError("X must be a two-dimensional array with shape (n_alerts, 4)")
        if len(X) == 0:
            return np.empty(0, dtype=int)
        x1, x2, x3, x4 = X[:, 0], X[:, 1], X[:, 2], X[:, 3]
        cond1 = (x1 >= 6.8) & (x4 >= 7.2)
        cond2 = (x3 >= 7.4) & (x4 >= 7.5)
        cond3 = (x1 >= 6.8) & (x2 >= 6.5)
        return (cond1 | cond2 | cond3).astype(int)


class SimpleCART:
    """Pure-NumPy Gini CART binary decision tree (max_depth=5) for live benchmarks."""

    def __init__(self, max_depth: int = 5, max_thresholds: int = 48) -> None:
        self.max_depth = max_depth
        self.max_thresholds = max_thresholds
        self.tree_: dict[str, object] | None = None

    def _build(self, X: np.ndarray, y: np.ndarray, depth: int) -> dict[str, object]:
        n = len(y)
        pos = int(np.sum(y))
        pred = 1 if pos * 2 >= n else 0
        if n < 2 or pos == 0 or pos == n or depth >= self.max_depth:
            return {"leaf": True, "pred": pred}

        p_root = pos / n
        best_gini = 2.0 * p_root * (1.0 - p_root)
        best_feat = -1
        best_thresh = 0.0

        for feat in range(X.shape[1]):
            col = X[:, feat]
            order = np.argsort(col, kind="mergesort")
            col_s = col[order]
            y_s = y[order]
            if col_s[0] == col_s[-1]:
                continue

            if n <= self.max_thresholds * 2:
                change = np.flatnonzero(col_s[:-1] != col_s[1:])
                if len(change) == 0:
                    continue
                thresholds = 0.5 * (col_s[change] + col_s[change + 1])
                split_pos = change + 1
            else:
                q_grid = np.linspace(0.02, 0.98, self.max_thresholds)
                raw_t = np.unique(np.quantile(col_s, q_grid))
                split_pos = np.searchsorted(col_s, raw_t, side="right")
                valid = (split_pos > 0) & (split_pos < n)
                split_pos = np.unique(split_pos[valid])
                if len(split_pos) == 0:
                    continue
                thresholds = 0.5 * (col_s[split_pos - 1] + col_s[split_pos])

            y_cum = np.cumsum(y_s)
            left_n = split_pos.astype(float)
            right_n = n - left_n
            left_pos = y_cum[split_pos - 1].astype(float)
            right_pos = pos - left_pos

            g_left = 1.0 - (left_pos / left_n) ** 2 - ((left_n - left_pos) / left_n) ** 2
            g_right = 1.0 - (right_pos / right_n) ** 2 - ((right_n - right_pos) / right_n) ** 2
            weighted = (left_n * g_left + right_n * g_right) / n

            idx = int(np.argmin(weighted))
            if float(weighted[idx]) + 1e-12 < best_gini:
                best_gini = float(weighted[idx])
                best_feat = feat
                best_thresh = float(thresholds[idx])

        if best_feat < 0:
            return {"leaf": True, "pred": pred}

        left_mask = X[:, best_feat] <= best_thresh
        if not np.any(left_mask) or np.all(left_mask):
            return {"leaf": True, "pred": pred}

        return {
            "leaf": False,
            "feat": best_feat,
            "thresh": best_thresh,
            "left": self._build(X[left_mask], y[left_mask], depth + 1),
            "right": self._build(X[~left_mask], y[~left_mask], depth + 1),
        }

    def fit(self, X: np.ndarray, y: np.ndarray) -> "SimpleCART":
        X = np.asarray(X, dtype=float)
        y = np.asarray(y, dtype=int)
        self.tree_ = self._build(X, y, 0)
        return self

    def _predict_node(self, node: dict[str, object], X: np.ndarray, mask: np.ndarray, out: np.ndarray) -> None:
        if not np.any(mask):
            return
        if node["leaf"]:
            out[mask] = int(node["pred"])  # type: ignore[arg-type]
            return
        feat = int(node["feat"])  # type: ignore[arg-type]
        thresh = float(node["thresh"])  # type: ignore[arg-type]
        go_left = mask & (X[:, feat] <= thresh)
        go_right = mask & ~go_left
        self._predict_node(node["left"], X, go_left, out)  # type: ignore[arg-type]
        self._predict_node(node["right"], X, go_right, out)  # type: ignore[arg-type]

    def predict(self, X: np.ndarray) -> np.ndarray:
        X = np.asarray(X, dtype=float)
        out = np.zeros(len(X), dtype=int)
        if len(X) == 0 or self.tree_ is None:
            return out
        self._predict_node(self.tree_, X, np.ones(len(X), dtype=bool), out)
        return out


def compute_binary_metrics(y_true: np.ndarray, y_pred: np.ndarray, lat_us: float) -> dict[str, object]:
    n = len(y_true)
    if n == 0:
        return {"acc": 0.0, "prec": 0.0, "rec": 0.0, "f1": 0.0, "fpr": 0.0, "lat_us": 0.0, "tp": 0, "fp": 0, "tn": 0, "fn": 0}
    tp = int(np.sum((y_true == 1) & (y_pred == 1)))
    tn = int(np.sum((y_true == 0) & (y_pred == 0)))
    fp = int(np.sum((y_true == 0) & (y_pred == 1)))
    fn = int(np.sum((y_true == 1) & (y_pred == 0)))
    acc = (tp + tn) / n * 100.0
    prec = (tp / (tp + fp) * 100.0) if (tp + fp) > 0 else 0.0
    rec = (tp / (tp + fn) * 100.0) if (tp + fn) > 0 else 0.0
    f1 = (2.0 * prec * rec / (prec + rec)) if (prec + rec) > 0 else 0.0
    fpr = (fp / (fp + tn) * 100.0) if (fp + tn) > 0 else 0.0
    return {
        "acc": round(acc, 2),
        "prec": round(prec, 2),
        "rec": round(rec, 2),
        "f1": round(f1, 2),
        "fpr": round(fpr, 2),
        "lat_us": round(float(lat_us), 2),
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
    }


def evaluate_batch_benchmark(
    fis: MamdaniSIEMTriage,
    X_valid: np.ndarray,
    scores: np.ndarray,
    mamdani_elapsed_sec: float,
    y_labels: np.ndarray | None = None,
    rule_stats: list[dict[str, object]] | None = None,
    noise_sample_cap: int = 25000,
) -> dict[str, object]:
    """Compute live KPI, model comparison, score histogram, rule stats, and noise robustness metrics."""
    n = len(X_valid)
    mamdani_lat_us = ((mamdani_elapsed_sec * 1e6) / n) if n > 0 else 0.0
    mamdani_pred_all = (scores >= fis.cutoff).astype(int)
    mamdani_escalated = int(np.sum(mamdani_pred_all))

    crisp = CrispRuleEngine()
    t0 = time.perf_counter()
    crisp_pred_all = crisp.predict(X_valid) if n > 0 else np.empty(0, dtype=int)
    crisp_elapsed = time.perf_counter() - t0
    crisp_lat_us = ((crisp_elapsed * 1e6) / n) if n > 0 else 0.0
    crisp_escalated = int(np.sum(crisp_pred_all))

    bin_edges = np.linspace(0.0, 100.0, 21)
    total_hist = np.histogram(scores, bins=bin_edges)[0].tolist() if n > 0 else [0] * 20
    feature_means = [round(float(v), 2) for v in np.mean(X_valid, axis=0)] if n > 0 else [0.0, 0.0, 0.0, 0.0]
    mean_score = round(float(np.mean(scores)), 2) if n > 0 else 0.0

    summary: dict[str, object] = {
        "has_labels": False,
        "labeled_count": 0,
        "latency_us": round(mamdani_lat_us, 2),
        "total_ms": round(mamdani_elapsed_sec * 1000.0, 2),
        "mamdani_escalated": mamdani_escalated,
        "mamdani_escalation_rate": round((mamdani_escalated / n * 100.0) if n > 0 else 0.0, 2),
        "crisp_escalated": crisp_escalated,
        "crisp_escalation_rate": round((crisp_escalated / n * 100.0) if n > 0 else 0.0, 2),
        "feature_means": feature_means,
        "mean_score": mean_score,
        "score_histogram": {
            "bins": [int(e) for e in bin_edges.tolist()],
            "total": total_hist,
            "benign": None,
            "attack": None,
        },
        "rule_stats": rule_stats or [],
    }

    if y_labels is None or n == 0:
        return summary

    valid_y_mask = np.isfinite(y_labels) & ((y_labels == 0) | (y_labels == 1))
    n_labeled = int(np.sum(valid_y_mask))
    if n_labeled == 0:
        return summary

    X_lab = X_valid[valid_y_mask]
    y_lab = y_labels[valid_y_mask].astype(int)
    scores_lab = scores[valid_y_mask]
    m_pred = mamdani_pred_all[valid_y_mask]
    c_pred = crisp_pred_all[valid_y_mask]

    benign_hist = np.histogram(scores_lab[y_lab == 0], bins=bin_edges)[0].tolist()
    attack_hist = np.histogram(scores_lab[y_lab == 1], bins=bin_edges)[0].tolist()
    summary["score_histogram"] = {
        "bins": [int(e) for e in bin_edges.tolist()],
        "total": total_hist,
        "benign": benign_hist,
        "attack": attack_hist,
    }

    rng = np.random.RandomState(42)

    # Honest out-of-fold 2-fold CART (depth=5) predictions so all 3 models compare on all labeled rows
    n_pos = int(np.sum(y_lab == 1))
    n_neg = n_labeled - n_pos
    cart_pred = np.zeros(n_labeled, dtype=int)
    fold_mask = np.zeros(n_labeled, dtype=bool)
    cart_a: SimpleCART | None = None
    cart_b: SimpleCART | None = None

    t0 = time.perf_counter()
    if n_labeled >= 4 and n_pos >= 2 and n_neg >= 2:
        pos_idx = np.flatnonzero(y_lab == 1)
        neg_idx = np.flatnonzero(y_lab == 0)
        rng.shuffle(pos_idx)
        rng.shuffle(neg_idx)
        fold_a_idx = np.concatenate([pos_idx[: len(pos_idx) // 2], neg_idx[: len(neg_idx) // 2]])
        fold_mask[fold_a_idx] = True

        cart_a = SimpleCART(max_depth=5).fit(X_lab[fold_mask], y_lab[fold_mask])
        cart_b = SimpleCART(max_depth=5).fit(X_lab[~fold_mask], y_lab[~fold_mask])
        t_pred0 = time.perf_counter()
        cart_pred[~fold_mask] = cart_a.predict(X_lab[~fold_mask])
        cart_pred[fold_mask] = cart_b.predict(X_lab[fold_mask])
        cart_lat_us = ((time.perf_counter() - t_pred0) * 1e6) / n_labeled
    else:
        cart_a = SimpleCART(max_depth=5).fit(X_lab, y_lab)
        t_pred0 = time.perf_counter()
        cart_pred = cart_a.predict(X_lab)
        cart_lat_us = ((time.perf_counter() - t_pred0) * 1e6) / n_labeled

    mamdani_metrics = compute_binary_metrics(y_lab, m_pred, mamdani_lat_us)
    crisp_metrics = compute_binary_metrics(y_lab, c_pred, crisp_lat_us)
    cart_metrics = compute_binary_metrics(y_lab, cart_pred, cart_lat_us)

    # Gaussian sensor noise robustness (sigmas: 0.0, 0.5, 1.0, 1.5)
    if n_labeled > noise_sample_cap:
        sample_idx = rng.choice(n_labeled, size=noise_sample_cap, replace=False)
        X_noise_base = X_lab[sample_idx]
        y_noise_base = y_lab[sample_idx]
        fold_noise_mask = fold_mask[sample_idx]
    else:
        X_noise_base = X_lab
        y_noise_base = y_lab
        fold_noise_mask = fold_mask

    noise_rows = [
        {
            "sigma": 0.0,
            "Mamdani": {"f1": mamdani_metrics["f1"], "fpr": mamdani_metrics["fpr"]},
            "Crisp": {"f1": crisp_metrics["f1"], "fpr": crisp_metrics["fpr"]},
            "CART": {"f1": cart_metrics["f1"], "fpr": cart_metrics["fpr"]},
        }
    ]
    for sigma in (0.5, 1.0, 1.5):
        Xn = np.clip(X_noise_base + rng.normal(0.0, sigma, X_noise_base.shape), 0.0, 10.0)
        m_n = fis.predict(Xn)
        c_n = crisp.predict(Xn)
        if cart_b is not None and cart_a is not None:
            t_n = np.zeros(len(Xn), dtype=int)
            if np.any(~fold_noise_mask):
                t_n[~fold_noise_mask] = cart_a.predict(Xn[~fold_noise_mask])
            if np.any(fold_noise_mask):
                t_n[fold_noise_mask] = cart_b.predict(Xn[fold_noise_mask])
        else:
            t_n = cart_a.predict(Xn) if cart_a is not None else np.zeros(len(Xn), dtype=int)

        mm = compute_binary_metrics(y_noise_base, m_n, 0.0)
        cm = compute_binary_metrics(y_noise_base, c_n, 0.0)
        tm = compute_binary_metrics(y_noise_base, t_n, 0.0)
        noise_rows.append({
            "sigma": sigma,
            "Mamdani": {"f1": mm["f1"], "fpr": mm["fpr"]},
            "Crisp": {"f1": cm["f1"], "fpr": cm["fpr"]},
            "CART": {"f1": tm["f1"], "fpr": tm["fpr"]},
        })

    summary.update({
        "has_labels": True,
        "labeled_count": n_labeled,
        "attack_count": n_pos,
        "benign_count": n_neg,
        "detected_attacks": mamdani_metrics["tp"],
        "models": {
            "Mamdani": mamdani_metrics,
            "Crisp": crisp_metrics,
            "CART": cart_metrics,
        },
        "noise": noise_rows,
    })
    return summary

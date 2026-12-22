# Sentinel Security Alert Helper

An explainable, uncertainty-aware **16-rule Mamdani Fuzzy Inference System (FIS)** and full-stack **SOC Alert Triage Console** for prioritizing SIEM security alerts under telemetry noise.

Instead of relying on brittle hard-threshold correlation rules or opaque black-box classifiers, Sentinel converts four normalized security indicators (`x1–x4` on a `0–10` scale) into a continuous centroid priority score `y*` (`0–100`), routes each alert into a **4-tier SOC action queue**, exposes per-rule firing strengths, and surfaces prioritized **prevention playbooks**.

---

## Key Features

- **Explainable 16-Rule Mamdani FIS (`backend/engine.py`):** Min-AND rule firing, Max-OR aggregation on a 201-point output grid, and centroid defuzzification (`y*` cutoff at `58.5`) with full per-rule firing traceability.
- **High Recall & Noise Resilience:** Outperforms rigid crisp rules across clean and noisy telemetry and degrades more gracefully than depth-5 CART trees under Gaussian sensor jitter (`σ = 0.5, 1.0, 1.5`).
- **Vectorized Unlimited Batch Scoring:** Chunked NumPy evaluation (`4,096`-row chunks) scores large UNSW-NB15 CSV datasets (100,000+ rows) in seconds with live 3-model benchmarks (Mamdani FIS vs. Crisp Rules vs. 2-fold out-of-fold CART), noise stress tests, 20-bin score histograms, and 16-rule firing statistics.
- **5-Tab Interactive SOC Dashboard (`dashboard/`):**
  - **Overview:** KPI cards, 4-tier SOC queue routing, model comparison, alert triage inspector, noise chart, and CSV batch upload with clickable queue/classification filtering and pagination.
  - **Live Triage:** 4-input sliders, live CSV alert navigator, Mamdani vs. Crisp verdict comparison, centroid defuzzification curve, and active rule breakdown.
  - **Benchmarks:** Clean comparison table, Gaussian noise stress test table, centroid score distribution histogram, and confusion matrix (`TP / FP / TN / FN`).
  - **Rule Engine:** Input/output membership function visualizations with live overlays and 16-rule firing heat map.
  - **Prevention:** Prioritized countermeasure recommendations, 4-tier SOC response playbooks, and operational deployment checklist.
- **Offline Fallback & Theme Toggle:** Runs standalone in **Local Fuzzy Mode** (in-browser JS engine) or connects to the Flask backend in **Live API Mode**, with **Light / Dark Mode** support.

---

## Project Structure

```text
Sentinel Security Alert Helper/
├── backend/
│   ├── app.py                  # Flask REST API (/health, /score, /score/batch, paginated rows)
│   ├── engine.py               # Vectorized MamdaniSIEMTriage, UNSWNormalizer, Crisp & SimpleCART
│   └── requirements.txt        # Python dependencies
├── dashboard/
│   ├── index.html              # 5-tab SOC dashboard UI
│   ├── app.js                  # Local fuzzy engine, Live API client, SVG charts & filtering
│   └── styles.css              # Light & Dark mode responsive console styles
├── tests/
│   ├── smoke_test.py           # Automated engine & Flask API test suite
│   ├── sample_alerts.csv       # Quick UNSW-style sample alerts
│   └── csv-fixtures/           # Normalized, UNSW-style, boundary, and clamping CSV fixtures
├── sentinel_fis_research.ipynb # Research & benchmark evaluation notebook
├── Sentinel Security Alert Helper — Complete Guide for Beginners.pdf
├── fig1_membership_functions.png
├── fig2_noise_robustness.png
├── fig3_score_distribution_soc_queues.png
└── run_sentinel.bat            # Windows one-click launcher (API + Dashboard)
```

---

## Quick Start

### 1. Install Python Dependencies

Python 3.10+ is recommended.

```bash
python -m pip install -r backend/requirements.txt
```

### 2. Run the Application

**Option A — Windows One-Click Launcher:**

Double-click `run_sentinel.bat` to start the Flask API on `http://127.0.0.1:5000`, start the dashboard HTTP server on `http://127.0.0.1:8080`, and open the console in your browser.

**Option B — Manual Startup (Cross-Platform):**

Terminal 1 (Flask Backend API):
```bash
python backend/app.py
```

Terminal 2 (Static Dashboard Server):
```bash
python -m http.server 8080 --bind 127.0.0.1
```

Then open `http://127.0.0.1:8080/dashboard/index.html` in your browser and switch **Mode** to **Live API Mode** for CSV batch uploads and backend scoring.

*(Optional)* To calibrate the UNSW-NB15 normalizer on your own training split without data leakage, set `SENTINEL_TRAINING_CSV` before starting the backend:

```bash
# PowerShell
$env:SENTINEL_TRAINING_CSV="path/to/UNSW_NB15_training-set.csv"
python backend/app.py
```

---

## REST API Endpoints

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/health` | Engine health, rule count (`16`), attack cutoff (`58.5`), and active normalizer mode. |
| `POST` | `/score` | Scores a single normalized (`x1–x4`) or raw UNSW JSON alert and returns score, queue, classification, and per-rule firing strengths. |
| `POST` | `/score/batch` | Scores JSON alert arrays or multipart CSV uploads (`file` field) with optional `?preview_limit=N`, returning queue counts, live benchmarks, noise curves, score histograms, and a `batch_id`. |
| `GET` | `/score/batch/<batch_id>/rows` | Queries cached batch rows with `queue`, `classification`, `offset`, and `limit` (`1–1000`) parameters. |

---

## SOC Queue Routing

| Centroid Score (`y*`) | SOC Action Queue | Classification |
|---|---|---|
| `< 30.0` | Ignore / Auto-Close | Benign |
| `30.0 – 47.99` | L1 Monitor | Benign |
| `48.0 – 58.49` | L1 Investigate | Benign |
| `>= 58.5` | Immediate Escalation | Attack |

---

## Running Tests

Run the automated smoke test suite (covers engine stability, clamping, vectorized equivalence, single/batch API endpoints, 15,000-row CSV benchmarking, and paginated filtering):

```bash
python tests/smoke_test.py
```

---

## Datasets

Small sample fixtures are included in `tests/sample_alerts.csv` and `tests/csv-fixtures/`. Full UNSW-NB15 CSV splits (`UNSW_NB15_training-set.csv` / `UNSW_NB15_testing-set.csv`) are intentionally excluded from version control via `.gitignore` and can be downloaded from the official UNSW-NB15 dataset release and uploaded directly in the dashboard's **Batch Triage** panel.

---

## Benchmarks & Visuals

On the 3,000-alert stratified hold-out benchmark, the 16-rule Mamdani FIS achieves **99.47% recall**, **92.84% F1-score**, and **4.93% FPR** (within the 5.0% SOC target), outperforming rigid crisp rules and degrading more gracefully than depth-5 CART under Gaussian telemetry noise (`σ = 0.5, 1.0, 1.5`).

![Input and Output Membership Functions](fig1_membership_functions.png)
![F1 and FPR Under Gaussian Sensor Noise](fig2_noise_robustness.png)
![Score Distribution and SOC Queue Routing](fig3_score_distribution_soc_queues.png)

---

## Documentation

- [Beginner's Guide (PDF)](Sentinel%20Security%20Alert%20Helper%20%E2%80%94%20Complete%20Guide%20for%20Beginners.pdf) — Plain-language walkthrough of the entire project.
- [Research Notebook](sentinel_fis_research.ipynb) — Full benchmark experiments, noise robustness tests, and plot generation.

---

## License

This project is released under the [MIT License](LICENSE).

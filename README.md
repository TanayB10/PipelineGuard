# PipelineGuard: AI CI/CD Security Gatekeeper & Risk Scorer

**PipelineGuard** is an automated static and ML-assisted security analyzer for **AI-enabled GitHub Actions workflows** (`.github/workflows/*.yml`). It detects **indirect prompt injection, shell command injection, self-hosted autonomous agent exposure, and token over-privilege** across CI/CD pipelines—and uses a learned risk classifier to cut developer alert fatigue without missing exploitable paths.

---

## Key Capabilities & Empirical Results
* **Deterministic AST + Job-Graph Analyzer (`PG-001`–`PG-006`):** Models GitHub Actions `needs:` job-dependency graphs, per-job `github.event_name` trigger reachability, `author_association` / maintainer-label gates, and read-only sandbox profiles.
* **Real-World Corpus:** Evaluated across **666** public AI-enabled GitHub Actions workflows collected from 14 balanced search queries (`pull_request_target`, `issue_comment`, `workflow_run`, and baseline `pull_request` workflows).
* **Out-of-Sample ML Benchmark (`train_dev=116` vs. unseen `holdout_test=60`, grouped by repository):**
  * **Static Baseline (`HIGH` or `CRITICAL`):** `0.718` Precision, `0.824` Recall, `0.767` F1 (`11` false positives)
  * **RandomForest (`cv=0.45`, 22 structural AST features):** **`0.908` ROC-AUC**, `0.848` Precision, `0.824` Recall, `0.836` F1 (**−54.5% false positives** at equal recall)
  * **RandomForest (`t=0.50`):** **`0.929` Precision**, `0.765` Recall, `0.839` F1 (**−81.8% false positives**, `11 → 2`)
  * **GradientBoosting (`cv=0.35`):** **`0.911` ROC-AUC**, **`0.931` PR-AUC**, `0.926` Precision, `0.735` Recall
  * **Hybrid (`22 Structural Features + YAML TF-IDF`):** **`0.853` Recall**, **`0.841` F1**
* **SecOps Triage Console:** Local web interface for live YAML scanning, remote GitHub raw-URL scanning, and ML-prioritized workflow triage.

---

## Repository Structure

```text
PipelineGuard/
├── pm-docs/
│   ├── PRD.md                    # Product specification, RICE roadmap & empirical metrics
│   └── COMPETITIVE_ANALYSIS.md   # Comparison vs. actionlint, Semgrep, CodeQL, StepSecurity
├── scanner/
│   ├── pipelineguard.py          # Zero-dependency static + job-graph workflow analyzer
│   ├── collect_workflows.py      # Rate-limited GitHub REST Code Search corpus collector
│   ├── build_ml_dataset.py       # 22-feature extractor + repo-grouped 70/30 splitter
│   └── train_model.py            # 5-fold CV trainer & unseen holdout evaluator
├── security-lab/
│   ├── THREAT_MODEL.md           # Threat actors, assets & PG-001..PG-006 rule taxonomy
│   ├── AUDIT_LOG_TEMPLATE.csv    # Manual triage & CVSS tracking sheet
│   ├── ml_features.csv           # 22 extracted structural features across 666 workflows
│   ├── labeling_sheet.csv        # 176 verified ground-truth labels & triage notes
│   ├── scored_dataset.csv        # All 666 workflows scored with ML risk probabilities
│   ├── model_report.json         # Full holdout benchmark & error analysis
│   └── samples/                  # Vulnerable & hardened YAML test fixtures
└── web-app/
    ├── index.html                # SecOps triage & live scanner UI
    └── server.py                 # Local HTTP API server (HMAC-signed sessions, SSRF/path guards)
```

---

## Quickstart

### 1. Run the Static Analyzer (Zero Dependencies)
```powershell
python .\scanner\pipelineguard.py .\security-lab\samples
```

### 2. Launch the SecOps Triage Web Console (Zero Dependencies)
```powershell
python .\web-app\server.py
```
Then open `http://127.0.0.1:8000/` in your browser to scan custom YAML, inspect the 666-workflow scored queue, and export audit reports.

### 3. Re-Train & Benchmark the ML Models (Optional)
```powershell
python -m pip install -r requirements.txt
python .\scanner\train_model.py
```

### 4. Collect & Build Your Own Fresh GitHub Workflow Dataset
Reproduce or expand the corpus using a **read-only** GitHub token (no write scopes needed—GitHub Code Search API only requires authentication to search public repos):

1. **Create a Read-Only Token:** On GitHub, go to **Settings → Developer settings → Personal access tokens → Fine-grained tokens → Generate new token**. Under **Repository access**, select **`Public Repositories (read-only)`** and leave all permissions empty.
2. **Set `GITHUB_TOKEN` & Run the Pipeline:**

**Windows PowerShell:**
```powershell
$env:GITHUB_TOKEN = "github_pat_YOUR_TOKEN_HERE"
python .\scanner\collect_workflows.py --per-query 35 --pages 2 --out .\security-lab\dataset_large
python .\scanner\pipelineguard.py .\security-lab\dataset_large --summary-only --json .\security-lab\dataset_large_report.json
python .\scanner\build_ml_dataset.py --dataset .\security-lab\dataset_large
```

**macOS / Linux Bash:**
```bash
export GITHUB_TOKEN="github_pat_YOUR_TOKEN_HERE"
python3 scanner/collect_workflows.py --per-query 35 --pages 2 --out security-lab/dataset_large
python3 scanner/pipelineguard.py security-lab/dataset_large --summary-only --json security-lab/dataset_large_report.json
python3 scanner/build_ml_dataset.py --dataset security-lab/dataset_large
```

*(Note: `collect_workflows.py` pauses `6.5s` between search pages to respect GitHub's 10 requests/minute Code Search rate limit, caches already-downloaded files, and writes `manifest.csv` with repository URLs.)*

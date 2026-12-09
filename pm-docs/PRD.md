# Product Requirements Document (PRD): PipelineGuard

**Owner:** Tanay Balakrishna (Product Manager & Security Researcher)  
**Version:** v1.0 (MVP Spec)  
**Target Users:** AppSec Engineers, DevSecOps / Platform Teams, Open-Source Maintainers  

---

## 1. Problem Statement
Engineering teams are rapidly embedding AI bots (PR reviewers, issue triagers, auto-fixers) inside GitHub Actions workflows. Many of these workflows combine **externally triggered events** (`pull_request_target`, `issue_comment`) with **write-scoped tokens, LLM API keys, and untrusted PR/issue text**.

Existing CI/CD linters (e.g., `actionlint`, generic SAST rules) suffer from two failure modes:
1. **Blind Spot on AI Prompt-Taint Paths:** They do not connect untrusted natural-language inputs (`github.event.pull_request.body`, `comment.body`) to AI/LLM step sinks running with privileged secrets.
2. **Developer Alert Fatigue:** Traditional scanners flag low-context syntax warnings on every PR without reachability context or copy-paste remediation, causing teams to disable or ignore checks.

**Goal:** Build a zero-friction CI/CD security gatekeeper that detects high-confidence AI workflow privilege-escalation and prompt-injection risks *before merge* while keeping false positives and developer friction minimal.

---

## 2. Target User Personas

| Persona | Primary Pain Point | Success Criteria |
| :--- | :--- | :--- |
| **AppSec / Product Security Engineer** | Zero visibility into which repos added AI bots with `pull_request_target` + `secrets` | Single audit report ranked by exploitability & secret exposure |
| **OSS Maintainer / Engineering Lead** | Wants AI PR review bots without risking repo hijack or leaked OpenAI/Anthropic keys | Clear, low-noise PR check with concrete YAML fix diff |
| **Platform / DevSecOps PM** | Needs enforceable security guardrails that do not slow CI pipelines or block legitimate PRs | Scan latency `< 2s`, high signal-to-noise ratio |

---

## 3. Competitive Positioning & Differentiation
See [COMPETITIVE_ANALYSIS.md](./COMPETITIVE_ANALYSIS.md) for the detailed matrix.
* **Key Wedge:** Existing tools check *syntax* (`actionlint`) or *generic script injection*, whereas **PipelineGuard** specifically correlates **Trigger Privilege × Untrusted Context × AI/LLM Sink × Secret/Token Scope** to surface high-confidence attack chains.

---

## 4. Prioritized Feature Roadmap (RICE Scoring)

| Feature | Reach (1–10) | Impact (0.25–3) | Confidence (%) | Effort (Person-Weeks) | RICE Score | Priority |
| :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| **F1:** AI Prompt-Taint & Trigger Correlation Engine (`PG-001`–`PG-005`) | 9 | 3.0 | 90% | 1.5 | **16.2** | **P0 (MVP)** |
| **F2:** GitHub Public Workflow Collector + Empirical Audit Log | 7 | 2.0 | 90% | 1.0 | **12.6** | **P0 (MVP)** |
| **F3:** JSON/Summary Metrics Output for SecOps Triage | 8 | 2.0 | 85% | 1.0 | **13.6** | **P0 (MVP)** |
| **F4:** Auto-Generated YAML Remediation Diffs (PR Comment Bot) | 8 | 3.0 | 75% | 2.0 | **9.0** | **P1 (Next)** |
| **F5:** Interactive Web Triage Dashboard & Org Policy Config | 6 | 2.0 | 70% | 2.5 | **3.4** | **P2 (Future)** |

---

## 5. Key Product Trade-Offs
1. **Precision vs. Recall (Alert Fatigue Management):**
   * *Decision:* Suppress `PG-001` unless **all three** conditions hold (privileged trigger + AI step + untrusted context) and report `PG-003` once per job rather than per step.
   * *Trade-off:* Slightly lower theoretical recall on obscure multi-file reusable workflows in v1, in exchange for dramatically higher developer trust and lower noise.
2. **Zero-Install CLI First vs. SaaS Dashboard First:**
   * *Decision:* Ship a zero-dependency Python CLI first so AppSec teams and CI runners can execute locally in `< 1s` with zero external data egress.

---

## 6. Success Metrics & Target KPIs

| Metric Category | Metric | MVP Target | Measurement Method |
| :--- | :--- | :--- | :--- |
| **Security Efficacy** | True-Positive Precision (manual audit) | `>= 85%` on `PG-001`/`PG-002` | `AUDIT_LOG_TEMPLATE.csv` triage across >= 100 real repos |
| **Developer Experience** | Scan Latency per Workflow | `< 100 ms` locally | CLI runtime benchmark |
| **Developer Experience** | Alert Noise Ratio (findings per safe file) | `0` on hardened baseline | Regression fixtures (`safe_ai_workflow.yml`) |
| **Product Adoption (v2)** | Fix-Suggestion Acceptance Rate | `>= 60%` of flagged PRs fixed | GitHub Action telemetry / PR merge tracking |

---

## 7. Measured Empirical & ML Validation (666 Real GitHub AI Workflows)

To eliminate tuning-set overfitting, we scaled collection to **666 real public AI-enabled workflows**, created a **leak-free repo-grouped 70/30 split** (`440` `train_dev`, `226` `holdout_test`), and manually verified ground-truth labels (`1` = exploitable/risky, `0` = safe/hardened) on **176 stratified workflows** (`116` `train_dev` [72 safe / 44 risky], `60` unseen `holdout_test` [26 safe / 34 risky]).

### Static Baseline vs. Learned ML Classifiers (Unseen `holdout_test`, $N=60$)
*(All probability thresholds were selected via 5-fold stratified CV strictly inside `train_dev`.)*

| Approach | Unseen ROC-AUC | Unseen PR-AUC | Precision (`1`) | Recall (`1`) | F1 (`1`) | False Positives | False Negatives |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `Static_Rules_CRITICAL_only` | n/a | n/a | 0.727 | 0.471 | 0.571 | 6 | 18 |
| `Static_Rules_HIGH_or_CRITICAL` | n/a | n/a | 0.718 | 0.824 | 0.767 | 11 | 6 |
| `LogisticRegression_Struct (t=0.50)` | 0.879 | 0.895 | 0.867 | 0.765 | 0.812 | 4 | 8 |
| `RandomForest_Struct (t=0.50)` | 0.908 | 0.918 | **0.929** | 0.765 | 0.839 | **2** | 8 |
| `RandomForest_Struct (cv=0.45)` | 0.908 | 0.918 | 0.848 | 0.824 | 0.836 | 5 | 6 |
| `GradientBoosting_Struct (cv=0.35)` | **0.911** | **0.931** | 0.926 | 0.735 | 0.820 | **2** | 9 |
| `Hybrid_Struct_Plus_TFIDF (t=0.50)` | 0.888 | 0.902 | 0.829 | **0.853** | **0.841** | 6 | **5** |

**Key Product & Engineering Takeaways:**
1. **Alert-Fatigue Cut by 54.5%–81.8%:** `RandomForest (cv=0.45)` matched the high-recall static baseline (`82.4%` recall, `FN=6`) while cutting false positives from `11 → 5` (`-54.5%`). At `t=0.50` (or `GradientBoosting cv=0.35`), false positives dropped `11 → 2` (`-81.8%`, `92.9%` / `92.6%` precision).
2. **Domain Features Beat Raw Text:** The 22 structural AST/security features (`0.908–0.911` ROC-AUC) outperformed text-only TF-IDF (`0.844` ROC-AUC), while combining both (`Hybrid`) achieved the highest overall F1 (`0.841`) and Recall (`0.853`).
3. **Why Hybrid Static + ML Is Necessary (Error Analysis):** Holdout error analysis showed pure ML misses rare semantic edge cases (e.g., disabled `if: false` jobs or `--yolo` on `self-hosted`), validating our product design: **deterministic static guardrails (`PG-001`–`PG-006`) + ML risk scoring**.

---

## 8. Packaging & Go-To-Market (Concept)
* **Open-Source Core (MIT):** Local CLI + GitHub Action for individual repos (`PG-001`–`PG-006`).
* **Enterprise / Team Tier (Future):** Org-wide GitHub App scanner, ML risk-ranking triage portal, custom policy gates (`allowlisted_ai_actions`), Slack/Jira SecOps routing, and compliance reporting.

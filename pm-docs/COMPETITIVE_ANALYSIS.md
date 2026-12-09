# Competitive Gap Analysis: CI/CD Workflow Security Tools

## Market Overview
CI/CD supply-chain attacks have shifted from simple credential leaks to **abusing automated workflows and AI agents** triggered by external contributors. Below is how PipelineGuard compares against existing developer & AppSec tools.

| Capability | `actionlint` | Semgrep (Generic CI Rules) | GitHub CodeQL (Actions) | StepSecurity Harden-Runner | **PipelineGuard (Ours)** |
| :--- | :---: | :---: | :---: | :---: | :---: |
| YAML syntax & expression type-checking | Yes | Partial | Yes | No | Minimal (focused) |
| Generic `run:` `${{ ... }}` script injection | Yes | Yes | Yes | Runtime egress only | Yes (`PG-002`) |
| **AI/LLM Action & Prompt-Taint Correlation** | **No** | **No** (generic only) | **Partial / Custom** | **No** | **Yes (`PG-001`, core focus)** |
| **Actor Association Gate Verification** | **No** | Limited | Partial | No | **Yes (`PG-004`)** |
| **Alert-Fatigue Deduplication (per-job risk)** | No | No | Yes | Yes | **Yes** |
| **Zero-Dependency Local Audit + PM Metrics** | Go binary | Requires CLI/rules | Requires CodeQL DB | SaaS / Runner agent | **Yes (Pure Python)** |

## Key White-Space Opportunity
1. **No dedicated "AI-in-CI/CD" risk rubric:** Existing static tools treat an LLM prompt string (`with: prompt: ${{ github.event.pull_request.body }}`) as an ordinary string parameter—missing that the LLM *interprets untrusted text as instructions* while holding `GITHUB_TOKEN` or API secrets.
2. **Bridge between SecOps triage and PM metrics:** Security tools output raw SARIF dumps; PipelineGuard outputs both **actionable AppSec evidence** and **executive/PM risk posture metrics** to support policy decisions.

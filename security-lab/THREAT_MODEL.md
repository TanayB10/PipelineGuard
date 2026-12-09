# PipelineGuard Threat Model: AI-Enabled CI/CD Workflows

## 1. Scope & Context
Modern repositories increasingly embed **LLM-powered bots** (PR reviewers, issue triagers, auto-fixers, release-note generators) inside GitHub Actions (`.github/workflows/*.yml`). Unlike traditional CI scripts, these workflows pass **untrusted natural-language inputs** (PR titles, descriptions, code diffs, branch names, issue comments) into **probabilistic AI agents** that often share execution environments with repository write tokens and cloud/API secrets.

## 2. Assets to Protect
1. **Source Code Integrity:** Repository branches, tags, and releases (`contents: write`).
2. **CI/CD & Cloud Secrets:** `GITHUB_TOKEN` (privileged scopes), `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GEMINI_API_KEY`, cloud OIDC tokens (`id-token: write`), npm/PyPI publish tokens.
3. **Pull Request & Issue Trust:** Unauthorized PR approvals, silent code-suggestion injection, or label/merge manipulation.

## 3. Threat Actors & Entry Points
* **External Fork Contributor:** Can open a Pull Request from a fork with crafted PR title, body, branch name (`head_ref`), commit messages, or modified files.
* **Drive-by Issue Commenter:** Can post comments on public issues or PRs (`issue_comment` event).
* **Compromised Upstream Action Maintainer:** Can rewrite mutable git tags (`@v1`, `@main`) on third-party actions used inside secret-bearing workflows.

## 4. Vulnerability Taxonomy (Ruleset v1)

| Rule ID | Severity | Vulnerability Class | Attack Mechanism |
| :--- | :--- | :--- | :--- |
| **PG-001** | **CRITICAL** | **Indirect Prompt Injection in Privileged AI Trigger** | Untrusted event metadata (`pull_request.title`, `comment.body`, PR diff) flows into an AI/LLM step running under `pull_request_target`, `issue_comment`, or `workflow_run` with write scopes or secrets. |
| **PG-002** | **HIGH** | **Direct Shell Command Injection (`run:`)** | `${{ github.event.* }}` untrusted fields are interpolated directly inside `run:` shell commands instead of environment variables, allowing arbitrary shell execution before/around the AI step. |
| **PG-003** | **HIGH** | **Untrusted Fork Checkout / Excessive Token Privilege** | `pull_request_target` checks out untrusted `head.sha`/`head.ref` or grants broad write permissions (`write-all`, `contents: write`, `id-token: write`) while secrets are accessible. |
| **PG-004** | **MEDIUM** | **Missing Actor / Association Gate** | `issue_comment` or `pull_request_target` invokes AI or privileged steps without verifying `author_association` (`OWNER`, `MEMBER`, `COLLABORATOR`) or an upstream gate job. |
| **PG-005** | **MEDIUM** | **Mutable Action Reference in Secret-Bearing AI Workflow** | Third-party actions pinned by mutable tag/branch (`@v2`, `@main`) rather than an immutable 40-char commit SHA inside a workflow handling secrets or write tokens. |
| **PG-006** | **CRITICAL** | **Autonomous AI Agent on Self-Hosted Runner** | Externally triggered (`pull_request_target`/`issue_comment`) AI agent running on `runs-on: self-hosted` without an actor gate, risking persistent runner/host compromise via prompt injection. |

## 5. Out-of-Scope (Explicit Non-Goals for v1)
* Self-hosted runner physical/hypervisor escape.
* Vulnerabilities purely inside GitHub's own backend infrastructure.
* Static code vulnerabilities inside the application source unrelated to CI/CD workflow configuration.

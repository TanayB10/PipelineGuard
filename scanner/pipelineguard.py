#!/usr/bin/env python3
"""PipelineGuard v2: Static security & prompt-taint analyzer for AI-enabled GitHub Actions.

Zero-dependency (uses Python 3.12 stdlib; automatically uses PyYAML if installed).
Includes multi-job gate awareness, per-job/per-action deduplication, and self-hosted
autonomous AI agent detection (PG-006).
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

# ---------------------------------------------------------------------------
# Minimal, indentation-aware YAML subset parser (fallback if PyYAML missing)
# ---------------------------------------------------------------------------

def _strip_comment(line: str) -> str:
    in_single = False
    in_double = False
    for idx, ch in enumerate(line):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or line[idx - 1].isspace():
                return line[:idx].rstrip()
    return line.rstrip()


def _parse_scalar(val: str) -> Any:
    val = val.strip()
    if not val:
        return ""
    if (val.startswith('"') and val.endswith('"')) or (val.startswith("'") and val.endswith("'")):
        return val[1:-1]
    low = val.lower()
    if low == "true":
        return True
    if low == "false":
        return False
    if low in ("null", "~"):
        return None
    if val.startswith("[") and val.endswith("]"):
        inner = val[1:-1].strip()
        if not inner:
            return []
        return [_parse_scalar(part) for part in inner.split(",")]
    if re.fullmatch(r"-?\d+", val):
        return int(val)
    return val


def _split_key_val(text: str) -> tuple[str, str] | None:
    in_single = False
    in_double = False
    for idx, ch in enumerate(text):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == ":" and not in_single and not in_double:
            if idx + 1 == len(text) or text[idx + 1].isspace():
                key = text[:idx].strip().strip('"').strip("'")
                rest = text[idx + 1 :].strip()
                return key, rest
    return None


def _load_yaml_fallback(raw: str) -> Any:
    lines = raw.splitlines()

    def parse_block(idx: int, min_indent: int) -> tuple[Any, int]:
        while idx < len(lines) and not _strip_comment(lines[idx]).strip():
            idx += 1
        if idx >= len(lines):
            return {}, idx

        first_line = _strip_comment(lines[idx])
        first_indent = len(lines[idx]) - len(lines[idx].lstrip(" "))
        first_stripped = first_line.strip()

        if first_stripped.startswith("- ") or first_stripped == "-":
            items: list[Any] = []
            while idx < len(lines):
                raw_line = lines[idx]
                cleaned = _strip_comment(raw_line)
                if not cleaned.strip():
                    idx += 1
                    continue
                indent = len(raw_line) - len(raw_line.lstrip(" "))
                if indent != first_indent:
                    break
                stripped = cleaned.strip()
                if not (stripped.startswith("- ") or stripped == "-"):
                    break
                after_dash = stripped[1:].strip()
                idx += 1
                if not after_dash:
                    val, idx = parse_block(idx, first_indent + 1)
                    items.append(val)
                else:
                    kv = _split_key_val(after_dash)
                    if kv is not None:
                        k, v = kv
                        item_dict: dict[str, Any] = {}
                        item_indent = first_indent + 2
                        if v in ("|", "|-", "|+", ">", ">-", ">+"):
                            block_val, idx = read_multiline(idx, item_indent)
                            item_dict[k] = block_val
                        elif v == "":
                            nested, idx = parse_block(idx, item_indent + 1)
                            item_dict[k] = nested
                        else:
                            item_dict[k] = _parse_scalar(v)
                        extra, idx = parse_mapping(idx, item_indent)
                        item_dict.update(extra)
                        items.append(item_dict)
                    else:
                        items.append(_parse_scalar(after_dash))
            return items, idx

        return parse_mapping(idx, first_indent)

    def read_multiline(idx: int, parent_indent: int) -> tuple[str, int]:
        collected: list[str] = []
        block_indent: int | None = None
        while idx < len(lines):
            raw_line = lines[idx]
            if not raw_line.strip():
                collected.append("")
                idx += 1
                continue
            indent = len(raw_line) - len(raw_line.lstrip(" "))
            if block_indent is None:
                if indent < parent_indent:
                    break
                block_indent = indent
            elif indent < block_indent:
                break
            collected.append(raw_line[block_indent:])
            idx += 1
        return "\n".join(collected).strip(), idx

    def parse_mapping(idx: int, expected_indent: int) -> tuple[dict[str, Any], int]:
        result: dict[str, Any] = {}
        while idx < len(lines):
            raw_line = lines[idx]
            cleaned = _strip_comment(raw_line)
            if not cleaned.strip():
                idx += 1
                continue
            indent = len(raw_line) - len(raw_line.lstrip(" "))
            if indent < expected_indent:
                break
            stripped = cleaned.strip()
            if stripped.startswith("- ") or stripped == "-":
                break
            kv = _split_key_val(stripped)
            if kv is None:
                idx += 1
                continue
            key, val = kv
            idx += 1
            if val in ("|", "|-", "|+", ">", ">-", ">+"):
                result[key], idx = read_multiline(idx, indent + 1)
            elif val == "":
                peek = idx
                while peek < len(lines) and not _strip_comment(lines[peek]).strip():
                    peek += 1
                if peek < len(lines):
                    next_indent = len(lines[peek]) - len(lines[peek].lstrip(" "))
                    next_stripped = _strip_comment(lines[peek]).strip()
                    if next_indent > indent or (next_indent == indent and next_stripped.startswith("- ")):
                        result[key], idx = parse_block(peek, next_indent)
                    else:
                        result[key] = {}
                else:
                    result[key] = {}
            else:
                result[key] = _parse_scalar(val)
        return result, idx

    parsed, _ = parse_block(0, 0)
    return parsed if isinstance(parsed, dict) else {}


def load_yaml(path: Path) -> tuple[dict[str, Any], str]:
    raw = path.read_text(encoding="utf-8", errors="replace")
    try:
        import yaml  # type: ignore

        data = yaml.safe_load(raw)
        return (data if isinstance(data, dict) else {}), raw
    except ImportError:
        return _load_yaml_fallback(raw), raw


# ---------------------------------------------------------------------------
# Security Rules & Taint Patterns (v2)
# ---------------------------------------------------------------------------

PRIVILEGED_TRIGGERS = {
    "pull_request_target",
    "issue_comment",
    "discussion_comment",
    "workflow_run",
}

UNTRUSTED_CONTEXT_RE = re.compile(
    r"\$\{\{\s*github\.(?:"
    r"event\.pull_request\.(?:title|body|head\.ref|head\.label)"
    r"|event\.issue\.(?:title|body)"
    r"|event\.comment\.body"
    r"|event\.discussion\.(?:title|body)"
    r"|event\.review\.body"
    r"|event\.review_comment\.body"
    r"|event\.head_commit\.message"
    r"|event\.commits\[[^\]]+\]\.message"
    r"|head_ref"
    r")\s*\}\}",
    re.IGNORECASE,
)

# Indirect PR content fetching via PR number/URL inside autonomous AI steps
INDIRECT_PR_FETCH_RE = re.compile(
    r"(?:PR_URL|PR_NUMBER|pull/\$\{|github\.event\.pull_request\.number|github\.event\.issue\.number)",
    re.IGNORECASE,
)

AUTONOMOUS_AGENT_FLAGS_RE = re.compile(
    r"(?:--yolo|--dangerously-skip-permissions|directWebFetch|web_fetch|codex-action|claude-code-action|gemini-cli)",
    re.IGNORECASE,
)

AI_INDICATOR_RE = re.compile(
    r"(?:openai|anthropic|claude|copilot|gemini|vertexai|langchain|llamaindex|"
    r"pr-agent|coderabbit|qodo|aider|sweep|openai_api_key|anthropic_api_key|"
    r"gemini_api_key|ai-review|ai-triage|codex|llm)",
    re.IGNORECASE,
)

SHA_PIN_RE = re.compile(r"^[0-9a-fA-F]{40}$")
SECRET_REF_RE = re.compile(r"\$\{\{\s*secrets\.(?!GITHUB_TOKEN\b)[A-Za-z0-9_]+\s*\}\}")
ACTOR_GATE_RE = re.compile(
    r"(?:author_association|head\.repo\.full_name\s*==\s*github\.repository|"
    r"check-?permission|collaborators/|gh-aw-firewall)",
    re.IGNORECASE,
)
UPSTREAM_OUTPUT_GATE_RE = re.compile(r"needs\.([A-Za-z0-9_-]+)\.outputs\.", re.IGNORECASE)
READONLY_SANDBOX_RE = re.compile(
    r"(?::read-only|drop-sudo|trust_level\s*=\s*\\?\"untrusted)",
    re.IGNORECASE,
)


@dataclass
class Finding:
    file: str
    rule_id: str
    severity: str
    title: str
    job: str
    step: str
    evidence: str
    remediation: str


def _extract_triggers(workflow: dict[str, Any]) -> set[str]:
    on_block = workflow.get("on")
    if on_block is None and True in workflow:
        on_block = workflow[True]
    if isinstance(on_block, str):
        return {on_block}
    if isinstance(on_block, list):
        return {str(x) for x in on_block}
    if isinstance(on_block, dict):
        return {str(k) for k in on_block.keys()}
    return set()


def _has_write_permissions(perms: Any) -> list[str]:
    risky: list[str] = []
    if isinstance(perms, str) and perms.lower() == "write-all":
        return ["write-all"]
    if isinstance(perms, dict):
        for scope in ("contents", "pull-requests", "issues", "packages", "id-token", "actions", "security-events"):
            val = str(perms.get(scope, "")).lower()
            if val == "write":
                risky.append(f"{scope}:write")
    return risky


def _stringify(obj: Any) -> str:
    return json.dumps(obj, ensure_ascii=False, default=str)


def _normalize_needs(needs_val: Any) -> set[str]:
    if isinstance(needs_val, str):
        return {needs_val}
    if isinstance(needs_val, list):
        return {str(x) for x in needs_val}
    return set()


def _is_self_hosted(runs_on: Any) -> bool:
    return "self-hosted" in _stringify(runs_on).lower()


EVENT_NAME_EQ_RE = re.compile(r"github\.event_name\s*==\s*['\"]([A-Za-z0-9_]+)['\"]")


def _job_priv_triggers(workflow_priv_triggers: list[str], job_if: str) -> list[str]:
    """Narrow privileged triggers using explicit job-level github.event_name checks."""
    if not workflow_priv_triggers or not job_if:
        return workflow_priv_triggers
    explicit_events = set(EVENT_NAME_EQ_RE.findall(job_if))
    if not explicit_events:
        return workflow_priv_triggers
    # If job `if:` explicitly filters by event_name and doesn't mention `!=`,
    # restrict privileged triggers to those explicitly matched by the job guard.
    if "!=" not in job_if:
        return [t for t in workflow_priv_triggers if t in explicit_events]
    return workflow_priv_triggers


def analyze_workflow(path: Path) -> list[Finding]:
    wf, raw_text = load_yaml(path)
    if not wf:
        return []

    findings: list[Finding] = []
    triggers = _extract_triggers(wf)
    priv_triggers = sorted(triggers & PRIVILEGED_TRIGGERS)
    top_perms = wf.get("permissions")
    jobs = wf.get("jobs") if isinstance(wf.get("jobs"), dict) else {}
    wf_text = _stringify(wf)
    wf_has_ai = bool(AI_INDICATOR_RE.search(wf_text))
    wf_has_secrets = bool(SECRET_REF_RE.search(wf_text))
    is_gh_aw_sandboxed = "gh-aw-firewall" in raw_text and "pre_activation" in jobs

    # Build structural job-authorization map: a job acts as an upstream gate only if its
    # own `if:` or steps inspect actor association, permissions, fork/repo trust, or
    # explicit maintainer/label gating (independent of the job's name).
    gate_logic_re = re.compile(
        r"(?:author_association|head\.repo\.full_name\s*==\s*github\.repository|"
        r"check-?permission|collaborators/|gh-aw-firewall|triage|allowlist|whitelist|"
        r"is_?maintainer|trusted_?author|labeled)",
        re.IGNORECASE,
    )
    authorizing_jobs: set[str] = set()
    for j_name, j_obj in jobs.items():
        if not isinstance(j_obj, dict):
            continue
        j_if = str(j_obj.get("if", ""))
        j_steps_text = _stringify(j_obj.get("steps", []))
        if gate_logic_re.search(j_if) or gate_logic_re.search(j_steps_text):
            authorizing_jobs.add(str(j_name))

    seen_unpinned_actions: set[str] = set()

    for job_name, job in jobs.items():
        if not isinstance(job, dict):
            continue
        job_perms = job.get("permissions", top_perms)
        write_scopes = _has_write_permissions(job_perms)
        job_if = str(job.get("if", ""))
        job_priv_triggers = _job_priv_triggers(priv_triggers, job_if)
        job_needs = _normalize_needs(job.get("needs"))
        self_hosted = _is_self_hosted(job.get("runs-on"))
        steps = job.get("steps") if isinstance(job.get("steps"), list) else []

        job_text = _stringify(job)
        job_has_ai = bool(AI_INDICATOR_RE.search(job_text))
        is_readonly_sandboxed = (not write_scopes) and bool(READONLY_SANDBOX_RE.search(job_text))
        referenced_output_jobs = set(UPSTREAM_OUTPUT_GATE_RE.findall(job_if))
        upstream_gated = bool(
            (job_needs & authorizing_jobs)
            and (referenced_output_jobs & authorizing_jobs or not referenced_output_jobs)
        )
        job_has_actor_gate = bool(
            ACTOR_GATE_RE.search(job_if)
            or upstream_gated
            or is_gh_aw_sandboxed
            or any(ACTOR_GATE_RE.search(str(s.get("if", ""))) for s in steps if isinstance(s, dict))
        )

        # PG-006 [CRITICAL]: Autonomous AI agent on self-hosted runner under external trigger
        if job_priv_triggers and self_hosted and job_has_ai and not job_has_actor_gate:
            auto_flags = AUTONOMOUS_AGENT_FLAGS_RE.findall(job_text)
            findings.append(
                Finding(
                    file=str(path),
                    rule_id="PG-006",
                    severity="CRITICAL",
                    title="Autonomous AI Agent on Self-Hosted Runner Without Actor Gate",
                    job=str(job_name),
                    step="(job-level)",
                    evidence=f"triggers={job_priv_triggers}, runs-on=self-hosted, flags={sorted(set(auto_flags))}",
                    remediation=(
                        "Never run autonomous AI agents on self-hosted runners for external PRs/comments; "
                        "use ephemeral GitHub-hosted runners and enforce author_association checks."
                    ),
                )
            )

        # PG-003 (job-level write scope check, once per job)
        checked_out_untrusted_head = False
        for idx, step in enumerate(steps):
            if not isinstance(step, dict):
                continue
            step_name = str(step.get("name") or f"step[{idx}]")
            step_uses = str(step.get("uses") or "")
            step_run = str(step.get("run") or "")
            step_with = _stringify(step.get("with", {}))
            step_env = _stringify(step.get("env", {}))
            step_if = str(step.get("if", ""))
            step_all = f"{step_uses}\n{step_run}\n{step_with}\n{step_env}"

            is_ai_step = bool(AI_INDICATOR_RE.search(step_all))
            untrusted_matches = UNTRUSTED_CONTEXT_RE.findall(step_all)
            step_has_gate = job_has_actor_gate or bool(ACTOR_GATE_RE.search(step_if))
            has_indirect_autonomous = bool(
                AUTONOMOUS_AGENT_FLAGS_RE.search(step_all) and INDIRECT_PR_FETCH_RE.search(step_all)
            )

            # PG-001: Privileged trigger + AI step + (untrusted context OR autonomous PR fetch) without gate/sandbox
            if (
                job_priv_triggers
                and is_ai_step
                and (untrusted_matches or has_indirect_autonomous)
                and not step_has_gate
                and not is_readonly_sandboxed
            ):
                ev = untrusted_matches[0] if untrusted_matches else "autonomous AI agent fetching PR_URL/PR_NUMBER"
                findings.append(
                    Finding(
                        file=str(path),
                        rule_id="PG-001",
                        severity="CRITICAL",
                        title="Indirect Prompt Injection Risk in Ungated Privileged AI Step",
                        job=str(job_name),
                        step=step_name,
                        evidence=f"triggers={job_priv_triggers}, source={ev}",
                        remediation=(
                            "Gate external triggers with author_association/label approval or isolate the AI container "
                            "from secrets and write tokens using an upstream gate job."
                        ),
                    )
                )

            # PG-002: Direct shell injection via untrusted ${{ github.event.* }} inside run:
            run_untrusted = UNTRUSTED_CONTEXT_RE.findall(step_run)
            if run_untrusted:
                findings.append(
                    Finding(
                        file=str(path),
                        rule_id="PG-002",
                        severity="HIGH",
                        title="Direct Shell Injection via Untrusted GitHub Context in run:",
                        job=str(job_name),
                        step=step_name,
                        evidence=f"untrusted interpolation in run: {run_untrusted[0]}",
                        remediation='Pass untrusted fields through step `env:` variables and quote "$VAR" in shell.',
                    )
                )

            # PG-003 (part A): pull_request_target checking out untrusted PR head/merge ref
            if "actions/checkout" in step_uses and "pull_request_target" in job_priv_triggers:
                with_block = step.get("with") if isinstance(step.get("with"), dict) else {}
                ref_val = str(with_block.get("ref", ""))
                persist_creds = str(with_block.get("persist-credentials", "true")).lower()
                if any(tok in ref_val for tok in ("pull_request.head", "head_ref", "/merge")) and not (
                    is_readonly_sandboxed and persist_creds == "false"
                ):
                    checked_out_untrusted_head = True
                    findings.append(
                        Finding(
                            file=str(path),
                            rule_id="PG-003",
                            severity="HIGH",
                            title="Untrusted PR Head/Merge Checkout Inside pull_request_target",
                            job=str(job_name),
                            step=step_name,
                            evidence=f"actions/checkout ref={ref_val}",
                            remediation="Avoid checking out untrusted PR refs inside pull_request_target; isolate read-only data checkouts.",
                        )
                    )

            # PG-005: Unpinned third-party action (deduplicated per file+action)
            if step_uses and not step_uses.startswith("./") and "@" in step_uses and (wf_has_secrets or wf_has_ai):
                ref = step_uses.rsplit("@", 1)[-1].strip()
                if not SHA_PIN_RE.fullmatch(ref) and step_uses not in seen_unpinned_actions:
                    seen_unpinned_actions.add(step_uses)
                    findings.append(
                        Finding(
                            file=str(path),
                            rule_id="PG-005",
                            severity="MEDIUM",
                            title="Unpinned Third-Party Action Tag in Secret/AI Workflow",
                            job=str(job_name),
                            step=step_name,
                            evidence=f"uses={step_uses}",
                            remediation="Pin third-party actions to an immutable 40-character commit SHA.",
                        )
                    )

        # PG-003 (part B): Over-privileged write permissions in ungated external job
        if job_priv_triggers and write_scopes and (wf_has_secrets or job_has_ai) and not checked_out_untrusted_head and not job_has_actor_gate:
            findings.append(
                Finding(
                    file=str(path),
                    rule_id="PG-003",
                    severity="HIGH",
                    title="Over-Privileged Write Permissions in Ungated External AI/Secret Job",
                    job=str(job_name),
                    step="(job-level)",
                    evidence=f"triggers={job_priv_triggers}, permissions={write_scopes}",
                    remediation="Enforce `permissions: contents: read` or gate write jobs behind an authorization job.",
                )
            )

        # PG-004: Missing actor gate (deduplicated once per AI/write job)
        if job_priv_triggers and job_has_ai and not job_has_actor_gate:
            findings.append(
                Finding(
                    file=str(path),
                    rule_id="PG-004",
                    severity="MEDIUM",
                    title="Missing Actor Association Gate on Externally Triggered AI Job",
                    job=str(job_name),
                    step="(job-level)",
                    evidence=f"triggers={job_priv_triggers}, no author_association or upstream gate check",
                    remediation="Gate job with `github.event.comment.author_association` or an explicit authorization gate job.",
                )
            )

    return findings


def collect_yaml_files(target: Path) -> list[Path]:
    if target.is_file():
        return [target]
    return sorted(list(target.rglob("*.yml")) + list(target.rglob("*.yaml")))


def build_summary(files: list[Path], findings: list[Finding]) -> dict[str, Any]:
    by_sev = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    by_rule: dict[str, int] = {}
    affected_files = set()
    for f in findings:
        by_sev[f.severity] = by_sev.get(f.severity, 0) + 1
        by_rule[f.rule_id] = by_rule.get(f.rule_id, 0) + 1
        affected_files.add(f.file)
    return {
        "files_scanned": len(files),
        "files_with_findings": len(affected_files),
        "total_findings": len(findings),
        "severity_counts": by_sev,
        "rule_counts": dict(sorted(by_rule.items())),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="PipelineGuard v2 AI CI/CD Workflow Security Scanner")
    parser.add_argument("target", type=Path, help="Workflow .yml file or directory to scan")
    parser.add_argument("--json", type=Path, help="Write full findings + summary to JSON file")
    parser.add_argument("--summary-only", action="store_true", help="Print only aggregate PM/SecOps metrics")
    args = parser.parse_args()

    if not args.target.exists():
        print(f"Error: target not found: {args.target}", file=sys.stderr)
        return 2

    files = collect_yaml_files(args.target)
    all_findings: list[Finding] = []
    for f in files:
        all_findings.extend(analyze_workflow(f))

    summary = build_summary(files, all_findings)

    if not args.summary_only:
        for finding in all_findings:
            print(
                f"[{finding.severity}] {finding.rule_id} | {finding.file} "
                f"(job={finding.job}, step={finding.step})\n"
                f"  Issue: {finding.title}\n"
                f"  Evidence: {finding.evidence}\n"
                f"  Fix: {finding.remediation}\n"
            )

    print("=== PipelineGuard Summary ===")
    print(json.dumps(summary, indent=2))

    if args.json:
        payload = {"summary": summary, "findings": [asdict(f) for f in all_findings]}
        args.json.parent.mkdir(parents=True, exist_ok=True)
        args.json.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        print(f"Saved JSON report to {args.json}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())

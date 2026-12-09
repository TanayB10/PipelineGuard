#!/usr/bin/env python3
"""Extract structural ML features and build a leak-free repo-grouped 70/30 split.

Reads all workflows from --dataset (e.g. security-lab/dataset_large), groups by
GitHub repository so workflows from the same repo stay in the same split, and writes:
  1. security-lab/ml_features.csv      (all workflows with structural + rule features)
  2. security-lab/labeling_sheet.csv   (stratified queue for analyst ground-truth labels)
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import random
import re
from pathlib import Path
from typing import Any

import pipelineguard as pg

WRITE_ALL_RE = re.compile(r"write-all", re.IGNORECASE)
ID_TOKEN_WRITE_RE = re.compile(r"id-token:\s*['\"]?write", re.IGNORECASE)
ALLOWED_TOOLS_RE = re.compile(r"--(?:allowedTools|allowed-tools|disallowedTools)", re.IGNORECASE)
PERSIST_CREDS_FALSE_RE = re.compile(r"persist-credentials:\s*false", re.IGNORECASE)


def _repo_from_filename(path: Path) -> str:
    parts = path.name.split("__")
    if len(parts) >= 2:
        return f"{parts[0]}/{parts[1]}"
    return path.stem


def _assign_split(repo: str, train_ratio: float = 0.70) -> str:
    digest = hashlib.sha256(repo.encode("utf-8")).hexdigest()
    bucket = int(digest[:8], 16) / 0xFFFFFFFF
    return "train_dev" if bucket < train_ratio else "holdout_test"


def extract_workflow_features(path: Path) -> dict[str, Any]:
    wf, raw_text = pg.load_yaml(path)
    triggers = pg._extract_triggers(wf)
    jobs = wf.get("jobs") if isinstance(wf.get("jobs"), dict) else {}
    top_perms = wf.get("permissions")

    priv_triggers = triggers & pg.PRIVILEGED_TRIGGERS
    write_scopes = set(pg._has_write_permissions(top_perms))
    self_hosted_jobs = 0
    untrusted_checkout_count = 0
    untrusted_run_interp_count = 0
    untrusted_ai_prompt_count = 0
    autonomous_flag_count = 0
    unpinned_actions = 0
    pinned_sha_actions = 0
    step_count = 0

    for _, job in jobs.items():
        if not isinstance(job, dict):
            continue
        write_scopes.update(pg._has_write_permissions(job.get("permissions")))
        if pg._is_self_hosted(job.get("runs-on")):
            self_hosted_jobs += 1
        steps = job.get("steps") if isinstance(job.get("steps"), list) else []
        for step in steps:
            if not isinstance(step, dict):
                continue
            step_count += 1
            uses = str(step.get("uses") or "")
            run_txt = str(step.get("run") or "")
            step_all = f"{uses}\n{run_txt}\n{pg._stringify(step.get('with', {}))}\n{pg._stringify(step.get('env', {}))}"

            untrusted_run_interp_count += len(pg.UNTRUSTED_CONTEXT_RE.findall(run_txt))
            if pg.AI_INDICATOR_RE.search(step_all):
                untrusted_ai_prompt_count += len(pg.UNTRUSTED_CONTEXT_RE.findall(step_all))
                autonomous_flag_count += len(pg.AUTONOMOUS_AGENT_FLAGS_RE.findall(step_all))

            if "actions/checkout" in uses:
                wb = step.get("with") if isinstance(step.get("with"), dict) else {}
                ref_val = str(wb.get("ref", ""))
                if any(tok in ref_val for tok in ("pull_request.head", "head_ref", "/merge")):
                    untrusted_checkout_count += 1

            if uses and not uses.startswith("./") and "@" in uses:
                ref = uses.rsplit("@", 1)[-1].strip()
                if pg.SHA_PIN_RE.fullmatch(ref):
                    pinned_sha_actions += 1
                else:
                    unpinned_actions += 1

    findings = pg.analyze_workflow(path)
    rule_counts = {f"pg_00{i}": 0 for i in range(1, 7)}
    max_sev = "CLEAN"
    sev_rank = {"CLEAN": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
    for f in findings:
        key = f.rule_id.lower().replace("-", "_")
        if key in rule_counts:
            rule_counts[key] += 1
        if sev_rank.get(f.severity, 0) > sev_rank[max_sev]:
            max_sev = f.severity

    repo = _repo_from_filename(path)
    return {
        "local_file": path.name,
        "repository": repo,
        "split": _assign_split(repo),
        "line_count": len(raw_text.splitlines()),
        "num_jobs": len(jobs),
        "num_steps": step_count,
        "has_pull_request_target": int("pull_request_target" in triggers),
        "has_issue_comment": int("issue_comment" in triggers),
        "has_workflow_run": int("workflow_run" in triggers),
        "has_pull_request_only": int("pull_request" in triggers and not priv_triggers),
        "write_scope_count": len(write_scopes),
        "has_write_all": int(bool(WRITE_ALL_RE.search(raw_text))),
        "has_id_token_write": int(bool(ID_TOKEN_WRITE_RE.search(raw_text))),
        "secret_ref_count": len(set(pg.SECRET_REF_RE.findall(raw_text))),
        "self_hosted_jobs": self_hosted_jobs,
        "untrusted_checkout_count": untrusted_checkout_count,
        "untrusted_run_interp_count": untrusted_run_interp_count,
        "untrusted_ai_prompt_count": untrusted_ai_prompt_count,
        "autonomous_flag_count": autonomous_flag_count,
        "unpinned_actions": unpinned_actions,
        "pinned_sha_actions": pinned_sha_actions,
        "has_actor_gate_signal": int(bool(pg.ACTOR_GATE_RE.search(raw_text))),
        "has_readonly_sandbox_signal": int(bool(pg.READONLY_SANDBOX_RE.search(raw_text))),
        "has_tool_restriction_flag": int(bool(ALLOWED_TOOLS_RE.search(raw_text))),
        "has_persist_creds_false": int(bool(PERSIST_CREDS_FALSE_RE.search(raw_text))),
        "static_max_severity": max_sev,
        "static_total_findings": len(findings),
        **rule_counts,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Extract ML features & split dataset cleanly")
    parser.add_argument("--dataset", type=Path, default=Path("security-lab/dataset_large"))
    parser.add_argument("--out-features", type=Path, default=Path("security-lab/ml_features.csv"))
    parser.add_argument("--out-labeling", type=Path, default=Path("security-lab/labeling_sheet.csv"))
    parser.add_argument("--sample-non-critical", type=int, default=120, help="Non-critical rows to include in labeling sheet")
    args = parser.parse_args()

    files = pg.collect_yaml_files(args.dataset)
    if not files:
        print(f"No YAML files found in {args.dataset}")
        return 1

    # Load GitHub html_url mapping if manifest.csv exists
    url_map: dict[str, str] = {}
    manifest = args.dataset / "manifest.csv"
    if manifest.exists():
        with manifest.open(encoding="utf-8", newline="") as fp:
            for row in csv.DictReader(fp):
                url_map[row.get("local_file", "")] = row.get("html_url", "")

    rows = [extract_workflow_features(f) for f in files]
    fieldnames = list(rows[0].keys())
    args.out_features.parent.mkdir(parents=True, exist_ok=True)
    with args.out_features.open("w", encoding="utf-8", newline="") as fp:
        writer = csv.DictWriter(fp, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)

    # Build stratified analyst labeling sheet: all CRITICAL + balanced sample of others
    rng = random.Random(42)
    critical_rows = [r for r in rows if r["static_max_severity"] == "CRITICAL"]
    other_rows = [r for r in rows if r["static_max_severity"] != "CRITICAL"]
    sampled_others = rng.sample(other_rows, min(args.sample_non_critical, len(other_rows)))
    labeling_rows = critical_rows + sampled_others

    label_cols = [
        "local_file",
        "repository",
        "split",
        "static_max_severity",
        "pg_001",
        "pg_002",
        "pg_003",
        "pg_004",
        "pg_006",
        "html_url",
        "human_label",
        "triage_notes",
    ]
    with args.out_labeling.open("w", encoding="utf-8", newline="") as fp:
        writer = csv.DictWriter(fp, fieldnames=label_cols)
        writer.writeheader()
        for r in labeling_rows:
            writer.writerow(
                {
                    "local_file": r["local_file"],
                    "repository": r["repository"],
                    "split": r["split"],
                    "static_max_severity": r["static_max_severity"],
                    "pg_001": r["pg_001"],
                    "pg_002": r["pg_002"],
                    "pg_003": r["pg_003"],
                    "pg_004": r["pg_004"],
                    "pg_006": r["pg_006"],
                    "html_url": url_map.get(r["local_file"], ""),
                    "human_label": "",
                    "triage_notes": "",
                }
            )

    train_cnt = sum(1 for r in rows if r["split"] == "train_dev")
    test_cnt = sum(1 for r in rows if r["split"] == "holdout_test")
    print(f"Extracted features for {len(rows)} workflows -> {args.out_features}")
    print(f"Repo-grouped split: train_dev={train_cnt}, holdout_test={test_cnt}")
    print(f"Created analyst labeling queue ({len(labeling_rows)} workflows) -> {args.out_labeling}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""CLI used inside CI/CD jobs.

    python -m msp_policy redact --in plan.json --out plan.redacted.json
    python -m msp_policy gate   --plan plan.redacted.json --mode restore --allowed '["a.b"]' --out policy.json
    python -m msp_policy meta   --plan plan.redacted.json --out meta.json --commit $GITHUB_SHA ...
    python -m msp_policy drift  --plan plan.redacted.json
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

from .drift import drift_entries
from .gate import MODES, evaluate, resolve_approved_adoptions, to_markdown
from .plan import load_plan
from .redact import redact_plan
from .stacks import CANONICAL_ROOTS
from .static_check import run_git_static_check, scan_pr_security_full


def _write(path: str | None, data: object) -> None:
    text = json.dumps(data, indent=2, default=str)
    if path:
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
    else:
        print(text)


def _cmd_redact(a: argparse.Namespace) -> int:
    _write(a.out, redact_plan(load_plan(a.inp)))
    return 0


def _cmd_gate(a: argparse.Namespace) -> int:
    if a.compare_unchanged and (a.mode != "update" or a.intent_file):
        raise SystemExit("--compare-unchanged requires update mode without an approval intent file.")
    allowed = json.loads(a.allowed) if a.allowed else []
    if isinstance(allowed, str):
        allowed = [allowed]
    allowed_imports = json.loads(a.allowed_imports) if a.allowed_imports else []
    approved_creates = json.loads(a.approved_creates) if a.approved_creates else []
    expected_values = json.loads(a.expected_values) if a.expected_values else []
    scoped_custom = json.loads(a.scoped_custom_addresses) if a.scoped_custom_addresses else []
    approved_replaces = json.loads(a.approved_replaces) if a.approved_replaces else []
    approved_companions = json.loads(a.approved_companions) if a.approved_companions else []
    acknowledged_high_risk = json.loads(a.acknowledged_high_risk) if a.acknowledged_high_risk else []
    allow_create = bool(a.allow_create)
    allow_scoped = bool(a.allow_scoped_changes)
    expected_drift_hash = a.expected_drift_hash or ""
    approved_adoptions = None

    if a.intent_file:
        intent = load_plan(a.intent_file)
        if not isinstance(intent, dict):
            raise SystemExit("Approval intent file must contain a JSON object.")
        if not allowed and intent.get("approved_addresses"):
            allowed = list(intent["approved_addresses"])
        if not allowed_imports and intent.get("allowed_imports"):
            allowed_imports = list(intent["allowed_imports"])
        if not approved_creates and intent.get("approved_creates"):
            approved_creates = list(intent["approved_creates"])
        if not expected_values and intent.get("expected_values"):
            expected_values = list(intent["expected_values"])
        if not scoped_custom and intent.get("scoped_custom_addresses"):
            scoped_custom = list(intent["scoped_custom_addresses"])
        if not approved_replaces and intent.get("approved_replaces"):
            approved_replaces = list(intent["approved_replaces"])
        if not approved_companions and intent.get("approved_companions"):
            approved_companions = list(intent["approved_companions"])
        if not acknowledged_high_risk and intent.get("acknowledged_high_risk"):
            acknowledged_high_risk = list(intent["acknowledged_high_risk"])
        if not expected_drift_hash and intent.get("expected_drift_hash"):
            expected_drift_hash = str(intent["expected_drift_hash"])
        allow_create = allow_create or (intent.get("allow_create") is True)
        allow_scoped = allow_scoped or (intent.get("allow_scoped_changes") is True)
        approved_adoptions = resolve_approved_adoptions(
            intent,
            mode=a.mode,
            allowed_imports=allowed_imports,
            approved_creates=approved_creates,
            approved_replaces=approved_replaces,
            expected_values=expected_values,
            allow_create=allow_create,
        )

    baseline = load_plan(a.baseline_plan) if a.baseline_plan else None
    result = evaluate(
        load_plan(a.plan),
        a.mode,
        allowed,
        expected_drift_hash=expected_drift_hash or None,
        expected_commit=a.expected_commit or None,
        actual_commit=a.actual_commit or None,
        allow_create=allow_create,
        baseline_plan=baseline,
        allow_scoped_changes=allow_scoped,
        scoped_custom_addresses=scoped_custom,
        allowed_imports=allowed_imports,
        approved_creates=approved_creates,
        approved_replaces=approved_replaces,
        expected_values=expected_values,
        approved_adoptions=approved_adoptions,
        compare_unchanged=a.compare_unchanged,
        approved_companions=approved_companions,
        acknowledged_high_risk=acknowledged_high_risk,
        targeted=a.targeted,
    )
    _write(a.out, result)
    md = to_markdown(result)
    if a.markdown:
        with open(a.markdown, "a", encoding="utf-8") as fh:
            fh.write(md)
    print(md, file=sys.stderr)
    return 0 if result["decision"] == "allow" else 2


def _cmd_static_check(a: argparse.Namespace) -> int:
    roots = json.loads(a.roots) if a.roots else list(CANONICAL_ROOTS)
    repo_dir = Path(a.repo_dir) if a.repo_dir else None
    if a.mode == "human":
        res = scan_pr_security_full(a.base, a.head, repo_dir=repo_dir)
    else:
        res = run_git_static_check(a.base, a.head, allowed_roots=roots, repo_dir=repo_dir)
    _write(a.out, res)
    if res["errors"]:
        for err in res["errors"]:
            print(f"ERROR: {err}", file=sys.stderr)
        return 2
    for warn in res["warnings"]:
        print(f"WARN: {warn}", file=sys.stderr)
    return 0


def _cmd_meta(a: argparse.Namespace) -> int:
    plan = load_plan(a.plan)
    entries = drift_entries(plan)
    _write(
        a.out,
        {
            "workflow": a.workflow,
            "correlation_id": a.correlation_id,
            "commit_sha": a.commit,
            "ref": a.ref,
            "run_id": a.run_id,
            "root_dir": a.root_dir,
            "account_id": a.account_id,
            "region": a.region,
            "state_serial": int(a.state_serial) if a.state_serial not in (None, "", "null") else None,
            "state_lineage": a.state_lineage or None,
            "terraform_version": plan.get("terraform_version"),
            "drift_count": len(entries),
            "generated_at": datetime.now(timezone.utc).isoformat(),
        },
    )
    return 0


def _cmd_drift(a: argparse.Namespace) -> int:
    _write(a.out, [e.to_dict() for e in drift_entries(load_plan(a.plan))])
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="msp_policy")
    sub = p.add_subparsers(dest="cmd", required=True)

    r = sub.add_parser("redact")
    r.add_argument("--in", dest="inp", required=True)
    r.add_argument("--out")
    r.set_defaults(fn=_cmd_redact)

    g = sub.add_parser("gate")
    g.add_argument("--plan", required=True)
    g.add_argument("--mode", required=True, choices=MODES)
    g.add_argument("--allowed", default="")
    g.add_argument("--expected-drift-hash", default="")
    g.add_argument("--expected-commit", default="")
    g.add_argument("--actual-commit", default="")
    g.add_argument("--allow-create", action="store_true")
    g.add_argument("--targeted", action="store_true", help="Plan was generated with explicit restore targets.")
    g.add_argument("--baseline-plan", default="")
    g.add_argument("--compare-unchanged", action="store_true")
    g.add_argument("--allow-scoped-changes", action="store_true")
    g.add_argument("--scoped-custom-addresses", default="")
    g.add_argument("--allowed-imports", default="")
    g.add_argument("--approved-creates", default="")
    g.add_argument("--approved-replaces", default="")
    g.add_argument("--expected-values", default="")
    g.add_argument("--approved-companions", default="")
    g.add_argument("--acknowledged-high-risk", default="")
    g.add_argument("--intent-file", default="")
    g.add_argument("--out")
    g.add_argument("--markdown", help="append markdown summary to this file (e.g. $GITHUB_STEP_SUMMARY)")
    g.set_defaults(fn=_cmd_gate)

    sc = sub.add_parser("static-check")
    sc.add_argument("--base", required=True)
    sc.add_argument("--head", required=True)
    sc.add_argument("--mode", default="bot", choices=("bot", "human"))
    sc.add_argument("--roots", default="")
    sc.add_argument("--repo-dir", default="")
    sc.add_argument("--out")
    sc.set_defaults(fn=_cmd_static_check)

    m = sub.add_parser("meta")
    m.add_argument("--plan", required=True)
    m.add_argument("--out")
    for flag in ("workflow", "correlation-id", "commit", "ref", "run-id", "root-dir", "account-id",
                 "region", "state-serial", "state-lineage"):
        m.add_argument(f"--{flag}", default=None)
    m.set_defaults(fn=_cmd_meta)

    d = sub.add_parser("drift")
    d.add_argument("--plan", required=True)
    d.add_argument("--out")
    d.set_defaults(fn=_cmd_drift)

    args = p.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())

"""Engine-neutral onboarding compatibility report model (stdlib-only)."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Literal

RuleCategory = Literal[
    "backend",
    "security",
    "dependencies",
    "drift_coverage",
    "restore_support",
    "determinism",
]
RuleSeverity = Literal["blocker", "warning", "info"]
RuleStatus = Literal["pass", "fail", "warn", "skip"]
OverallStatus = Literal["compatible", "compatible_with_warnings", "blocked"]

CAPABILITY_NAMES: tuple[str, ...] = (
    "drift_scan",
    "update_iac",
    "restore_aws",
    "targeted_restore",
    "attribute_adoption",
)


@dataclass(frozen=True)
class RuleLocation:
    path: str
    line: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return {"path": self.path, "line": self.line}


@dataclass(frozen=True)
class CompatibilityRule:
    rule_id: str
    category: RuleCategory
    severity: RuleSeverity
    status: RuleStatus
    title: str
    message: str
    fix_hint: str
    locations: tuple[RuleLocation, ...] = ()
    doc_url: str | None = None
    affects_capabilities: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "category": self.category,
            "severity": self.severity,
            "status": self.status,
            "title": self.title,
            "message": self.message,
            "locations": [loc.to_dict() for loc in self.locations],
            "fix_hint": self.fix_hint,
            "doc_url": self.doc_url,
            "affects_capabilities": list(self.affects_capabilities),
        }


@dataclass(frozen=True)
class CompatibilityReport:
    engine: str
    unit_path: str
    revision: str
    evaluated_at: str
    overall_status: OverallStatus
    capabilities: dict[str, bool]
    prefill: dict[str, Any] = field(default_factory=dict)
    rules: tuple[CompatibilityRule, ...] = ()
    schema_version: str = "1.0"

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "engine": self.engine,
            "unit_path": self.unit_path,
            "revision": self.revision,
            "evaluated_at": self.evaluated_at,
            "overall_status": self.overall_status,
            "capabilities": {k: bool(self.capabilities.get(k, False)) for k in CAPABILITY_NAMES},
            "prefill": dict(self.prefill),
            "rules": [rule.to_dict() for rule in self.rules],
        }


def build_compatibility_report(
    *,
    engine: str,
    unit_path: str,
    revision: str,
    rules: tuple[CompatibilityRule, ...] | list[CompatibilityRule],
    base_capabilities: dict[str, bool],
    prefill: dict[str, Any] | None = None,
    evaluated_at: str | None = None,
) -> CompatibilityReport:
    caps = {k: bool(base_capabilities.get(k, False)) for k in CAPABILITY_NAMES}
    has_blocker = False
    has_warning = False
    for rule in rules:
        if rule.severity == "blocker" and rule.status == "fail":
            has_blocker = True
            for cap in rule.affects_capabilities:
                if cap in caps:
                    caps[cap] = False
        elif rule.status == "warn" or (rule.status == "fail" and rule.severity != "blocker"):
            has_warning = True

    overall: OverallStatus = "blocked" if has_blocker else ("compatible_with_warnings" if has_warning else "compatible")
    return CompatibilityReport(
        schema_version="1.0",
        engine=engine,
        unit_path=unit_path,
        revision=revision,
        evaluated_at=evaluated_at or datetime.now(timezone.utc).isoformat(),
        overall_status=overall,
        capabilities=caps,
        prefill=dict(prefill or {}),
        rules=tuple(rules),
    )

# Ballast Multi-Engine IaC Adapter Architecture

- **Status:** Proposed (Phase 0C deliverable — feeds Phases 1–7)
- **Owner:** Ballast Platform Architecture
- **Roadmap:** [ROADMAP-universal-iac.md](../ROADMAP-universal-iac.md)
- **Target engines:** Terraform, OpenTofu, Terragrunt, AWS CloudFormation (incl. SAM and CDK), Pulumi

Execution and IAM update (2026-12-11): [repo-owned-workflows.md](repo-owned-workflows.md) and [multi-account.md](multi-account.md) define the current topology. Ballast has read-only customer AWS access; all AWS changes run in the IaC repository using its own pipeline role. The five hard blocks and two human checkpoints below are unchanged. Earlier references to central runners identify the shared runner protocol, not a separate execution mode.

Current implementation (2026-12-13): the detailed architecture, sketches and migration phases below are retained as design history; proposed capabilities are not a claim of current support. The implementation limits in this note and the per-engine notes take precedence.

- The administrator-owned StackSet creates `ballast-ci-plan-readonly` in `bootstrap/org/roles.json`. It trusts only the StackSet parameter `PlanRoleRepositories` (empty trusts nobody), with OIDC subjects `repo:owner/repo:*` and `repo:owner@*/repo@*:*`. Member-plan/state-reader provide cross-account reads; investigation uses the finding account's member-investigator. Restore directly assumes the repository's own apply role; Ballast owns no customer write identity.
- The platform SQLite database persists on encrypted EFS (`infra/data.tf`). Current supply-chain pins are recorded in [supply-chain-pins.md](../supply-chain-pins.md).
- IaC repositories configure `AWS_ROLE_ARN` and `AWS_CI_PLAN_ROLE_ARN` as Actions variables. SHA-pinned callers execute the four reusable `ballast-*` workflows in those repositories.

---

## Executive Summary & Safety Invariants

Ballast reconciles AWS drift for Terraform, OpenTofu, Terragrunt, CloudFormation, SAM, CDK and Pulumi via repository-owned GitHub Actions using the shared runner (`ballast-platform/scripts/central_runner.py`), a stdlib-only deterministic policy package (`ballast-platform/packages/ballast_policy`), and FastAPI orchestration (`ballast-platform/backend/app/services/orchestrator.py`, `onboarding*.py`).

This design introduces:
1. A **stdlib-only, engine-neutral `ChangeSet` model** in `ballast_policy` with a canonical AWS resource taxonomy and lossless signature hash, making `gate.py`, `drift.py`, `redact.py`, `adoption.py`, and `workspace.py` independent of Terraform JSON.
2. A **`ballast_adapters` package** implementing a uniform `EngineAdapter` interface shared by the backend (discovery, compatibility, binding validation, static blast radius) and the central runner (drift scan, preview, reviewed apply, verification).
3. **Engine-concrete designs** for Terraform, OpenTofu, Terragrunt, CloudFormation/SAM/CDK, and Pulumi, explicitly documenting credential boundaries, code-execution containment, review-to-apply binding limits, and fail-closed triggers.
4. **Phase 4 multi-unit blast radius**, planning every onboarded consumer unit and gating each against its own approval (or `compare_unchanged=True` for collateral consumers).
5. **Onboarding detection, compatibility report schema, UI lifecycle, and per-engine bindings**.
6. **An incremental migration plan** keeping all existing tests green and using **4 repository-owned reusable workflows with digest-pinned engine containers** rather than per-engine workflow duplication.

Every design choice upholds the six roadmap invariants (plus Phase 0A tightenings):

| # | Invariant | Architectural Enforcement |
|---|---|---|
| 1 | AI investigates and prepares. Deterministic code validates. Humans authorize. | Agents never invoke `EngineAdapter.apply_reviewed()` or override gate verdicts. Every mutation passes `ballast_policy.gate.evaluate()` + GitHub Environment / PR human approval. |
| 2 | The policy gate evaluates one engine-neutral change model, never raw engine text. | Every adapter normalizes engine output into `ballast_policy.changeset.ChangeSet`. `gate.py` only inspects `ChangeSet` + canonical AWS types/attribute rules. |
| 3 | Every gate fails closed. A warning never stands in for an approval. | Phase 0A + Phase 1+: unapproved companion updates, high-risk changes, conditional replacements, unchecked restore targets, opaque dependency graphs, and missing matrix verdicts all return `decision="block"`. |
| 4 | What is applied is bound to what was reviewed. | `ReviewedArtifact` binds `unit`, `state` snapshot, `artifact_digest` / `remote_ref`, and unredacted `ChangeSet.signature()`. Pre-apply re-verification aborts on any mismatch. |
| 5 | Agents never receive credentials, state contents, or mutation rights. | Raw plans/state stay on the central runner; only `redact_changeset()` leaves CI. Synth/patching sandboxes run without AWS/GitHub credentials. |
| 6 | Unsupported repo features are reported at onboarding, not discovered at scan time. | `adapter.compatibility(unit, repo_tree)` evaluates every static blocker/warning rule during discovery and blocks onboarding approval until blockers are resolved. |

### High-Level Architecture

```mermaid
flowchart LR
    subgraph ControlPlane["Ballast Backend (FastAPI)"]
        ONB["onboarding*.py"]
        ORCH["orchestrator.py"]
        OPS["operations.py (DynamoDB/S3 CAS)"]
        AI["Investigator & Patcher Agents (No AWS write / No state)"]
    end

    subgraph SharedCore["Shared Packages"]
        POL["ballast_policy (stdlib-only): ChangeSet, gate, drift, redact, adoption"]
        ADP["ballast_adapters: Registry, TF, OpenTofu, TG, CFN/SAM/CDK, Pulumi"]
    end

    subgraph CentralCI["IaC Repository GitHub Actions (4 Reusable Workflows)"]
        PREP["Stage 1: Zero-Cred Prepare/Synth (static checks, consumers, synth)"]
        EXEC["Stage 2: Least-Privilege STS Execute (drift, preview, gate, apply, verify)"]
    end

    ONB --> ADP
    ORCH --> POL
    ORCH --> OPS
    ORCH -.->|redacted ChangeSet only| AI
    ORCH -->|workflow_dispatch + target JSON| CentralCI
    PREP --> ADP
    EXEC --> ADP
    ADP --> POL
```

---

## 1. Engine-Neutral `ChangeSet` Model & Policy Gate Mapping

### 1.1 Design Principles

- **`ballast_policy` stays stdlib-only** (`dependencies = []` in `ballast-platform/packages/ballast_policy/pyproject.toml`). Dataclasses, canonical JSON serialization, SHA-256 hashing, redaction, and gate evaluation use only Python 3.11+ standard library modules.
- **Canonical AWS Resource Taxonomy (`ballast_policy/resource_types.py`)**: Engines name the same AWS resource differently (`aws_db_instance` vs `AWS::RDS::DBInstance` vs `aws:rds/instance:Instance` / `aws-native:rds:DBInstance`). Every `ResourceChange` and `DriftEntry` carries **both**:
  - `resource_type`: lossless engine-native type string (for UI display, Patcher prompts, and `approved_creates` matching).
  - `canonical_type`: AWS CloudFormation / Cloud Control canonical type (e.g., `AWS::RDS::DBInstance`, `AWS::IAM::Role`, `AWS::EC2::SecurityGroup`), resolved deterministically by a static lookup table in `ballast_policy/resource_types.py` with fallback `"unknown:<engine>:<resource_type>"`.
  - Protected types (`PROTECTED_CANONICAL_TYPES`), immutable revision types (`IMMUTABLE_REVISION_CANONICAL_TYPES`), volatile attributes (`VOLATILE_ATTRIBUTES_BY_CANONICAL_TYPE`), self-tamper detection, and high-risk attribute rules all evaluate against `canonical_type` inside `ballast_policy` — never trusting an adapter to self-report safety classifications.
- **Lossless Path Segments**: Existing `test_policy.py` demonstrates AWS tag keys containing dots (e.g., `tags["team.owner/primary"]`). `AttrChange` therefore stores both `path_segments: tuple[str, ...]` (authoritative for comparison, hashing, and adoption) and display `path: str`.

### 1.2 Python Dataclass Sketch (`ballast_policy/changeset.py`)

```python
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any, Iterable, Literal

EngineKind = Literal[
    "terraform",
    "opentofu",
    "terragrunt",
    "cloudformation",
    "sam",
    "cdk",
    "pulumi",
]

ActionKind = Literal[
    "no-op",
    "read",
    "create",
    "update",
    "delete",
    "replace",
    "import",
    "move",
    "forget",
]

ReplacementCertainty = Literal["none", "always", "conditional"]
ReplacementOrder = Literal["delete_before_create", "create_before_destroy", "unknown"]
DriftKind = Literal["modified", "deleted", "unmanaged_created", "not_checked", "unknown"]
ChangeSetMode = Literal["drift", "preview", "restore_plan", "verify"]

RECOGNIZED_ACTION_SEQUENCES: frozenset[tuple[ActionKind, ...]] = frozenset(
    {
        ("no-op",),
        ("read",),
        ("create",),
        ("update",),
        ("delete",),
        ("replace",),
        ("delete", "create"),
        ("create", "delete"),
        ("import",),
        ("import", "update"),
        ("move",),
        ("move", "update"),
        ("forget",),
        ("create", "forget"),
    }
)


@dataclass(frozen=True)
class UnitIdentity:
    """Canonical identity of one deployable IaC unit (1:1 with a state/stack)."""

    engine: EngineKind
    repo: str                         # lowercase "owner/name"
    path: str                         # normalized repo-relative posix path (".", "stacks/net")
    workspace: str                    # TF workspace | Pulumi stack | CFN/CDK stack_name | TG unit | SAM env
    environment: str                  # Ballast logical environment label (e.g. "prod", "staging")
    account_id: str                   # 12-digit AWS account ID
    region: str                       # AWS region (e.g. "us-east-1")
    state_id: str                     # TF/OT/TG: "s3://<bucket>/<effective_key>"
                                      # CFN/SAM/CDK: stack ARN "arn:aws:cloudformation:<reg>:<acct>:stack/<name>/<guid>"
                                      # Pulumi: "<backend_url>#<org>/<project>/<stack>"
    engine_version: str | None = None
    target_id: str | None = None      # Ballast onboarding target ID (excluded from signature)

    def signature_dict(self) -> dict[str, Any]:
        return {
            "engine": self.engine,
            "repo": self.repo.lower(),
            "path": self.path,
            "workspace": self.workspace,
            "account_id": self.account_id,
            "region": self.region,
            "state_id": self.state_id,
        }


@dataclass(frozen=True)
class StateSnapshot:
    """Monotonic or content-addressed state identity used for staleness fencing."""

    commit_sha: str | None            # 40-hex git commit SHA
    lineage: str | None               # TF/OT/TG state lineage UUID | CFN StackId ARN | Pulumi stack URI
    serial: int | str | None          # TF/OT/TG int serial | CFN LastUpdatedTime ISO | Pulumi checkpoint version
    state_digest: str | None = None   # SHA-256 of canonical state metadata/template+params (CFN/Pulumi)

    def signature_dict(self) -> dict[str, Any]:
        return {
            "commit_sha": self.commit_sha,
            "lineage": self.lineage,
            "serial": self.serial,
            "state_digest": self.state_digest,
        }


@dataclass(frozen=True)
class AttrChange:
    """Single attribute-level diff on a resource."""

    path_segments: tuple[str, ...]    # e.g. ("tags", "team.owner/primary") or ("VpcConfig", "SubnetIds")
    before: Any
    after: Any
    added: tuple[Any, ...] = ()
    removed: tuple[Any, ...] = ()
    sensitive: bool = False
    unknown_after: bool = False
    causes_replacement: bool = False

    @property
    def path(self) -> str:
        return ".".join(self.path_segments)

    def hash_dict(self, canonical_fn) -> dict[str, Any]:
        leaf = self.path_segments[-1] if self.path_segments else ""
        return {
            "path_segments": list(self.path_segments),
            "before": canonical_fn(self.before, leaf),
            "after": canonical_fn(self.after, leaf),
            "unknown_after": self.unknown_after,
            "causes_replacement": self.causes_replacement,
        }


@dataclass(frozen=True)
class ResourceChange:
    """Engine-neutral planned operation on a managed cloud resource."""

    address: str                      # TF addr | CFN LogicalId (or Nested/LogicalId) | Pulumi URN
    resource_type: str                # engine-native type ("aws_db_instance", "AWS::RDS::DBInstance", "aws:rds/instance:Instance")
    canonical_type: str               # AWS canonical type ("AWS::RDS::DBInstance") or "unknown:<engine>:<type>"
    name: str                         # human-readable local resource name
    actions: tuple[ActionKind, ...]
    instance_disambiguator: str = ""  # TF deposed key; "" otherwise
    scope_path: str | None = None     # TF module_address | CDK construct path | Pulumi parent URN | CFN nested stack
    provider_native_id: str | None = None  # AWS physical ID or ARN
    replacement_certainty: ReplacementCertainty = "none"
    replacement_order: ReplacementOrder | None = None
    replacement_reasons: tuple[str, ...] = ()
    action_reason: str | None = None
    importing_id: str | None = None
    importing_unknown: bool = False
    previous_address: str | None = None
    before: Any = None
    after: Any = None
    attr_diffs: tuple[AttrChange, ...] = ()
    before_sensitive_paths: tuple[tuple[str, ...], ...] = ()
    after_sensitive_paths: tuple[tuple[str, ...], ...] = ()
    after_unknown_paths: tuple[tuple[str, ...], ...] = ()
    config_provenance: dict[str, Any] | None = None  # optional expression/template provenance for adoption.py

    @property
    def instance_key(self) -> tuple[str, str]:
        return (self.address, self.instance_disambiguator)

    @property
    def is_noop(self) -> bool:
        return set(self.actions) <= {"no-op", "read"}

    @property
    def is_import(self) -> bool:
        return "import" in self.actions or self.importing_id is not None or self.importing_unknown

    @property
    def is_move(self) -> bool:
        return "move" in self.actions or bool(self.previous_address and self.previous_address != self.address)

    @property
    def is_forget(self) -> bool:
        return "forget" in self.actions

    @property
    def is_state_only(self) -> bool:
        return self.is_import or self.is_move or self.is_forget

    @property
    def has_effective_operation(self) -> bool:
        return (not self.is_noop) or self.is_state_only

    @property
    def is_replace(self) -> bool:
        # Fail closed: conditional replacement (CFN) is treated as a replacement.
        return (
            "replace" in self.actions
            or ("delete" in self.actions and "create" in self.actions)
            or self.replacement_certainty in ("always", "conditional")
        )

    @property
    def is_delete(self) -> bool:
        return self.actions == ("delete",)

    @property
    def is_create(self) -> bool:
        return self.actions == ("create",)

    @property
    def is_update(self) -> bool:
        return "update" in self.actions and not self.is_replace and not self.is_delete

    @property
    def is_recognized_action(self) -> bool:
        return self.actions in RECOGNIZED_ACTION_SEQUENCES

    @property
    def kind(self) -> str:
        if self.is_forget:
            return "forget"
        if self.is_import and not self.is_update and not self.is_replace and not self.is_delete:
            return "import"
        if self.is_move and not self.is_update and not self.is_replace and not self.is_delete:
            return "move"
        if self.is_noop:
            return "no-op"
        if self.is_replace:
            return "replace"
        if self.is_delete:
            return "delete"
        if self.is_create:
            return "create"
        if self.is_update:
            return "update"
        return self.actions[0]


@dataclass(frozen=True)
class DriftEntry:
    """Observed out-of-band divergence between expected IaC/state and live AWS."""

    address: str
    resource_type: str
    canonical_type: str
    name: str
    scope_path: str | None
    kind: DriftKind
    provider_native_id: str | None = None
    changes: tuple[AttrChange, ...] = ()
    restore_actions: tuple[ActionKind, ...] | None = None
    restore_reason: str | None = None
    ignored_properties: tuple[str, ...] = ()  # e.g. CFN ResourceDriftIgnoredProperties


@dataclass(frozen=True)
class OutputChange:
    """Planned change to a stack/root output value."""

    name: str
    actions: tuple[ActionKind, ...]
    before: Any = None
    after: Any = None
    sensitive: bool = False
    unknown_after: bool = False

    @property
    def is_noop(self) -> bool:
        return set(self.actions) <= {"no-op", "read"}


@dataclass(frozen=True)
class Completeness:
    """Explicit completeness & coverage status so gates fail closed on blind spots."""

    complete: bool
    applyable: bool
    errored: bool
    targeted: bool = False
    unchecked_resources: tuple[str, ...] = ()     # CFN NOT_CHECKED/UNSUPPORTED; Pulumi .apply()-gated
    truncation_warnings: tuple[str, ...] = ()
    error_messages: tuple[str, ...] = ()


@dataclass(frozen=True)
class ChangeSet:
    """Authoritative engine-neutral representation evaluated by ballast_policy.gate."""

    unit: UnitIdentity
    state: StateSnapshot
    mode: ChangeSetMode
    timestamp: str                                # RFC 3339 UTC
    completeness: Completeness
    resource_changes: tuple[ResourceChange, ...] = ()
    drift_entries: tuple[DriftEntry, ...] = ()
    output_changes: tuple[OutputChange, ...] = ()
    redacted: bool = False
    schema_version: str = "1.0"
    engine_metadata: dict[str, Any] = field(default_factory=dict)

    def signature_payload(self, canonical_fn, strip_volatile_fn) -> dict[str, Any]:
        """Lossless canonical structure binding review to apply."""
        rc_items = []
        for rc in self.resource_changes:
            if not rc.has_effective_operation:
                continue
            rc_items.append(
                {
                    "address": rc.address,
                    "instance_disambiguator": rc.instance_disambiguator,
                    "resource_type": rc.resource_type,
                    "canonical_type": rc.canonical_type,
                    "provider_native_id": rc.provider_native_id,
                    "actions": list(rc.actions),
                    "replacement_certainty": rc.replacement_certainty,
                    "replacement_order": rc.replacement_order,
                    "replacement_reasons": sorted(rc.replacement_reasons),
                    "action_reason": rc.action_reason,
                    "importing_id": rc.importing_id,
                    "importing_unknown": rc.importing_unknown,
                    "previous_address": rc.previous_address,
                    "before": canonical_fn(strip_volatile_fn(rc.canonical_type, rc.before)),
                    "after": canonical_fn(strip_volatile_fn(rc.canonical_type, rc.after)),
                    "before_sensitive_paths": sorted(list(p) for p in rc.before_sensitive_paths),
                    "after_sensitive_paths": sorted(list(p) for p in rc.after_sensitive_paths),
                    "after_unknown_paths": sorted(list(p) for p in rc.after_unknown_paths),
                    "attr_diffs": sorted(
                        (d.hash_dict(canonical_fn) for d in rc.attr_diffs),
                        key=lambda d: d["path_segments"],
                    ),
                }
            )
        rc_items.sort(key=lambda x: (x["address"], x["instance_disambiguator"]))

        drift_items = sorted(
            (
                {
                    "address": d.address,
                    "canonical_type": d.canonical_type,
                    "kind": d.kind,
                    "provider_native_id": d.provider_native_id,
                    "ignored_properties": sorted(d.ignored_properties),
                    "changes": sorted(
                        (c.hash_dict(canonical_fn) for c in d.changes),
                        key=lambda c: c["path_segments"],
                    ),
                }
                for d in self.drift_entries
            ),
            key=lambda x: x["address"],
        )

        out_items = {
            o.name: {
                "actions": list(o.actions),
                "before": canonical_fn(o.before),
                "after": canonical_fn(o.after),
                "sensitive": o.sensitive,
                "unknown_after": o.unknown_after,
            }
            for o in sorted(self.output_changes, key=lambda x: x.name)
            if not o.is_noop
        }

        return {
            "schema_version": self.schema_version,
            "unit": self.unit.signature_dict(),
            "state": self.state.signature_dict(),
            "completeness": {
                "complete": self.completeness.complete,
                "applyable": self.completeness.applyable,
                "errored": self.completeness.errored,
                "targeted": self.completeness.targeted,
                "unchecked_resources": sorted(self.completeness.unchecked_resources),
            },
            "resource_changes": rc_items,
            "drift_entries": drift_items,
            "output_changes": out_items,
        }

    def signature(self, canonical_fn, strip_volatile_fn) -> str:
        blob = json.dumps(
            self.signature_payload(canonical_fn, strip_volatile_fn),
            sort_keys=True,
            separators=(",", ":"),
            default=str,
        )
        return "sha256:" + hashlib.sha256(blob.encode("utf-8")).hexdigest()

    def drift_hash(self, addresses: Iterable[str], canonical_fn) -> str:
        """Stable evidence hash for human decision binding (evaluated on redacted ChangeSet)."""
        by_addr = {e.address: e for e in self.drift_entries}
        payload = []
        for address in sorted(set(addresses)):
            entry = by_addr.get(address)
            payload.append(
                {
                    "address": address,
                    "kind": entry.kind if entry else None,
                    "changes": sorted(
                        (c.hash_dict(canonical_fn) for c in entry.changes),
                        key=lambda c: c["path_segments"],
                    )
                    if entry
                    else [],
                }
            )
        blob = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
        return hashlib.sha256(blob.encode("utf-8")).hexdigest()
```

### 1.3 Canonical Signature & Review-to-Apply Binding Semantics

| Binding Level | Hash / Digest | Computed Over | Purpose |
|---|---|---|---|
| **Evidence Binding** (`drift_hash` + `fingerprint`) | SHA-256 of redacted `drift_entries` for selected addresses + `(engine, repo, path, workspace, commit_sha, state.lineage, state.serial, state.state_digest, address, drift_hash)` | **Redacted** `ChangeSet` | Binds engineer's decision in UI/API to exact reviewed drift evidence without storing secrets in backend DB. |
| **Review-to-Apply Binding** (`changeset_signature`) | `ChangeSet.signature()` | **Unredacted** `ChangeSet` (inside trusted CI runner only) | Ensures **even sensitive attributes**, `after_unknown_paths`, `replacement_certainty`, outputs, and `unit`/`state` identity cannot silently drift between review and apply. |
| **Artifact Integrity Binding** (`artifact_digest`) | SHA-256 of opaque engine artifact bytes (or immutable CFN `ChangeSetArn` + canonical template/params digest) | Artifact stored in private S3 / AWS CFN | Prevents tampering with the saved plan between `plan-and-gate` and `apply` jobs. |

**Sensitive-value redaction (`ballast_policy/redact.py`)**: `redact_changeset(cs)` walks every `ResourceChange`, `DriftEntry`, and `OutputChange`, applies `before_sensitive_paths` / `after_sensitive_paths` / `AttrChange.sensitive` masks, runs `SENSITIVE_KEY_RE` key-and-JSON-string scrubbing, strips `config_provenance` (which can hold raw literals), sets `redacted=True`, and never leaks raw values. Unredacted `ChangeSet`s exist strictly in ephemeral CI runner memory/`$RUNNER_TEMP`.

**Phase 1 upgrade continuity for existing findings:** For `engine == "terraform"`, `drift_hash()` and `fingerprint()` retain a v1-compatible serialization path (matching `ballast_policy/drift.py`'s existing `{"path", "before", "after"}` payload) when evaluating legacy Terraform findings, preventing open SQLite/DynamoDB findings from going stale across the Phase 1 upgrade. New engines and v2 approval records use the full `path_segments` + `state_digest` schema.

### 1.4 Mapping Current `gate.py` Rules onto `ChangeSet`

Every existing rule in [gate.py](../../packages/ballast_policy/ballast_policy/gate.py) maps cleanly to `ChangeSet`, making `gate.evaluate()` 100% engine-neutral while incorporating Phase 0A fail-closed rules:

| Check ID | Current Terraform Logic (`gate.py`) | Engine-Neutral `ChangeSet` Logic | Fail-Closed Status & Engine Notes |
|---|---|---|---|
| `PLAN_VALID` | `plan.get("errored")` or `(mode != "restore" and plan.get("complete") is False)` | `cs.completeness.errored` or `(not cs.completeness.targeted and not cs.completeness.complete)` or `(mode in ("restore", "apply") and not cs.completeness.applyable)` | `fail` when invalid. Catches CFN `FAILED` change sets and errored Pulumi previews. |
| `UNCHECKED_RESOURCES` *(new)* | *(implicit in TF)* | `cs.completeness.unchecked_resources` intersects `allowed_set` (in `restore`/`verify`) or any unchecked resource in `verify` | `fail` in `restore`/`verify`; `warn` in `drift`. Prevents CFN `NOT_CHECKED` or Pulumi `.apply()`-hidden resources from looking "clean". |
| `PLAN_REDACTED` | `not plan.get("ballast_redacted")` | `not cs.redacted` (for UI/API evaluation; trusted CI adoption mode intentionally requires `redacted=False`) | `warn` outside adoption mode; adoption mode fails closed if `redacted=True`. |
| `RECOGNIZED_ACTIONS` | `c.actions in RECOGNIZED_ACTION_TUPLES` | `c.is_recognized_action` (`RECOGNIZED_ACTION_SEQUENCES`) | `fail` on unknown actions (including CFN `Action="Dynamic"`). |
| `PROTECTED_RESOURCES` | `(c.is_delete or c.is_replace) and c.type in PROTECTED_TYPES` | `(c.is_delete or c.is_replace) and c.canonical_type in PROTECTED_CANONICAL_TYPES` | `fail`. Includes Phase 0A expanded protected types (`KMS`, `RDS`, `VPC`, `Subnet`, `S3`, `EBS`, `EFS`, `DynamoDB`, `Route53 HostedZone`, `SecretsManager Secret`, `Cognito`, `MSK`, `OpenSearch`). CFN `Replacement="Conditional"` sets `is_replace=True` → **fails closed**. |
| `BASELINE_PROTECTED_WARNING` | Untouched baseline protected delete/replace in scoped update | Identical on `baseline_cs` vs `candidate_cs` signature map | `warn` (blocked at deploy/apply). |
| `NO_SELF_TAMPER` | `c.type.startswith(("aws_iam_", "aws_s3_bucket"))` + protected name markers | `c.canonical_type.startswith(("AWS::IAM::", "AWS::S3::Bucket"))` + `_RECONCILE_SELF_PROTECTED_NAMES` + current unit's own `plan_role_arn`/`apply_role_arn` | `fail`. Protects Ballast control plane across every engine. |
| `ADOPTION_INTENT`, `BASELINE_VALID`, `ADOPTION_EVIDENCE`, `ADOPTION_OUTCOME`, `ADOPTION_SCOPE`, `ADOPTION_VERIFIED` | Compares raw baseline & candidate plans + `configuration` expressions (`adoption.py`) | Compares `baseline_cs` & `candidate_cs` (`before`, `after`, `after_unknown_paths`, sensitive masks, `output_changes`). Config-provenance check uses `rc.config_provenance` when engine provides it (TF/OT/TG/CFN); engines without static expression provenance (Pulumi) require explicit non-no-op baseline drift clearing to `no-op` (`preserved_baseline_kind` fails closed if unprovable). | `fail` on any scope/outcome/evidence mismatch. Runner & CLI parity on `approved_adoptions` (Phase 0A). |
| `SCOPE_DEFINED`, `RESTORE_STATE_OPS_BLOCKED`, `SCOPE`, `NO_REPLACEMENT`, `NO_DELETION`, `NO_CREATION`, `RESTORE_EFFECTIVE`, `RESTORE_OUTPUT_CHANGES` | Evaluates `resource_changes` + `output_changes` in `mode="restore"` | Identical on `cs.resource_changes` and `cs.output_changes`. Additionally checks `DriftEntry.ignored_properties` for `allowed_set` → fails closed (`RESTORE_IGNORED_PROPERTIES`) if engine cannot revert a drifted property (CFN `ResourceDriftIgnoredProperties`). | `fail` on out-of-scope, state ops, deletion, replacement (incl. CFN `Conditional`), unapproved creation, or ignored restore properties. |
| `IMPORT_SAFETY`, `UNAPPROVED_IMPORT`, `IMPORT_VERIFIED`, `IMPORT_WITH_UPDATE` | Validates `importing_id`, `importing_unknown`, `import_specs` | Identical on `rc.is_import`, `rc.importing_id`, `rc.importing_unknown`, `rc.provider_native_id`. Matches `resource_type` OR `canonical_type`. | `fail` on unknown/unapproved import or import mixed with create/delete/replace (or CFN import mixed with any non-import). |
| `NO_UNAPPROVED_FORGET`, `MOVED_RESOURCES` | `c.is_forget` / `c.is_move` | `rc.is_forget` (TF `removed`, Pulumi `retainOnDelete`/state delete, CFN `DeletionPolicy: Retain` + resource removal) / `rc.is_move` (TF `moved`, Pulumi `aliases`, CFN refactor) | `fail` on unapproved `forget`; `warn` on clean `no-op` `move`. |
| `UNAPPROVED_CREATE`, `NEW_RESOURCES_CREATED` | Typed `approved_creates` (Phase 0A) matched by address + type | Matches `rc.address` + (`rc.resource_type` or `rc.canonical_type`) 1-to-1 against typed `approved_creates`. | `fail` on any unapproved create. |
| `NO_UNAPPROVED_DELETE` | `c.is_delete` | `rc.is_delete` | `fail`. |
| `NO_STATEFUL_REPLACE`, `IMMUTABLE_REVISION`, `APPROVED_REPLACE` | `c.is_replace`, `IMMUTABLE_REVISION_TYPES`, `approved_replaces` | `rc.is_replace`, `rc.canonical_type in IMMUTABLE_REVISION_CANONICAL_TYPES` (`AWS::ECS::TaskDefinition`, `AWS::EC2::LaunchTemplate`, `AWS::EC2::SecurityGroupIngress`, `AWS::EC2::SecurityGroupEgress`), `approved_replaces`. Formats `rc.replacement_reasons`. | `fail` on stateful/conditional replace unless in `approved_replaces` (and never allowed on `PROTECTED_CANONICAL_TYPES`). |
| `SCOPED_RECONCILED`, `SCOPED_CUSTOM_UPDATES` | Verifies adopted resources reconcile to `no-op`, or custom updates are explicitly scoped | Identical on `cs.resource_changes` | `fail` if adopted resource remains dirty. |
| `COMPANION_UPDATES` | *(Phase 0A)* Fail closed on unapproved companion updates outside `allowed_set` | Any `rc.is_update` with `rc.address not in allowed_set` must match `approved_companions` (explicit address list) or fail | **`fail`** unless explicitly approved (Invariant #3 / Phase 0A). |
| `HIGH_RISK_CHANGE` | *(Phase 0A)* Checks open CIDR `0.0.0.0/0` / `::/0`, IAM policy/trust, lowered backup retention, disabled deletion protection | Canonical risk matcher in `ballast_policy/risk.py` normalizes attribute names across snake_case / PascalCase / camelCase per `canonical_type` (e.g. `cidr_blocks` / `CidrIp` / `cidrBlocks`; `assume_role_policy` / `AssumeRolePolicyDocument` / `assumeRolePolicy`; `backup_retention_period` / `BackupRetentionPeriod` / `backupRetentionPeriod`; `deletion_protection` / `DeletionProtection` / `deletionProtection`) | **`fail`** unless explicitly acknowledged in `approved_high_risks` (Invariant #3 / Phase 0A). |
| `OUTCOME_CHECK` | Checks `expected_values` against `c.after` | Checks `expected_values` against `rc.after` using `path_segments` (supporting engine-native dotted or pointer paths) | `fail` on mismatch. |
| `NO_CHANGES` | Unscoped `update`/`verify` expects 0 non-noop changes | 0 effective changes + 0 `drift_entries` (in `verify`) + 0 `unchecked_resources` | `fail` if any change/drift remains. |
| `DESTRUCTIVE_CHANGES` | Warns on delete/replace in `mode="apply"` | Identical on `rc.is_delete or rc.is_replace` | `warn` (after `PROTECTED_RESOURCES` passes). |
| `STALE_COMMIT`, `STALE_EVIDENCE` | Compares `expected_commit` vs `actual_commit` and `expected_drift_hash` vs `drift_hash()` | Compares `expected_commit` vs `cs.state.commit_sha` and `expected_drift_hash` vs `cs.drift_hash(allowed_set)` (using `baseline_cs` in adoption mode; no self-comparing stale checks per Phase 0A) | `fail` on mismatch. |
| `CONSUMER_UNIT_GATES` *(Phase 4)* | *(new)* | Aggregator check verifying every affected registered consumer unit has a passing verdict and `affected_unregistered == []` | `fail` if any consumer blocked, missing, or unregistered. |

---

## 2. Adapter Interface (`ballast_adapters`)

Adapters live in a new sibling package `ballast-platform/packages/ballast_adapters/` (keeping `ballast_policy` stdlib-only). Both `backend/` (offline static methods) and `scripts/central_runner.py` (CI execution methods) resolve engines through one registry: `ballast_adapters.registry.get_adapter(engine)`.

### 2.1 Core Types & Protocol (`ballast_adapters/base.py`)

```python
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal, Protocol

from ballast_policy.changeset import ChangeSet, EngineKind, StateSnapshot, UnitIdentity
from ballast_policy.compatibility import CompatibilityReport


@dataclass(frozen=True)
class RepoTree:
    """Revision-pinned read-only view of a repository (GitHub Tree API or local git checkout)."""

    repo: str                         # lowercase "owner/name"
    branch: str
    revision: str                     # 40-hex commit SHA or git tree SHA
    files: frozenset[str]             # repo-relative posix paths of regular files (no symlinks/submodules)
    local_dir: Path | None = None     # present in CI runner; None in API-only discovery

    def read_text(self, rel_path: str, *, max_bytes: int = 524_288) -> str:
        """Bounded safe file read (from local git blob or cached GitHub Contents API)."""
        ...


@dataclass(frozen=True)
class DetectedUnit:
    """Discovery candidate returned by adapter.detect(repo_tree)."""

    engine: EngineKind
    path: str                         # normalized unit path
    suggested_workspace: str          # default workspace / stack / env name
    evidence_files: tuple[str, ...]   # marker files justifying detection
    prefill: dict[str, Any] = field(default_factory=dict)  # non-auth hints (region, state, version, stack)
    parent_unit_path: str | None = None  # e.g. CDK app dir or Terragrunt stack file


@dataclass(frozen=True)
class BoundUnit:
    """Validated, operator-approved deployment unit binding."""

    target_id: str | None
    identity: UnitIdentity
    branch: str
    revision: str
    plan_role_arn: str
    apply_role_arn: str | None
    runner: Literal["central", "existing"]
    engine_config: dict[str, Any]     # engine-specific validated fields (see Section 5.4)


@dataclass(frozen=True)
class RevisionSpec:
    """Input to adapter.preview()."""

    commit_sha: str                   # commit or merged git tree SHA
    mode: Literal["update", "restore"]
    target_addresses: tuple[str, ...] = ()   # non-empty only when targeted=True and supported
    baseline_commit_sha: str | None = None   # for PR preview (base vs head)
    correlation_id: str = ""
    allow_import_blocks: bool = False


@dataclass(frozen=True)
class ReviewedArtifact:
    """Opaque engine artifact binding human review to apply_reviewed()."""

    engine: EngineKind
    artifact_kind: Literal[
        "tfplan_binary",
        "tg_unit_tfplan_binary",
        "cfn_changeset_arn",
        "pulumi_update_plan_json",
    ]
    unit: UnitIdentity
    state: StateSnapshot
    changeset_signature: str          # unredacted ChangeSet.signature()
    artifact_digest: str              # sha256 of local artifact bytes OR canonical remote descriptor
    local_path: Path | None = None    # uploaded to central private S3 for TF/OT/TG/Pulumi
    remote_ref: str | None = None     # e.g. CloudFormation ChangeSet ARN
    expires_at: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class PreviewResult:
    changeset: ChangeSet
    artifact: ReviewedArtifact | None = None
    baseline_changeset: ChangeSet | None = None  # populated when RevisionSpec.baseline_commit_sha is set


@dataclass(frozen=True)
class ApplyResult:
    succeeded: bool
    post_state: StateSnapshot
    applied_addresses: tuple[str, ...]
    engine_run_ref: str | None = None            # e.g. CFN StackEvent/ChangeSet ID, Pulumi update ID
    warnings: tuple[str, ...] = ()


@dataclass(frozen=True)
class UnregisteredConsumer:
    engine: EngineKind
    path: str
    reason: str
    shared_paths: tuple[str, ...]


@dataclass(frozen=True)
class OpaqueDependency:
    unit_path: str
    file_path: str
    reason: str


@dataclass(frozen=True)
class ConsumerResolution:
    """Blast-radius result across base and head revisions."""

    affected_registered: tuple[BoundUnit, ...]
    affected_unregistered: tuple[UnregisteredConsumer, ...]
    opaque_dependencies: tuple[OpaqueDependency, ...]
    shared_path_consumers: dict[str, tuple[str, ...]]  # changed shared file -> affected unit keys
    trust_boundary_violations: tuple[str, ...]
    scoped_paths: frozenset[str]                       # repo dirs allowed to be touched/scanned


@dataclass(frozen=True)
class StaticCheckResult:
    errors: tuple[str, ...]
    warnings: tuple[str, ...]
    changed_paths: tuple[str, ...]


@dataclass(frozen=True)
class AdapterCapabilities:
    drift_scan: bool
    update_iac: bool
    restore_aws: bool
    targeted_restore: bool
    attribute_adoption: bool
    requires_code_sandbox: bool       # True for CDK, Pulumi, SAM local build
    supports_existing_runner: bool    # True only for legacy Terraform


@dataclass
class ExecutionContext:
    """Runner workspace enforcing strict separation between zero-cred prep and STS execution."""

    repo_dir: Path                    # checked-out candidate repo
    work_dir: Path                    # ephemeral $RUNNER_TEMP workspace
    out_dir: Path                     # redacted outputs directory
    aws_credentials_active: bool      # False during prepare/synth; True only during drift/preview/apply/verify
    timeout_seconds: int = 900
    approved_module_namespaces: frozenset[str] | None = None
    secret_env_refs: dict[str, str] = field(default_factory=dict)  # runner-only SSM/Secrets Manager refs


class EngineAdapter(Protocol):
    engine: EngineKind

    # --- Static / Offline (Backend API + CI Prepare; ZERO AWS credentials) ---
    def capabilities(self) -> AdapterCapabilities: ...
    def detect(self, repo_tree: RepoTree) -> list[DetectedUnit]: ...
    def validate_binding(self, raw_binding: dict[str, Any]) -> BoundUnit: ...
    def compatibility(self, unit: BoundUnit | DetectedUnit, repo_tree: RepoTree) -> CompatibilityReport: ...
    def static_security_check(
        self,
        unit: BoundUnit,
        repo_dir: Path,
        base_rev: str,
        head_rev: str,
        changed_paths: list[str],
        *,
        mode: Literal["bot", "human"],
        protect_adoption: bool,
    ) -> StaticCheckResult: ...
    def consumers(
        self,
        repo_tree: RepoTree,
        base_rev: str,
        head_rev: str,
        changed_paths: list[str],
        registered_units: list[BoundUnit],
    ) -> ConsumerResolution: ...
    def session_policy(
        self,
        unit: BoundUnit,
        phase: Literal["verify", "drift", "preview", "apply"],
        *,
        state_resource_types: set[str] | None = None,
    ) -> dict[str, Any]: ...
    def prepare(self, unit: BoundUnit, revision: RevisionSpec, ctx: ExecutionContext) -> dict[str, Any]: ...

    # --- Credentialed CI Execution (Least-Privilege STS; NEVER called from Backend/Agents) ---
    def verify_onboarding(self, unit: BoundUnit, ctx: ExecutionContext) -> StateSnapshot: ...
    def drift(self, unit: BoundUnit, ctx: ExecutionContext) -> ChangeSet: ...
    def preview(self, unit: BoundUnit, revision: RevisionSpec, ctx: ExecutionContext) -> PreviewResult: ...
    def apply_reviewed(self, unit: BoundUnit, artifact: ReviewedArtifact, ctx: ExecutionContext) -> ApplyResult: ...
    def verify(
        self,
        unit: BoundUnit,
        expected_addresses: tuple[str, ...],
        pre_state: StateSnapshot,
        ctx: ExecutionContext,
    ) -> ChangeSet: ...
```

### 2.2 Two-Phase Execution Boundary

Every workflow strictly splits untrusted repository inspection/synthesis (`ctx.aws_credentials_active == False`) from AWS API execution (`ctx.aws_credentials_active == True`):

| Lifecycle Step | Creds Active? | Adapter Methods Called | Artifacts Produced |
|---|---|---|---|
| **Onboarding Discover** (Backend) | No | `detect()`, `compatibility()` | `DetectedUnit[]`, `CompatibilityReport` |
| **Onboarding Verify** (CI `ballast-verify.yml`) | Stage 1: No → Stage 2: `plan_role_arn` | `validate_binding()`, `session_policy()`, `prepare()` → `verify_onboarding()` | `verification.json` (`StateSnapshot`) |
| **Drift Scan** (CI `ballast-drift.yml`) | Stage 1: No → Stage 2: `plan_role_arn` | `prepare()` → `drift()` → `redact_changeset()` | `changeset.redacted.json`, `drift.json`, `meta.json` |
| **Update IaC PR Gate** (CI `ballast-pr-check.yml`) | Stage 1: No → Stage 2: Central S3/DDB → Stage 3: per-consumer `plan_role_arn` | `consumers()`, `static_security_check()`, `prepare()` → `preview(base + head)` → `gate.evaluate()` | `policy.json`, `changeset.redacted.json`, `summary.md` |
| **Restore Plan** (CI `ballast-restore.yml` job 1) | Stage 1: No → Stage 2: `plan_role_arn` | `prepare()` → `preview(mode="restore")` → `gate.evaluate(mode="restore")` | `ReviewedArtifact` in private S3 (or CFN ARN), `policy.json` |
| **Restore Apply** (CI `ballast-restore.yml` job 2, behind human env gate) | `apply_role_arn` | `apply_reviewed(unit, artifact)` | `ApplyResult` |
| **Restore Verify** (CI `ballast-restore.yml` job 3) | `plan_role_arn` | `verify(unit, allowed_addresses, pre_state)` | Clean verification verdict |

---

## 3. Per-Engine Concrete Design

### 3.1 Summary Matrix

| Dimension | Terraform | OpenTofu | Terragrunt | CloudFormation / SAM / CDK | Pulumi |
|---|---|---|---|---|---|
| **Unit Identity** | Root dir + TF workspace | Root dir + OT workspace | Leaf `terragrunt.hcl` unit | CFN Stack (name + account + region) | Project dir + Pulumi stack |
| **Drift Source** | `terraform plan -lock=false` (`resource_drift` + `resource_changes`) | `tofu plan -lock=false` (same JSON schema) | `terragrunt run -- plan -lock=false` (per unit) | `DetectStackDrift` + `DescribeStackResourceDrifts` (+ template diff) | `pulumi refresh --preview-only --json` (zero user code!) |
| **Desired Preview** | `plan -out` + `show -json` | `tofu plan -out` + `show -json` | `terragrunt run --out-dir --json-out-dir -- plan` | `CreateChangeSet(DeploymentMode=REVERT_DRIFT)` + `DescribeChangeSet(IncludePropertyValues=True)` | `pulumi preview --refresh --save-plan --json` |
| **Restore AWS** | `terraform apply restore.tfplan` | `tofu apply restore.tfplan` | `terragrunt run -- apply restore.tfplan` (per unit) | `ExecuteChangeSet` on reviewed `REVERT_DRIFT` ChangeSet (whole stack) | Opt-in tag-only updates on existing EC2 instances/security groups |
| **Targeted Restore** | Yes (`-target=<addr>`) | Yes (`-target=<addr>`) | Yes (`-target=<addr>` inside unit) | **No** (whole-stack change set only) | Yes (`--target=<urn>`) |
| **User Code Executed?** | No (declarative HCL) | No (declarative HCL) | No (hooks/`run_cmd` blocked) | Raw CFN: No · SAM: No (v1) · **CDK: Yes (synth)** | Drift/Verify: **No** · Preview/Up: **Yes** |
| **State Fencing (`StateSnapshot`)** | `lineage` + integer `serial` | `lineage` + integer `serial` | Per-unit TF/OT `lineage` + `serial` + rendered HCL hash | `StackId` GUID + `LastUpdatedTime` + deployed template/params SHA-256 | Backend stack URI + checkpoint version/timestamp + state metadata SHA-256 |

---

### 3.2 Terraform

**Official documentation:**
- JSON Output Format: <https://developer.hashicorp.com/terraform/internals/json-format>
- `terraform plan` (`-out`, `-refresh-only`, `-detailed-exitcode`, `-target`): <https://developer.hashicorp.com/terraform/cli/commands/plan>
- `terraform apply` (saved plan): <https://developer.hashicorp.com/terraform/cli/commands/apply>
- `import`, `moved`, `removed` blocks: <https://developer.hashicorp.com/terraform/language/import>, <https://developer.hashicorp.com/terraform/language/modules/develop/refactoring>, <https://developer.hashicorp.com/terraform/language/resources/syntax#removing-resources>

| Aspect | Concrete Design |
|---|---|
| **Drift detection** | Runs `terraform plan -detailed-exitcode -input=false -lock=false -no-color -out=.ballast-drift.tfplan` + `terraform show -json` inside a read-only container. Using standard `plan` (rather than `-refresh-only`) yields **both** `resource_drift` (prior state vs live AWS) and `resource_changes` (live AWS vs desired HCL, populating `DriftEntry.restore_actions` and `restore_reason`) in a single read-only pass, guarded by `state pull` lineage/serial invariance before and after. Optional diagnostic `-refresh-only` can be run if HCL itself has unapplied Git commits to separate out-of-band AWS drift from pending Git changes. |
| **Restore AWS** | `preview(mode="restore")` writes `restore.tfplan` (with regex-validated `-target=<addr>` when `targeted=True`), normalizes `show -json` to `ChangeSet`, gates in `mode="restore"`, and stores binary `restore.tfplan` in central private SSE-encrypted S3 with SHA-256 `artifact_digest` and unredacted `changeset_signature`. After human approval, `apply_reviewed()` verifies SHA-256, checks `lineage` + `serial`, runs a fresh `plan -out=fresh.tfplan`, verifies `ChangeSet.signature(restore) == ChangeSet.signature(fresh)`, and runs `terraform apply -input=false -lock-timeout=300s restore.tfplan`. `verify()` runs a fresh full `plan` under `plan_role_arn` confirming lineage continuity and 0 drift/changes on `allowed_addresses`. |
| **Update IaC** | Patcher edits HCL in offline Docker sandbox (`network_mode="none"`, no credentials), opens `ballast/drift-fix-*` PR, writes immutable S3 approval + DynamoDB claim. `pr-prepare` merges `head` onto `base`, runs `consumers()` + `static_security_check()`, projects vetted HCL. `pr-gate` runs `plan` on both `base` and `head` against identical `lineage:serial` and gates `ChangeSet`s in `mode="update"`. |
| **Reviewed artifact binds to apply & limits** | Binary `.tfplan` embeds exact HCL config, variables, provider versions, prior state lineage/serial, and planned actions. `terraform apply restore.tfplan` refuses if state serial changed; Ballast's pre-apply `fresh.tfplan` signature check additionally catches out-of-band AWS changes made between review and apply. **Limits:** (1) `after_unknown` values resolve only during apply; (2) a brief TOCTOU window (seconds) remains between the `fresh.tfplan` check and the provider API mutation; (3) `.tfplan` contains sensitive values in plaintext and must remain in central private S3 with short retention; (4) `-target` yields `complete=False`, potentially leaving dependent resources out of sync until the next full plan. |
| **Least-privilege credentials** | `plan_role_arn`: STS inline session policy locks `s3:GetObject` exclusively to `effective_state_key` (with explicit `Deny` `NotResource` for all other S3 objects) + Phase 2 dynamic read-only service permissions derived from resource types in state + allow-listed `terraform_remote_state` keys + KMS `Decrypt` for state bucket KMS key + optional allow-listed `sts:AssumeRole` for multi-account orgs. `apply_role_arn`: used only in `apply` job after human approval, scoped to target account, state write/lock (`s3:PutObject`/`DeleteObject` for lockfile or DynamoDB lock table), and resource write actions. Phase 2 `TF_VAR_*` secrets resolved from allow-listed SSM/Secrets Manager refs into container env only. |
| **Code-execution containment** | `copy_config()` projects only vetted `.tf`, `.tftpl`, Phase 2 static repo-internal `file()`/`templatefile()` assets, `.tfvars`, and `.terraform.lock.hcl`. Two-stage init: remote modules run `init -backend=false` with `pass_aws_creds=False`, followed by full AST scan of `.terraform/modules/` and `.terraform.lock.hcl` before attaching STS creds. Docker flags: `--rm --cap-drop=ALL --security-opt=no-new-privileges --read-only --tmpfs /tmp --user uid:gid`, `AWS_EC2_METADATA_DISABLED=true`, explicit subprocess timeout (Phase 0A). |
| **Fails closed on** | `local-exec`/`remote-exec` provisioners; `data "external"`; non-allow-listed providers or unpinned/unapproved modules; `override.tf` / `.tf.json` overrides; newly added `ignore_changes` in bot PRs; symlinks/submodules/executable bits; backend or provider `assume_role` tampering; `errored=True` or non-targeted `complete=False`; state lineage/serial mutation during plan; fresh-plan signature mismatch at apply; unapproved `forget` (`removed`) or `importing_unknown=True`. |

---

### 3.3 OpenTofu

**Official documentation:**
- JSON Output Format: <https://opentofu.org/docs/internals/json-format/>
- State and Plan Encryption: <https://opentofu.org/docs/language/state/encryption/>
- Docker Installation (`ghcr.io/opentofu/opentofu:minimal`): <https://opentofu.org/docs/intro/install/docker/>
- Registry & Migration (`registry.opentofu.org`): <https://opentofu.org/docs/intro/migration/>

OpenTofu shares the `HclPlanAdapter` base class with Terraform (`tofu show -json` retains `format_version` and the `terraform_version` JSON key for ecosystem compatibility). The concrete deltas are:

| Aspect | OpenTofu-Specific Design Delta |
|---|---|
| **Container & binary** | Runs `tofu` inside a digest-pinned minimal image built from `ghcr.io/opentofu/opentofu:<version>-minimal` (note: OpenTofu 1.10+ deprecates using the non-minimal image directly as a production base). Minimum supported version: `>= 1.7.0`. |
| **Registry & lockfile validation** | `_validate_lockfile()` and `_is_allowed_provider_source()` accept both `registry.opentofu.org/hashicorp/<name>` and `registry.terraform.io/hashicorp/<name>` (plus Phase 2 allow-listed provider namespaces when pinned in `.terraform.lock.hcl`). |
| **Client-side state & plan encryption** | OpenTofu 1.7+ supports `terraform { encryption { ... } }`. **Supported key providers:** `aws_kms` (session policy adds `kms:Decrypt` for plan/drift and `kms:Encrypt` + `kms:GenerateDataKey` for apply on the pinned KMS key ARN) and `pbkdf2` (passphrase supplied exclusively via allow-listed runner-only Secrets Manager / SSM secret `TF_ENCRYPTION`). **`external` key provider executes an arbitrary binary and MUST fail closed** at onboarding and static check. Encrypted `.tfplan` files stored in central S3 improve at-rest protection; `tofu show -json` outputs decrypted JSON inside the runner, which passes through `redact_changeset()`. |
| **Early variable evaluation & `ephemeral` blocks** | OpenTofu 1.8+/1.9+ allows variables/locals inside `backend`, `module.source`, `encryption`, and `provider` `for_each`. The static AST checker resolves constant/variable expressions where statically provable; any unresolvable dynamic `module.source` or `backend` expression **fails closed** (`OT_STATIC_TRUST_BOUNDARY`). Ephemeral resources (`mode == "ephemeral"`) are excluded from managed `ChangeSet.resource_changes` while still statically scanned for disallowed providers/provisioners. |
| **Drift, Restore, Update IaC, Binding, Containment** | Identical lifecycle, reviewed-artifact binding, container hardening, and fail-closed guarantees as Terraform (§3.2). |

---

### 3.4 Terragrunt

**Current code:** `terragrunt.py` requires upstream dependencies to resolve to approved `dependency_state_keys`. Dependency output reads with a separately bound state-reader role are unsupported and fail closed. Restore refuses mock outputs; unsafe hooks/commands and unresolved inputs fail checks. The design below applies only within these limits.

**Official documentation:**
- Units & Stacks: <https://terragrunt.gruntwork.io/docs/features/units/>, <https://terragrunt.gruntwork.io/docs/features/stacks/>
- CLI Reference & Redesign (`run --all`, `dag graph`, `list`, `--out-dir`, `--json-out-dir`, `TG_*`): <https://terragrunt.gruntwork.io/docs/reference/cli/>, <https://terragrunt.gruntwork.io/docs/migrate/cli-redesign/>
- HCL Reference (`include`, `dependency`, `remote_state`, `generate`, `run_cmd`): <https://terragrunt.gruntwork.io/docs/reference/hcl/>

| Aspect | Concrete Design |
|---|---|
| **Unit model & CLI** | Onboarded unit = **one Terragrunt unit** (leaf directory with `terragrunt.hcl` mapping 1:1 to one Terraform/OpenTofu state file). Explicit stacks (`terragrunt.stack.hcl`) are expanded during zero-cred prepare via `terragrunt stack generate` into concrete units. Uses redesigned CLI (`terragrunt run --non-interactive -- ...`, `terragrunt dag graph`, `terragrunt list`, `TG_TF_PATH` selecting pinned `tofu` or `terraform` inside one hardened container). |
| **Two-stage static & rendered validation** | Because `backend`, `provider`, and `inputs` are assembled via `include`, `read_terragrunt_config()`, `generate`, and `remote_state`: **(1) Pre-render AST scan (zero creds)** parses `terragrunt.hcl` + all transitive parent/included `.hcl` files + local `terraform.source` and **hard-blocks** `run_cmd(...)`, `before_hook`, `after_hook`, `error_hook`, `sops_decrypt_file`, arbitrary `extra_arguments`, and unpinned remote `terraform.source`. **(2) Zero-cred materialization** runs `terragrunt hcl render --json` and `terragrunt run -- init -backend=false` with `pass_aws_creds=False`, then runs the exact Terraform/OpenTofu AST validator (`_inspect_tf_doc` + `_validate_lockfile`) on the materialized `.terragrunt-cache/` directory and generated `.tf` files before attaching STS creds. |
| **Drift detection** | Per-unit read-only run: `terragrunt run --non-interactive --working-dir <unit> --out-dir <out> --json-out-dir <json_out> -- plan -detailed-exitcode -input=false -lock=false -no-color`. Normalizes unit JSON plan identically to Terraform/OpenTofu, asserting `state pull` lineage/serial invariance before and after. |
| **Restore AWS** | **Always per-unit** (never `run --all apply` under one approval, since Terragrunt units often span distinct accounts/roles/states). `preview(mode="restore")` saves binary `.tfplan` via `--out-dir` + hashes rendered inputs (`terragrunt.rendered.json`), gates `ChangeSet`, uploads `.tfplan` to central S3. `apply_reviewed()` re-materializes, verifies rendered config hash + state lineage/serial + fresh-plan `ChangeSet.signature()`, and runs `terragrunt run -- apply -input=false -lock-timeout=300s <saved.tfplan>`. When drift spans coupled units, Ballast uses `terragrunt dag graph` to suggest topological restore order, each with its own approval and saved plan. |
| **Update IaC** | Patcher edits unit `terragrunt.hcl` inputs or shared `_envcommon/*.hcl` / local TF modules. `consumers()` resolves all units impacted by changed `include`, `read_terragrunt_config`, `dependency`, or `terraform.source` paths (cross-checked via zero-cred `terragrunt dag graph` / `terragrunt list`). `ballast-pr-check.yml` fans out a per-unit matrix (or `run --all --filter <units> --out-dir ... --json-out-dir ...` within same account/role) and gates every affected unit individually (Phase 4). |
| **Reviewed artifact binds to apply & limits** | Binary `.tfplan` + SHA-256 of rendered `terragrunt.rendered.json` & generated `.tf` files. **Limits:** Same as Terraform/OpenTofu, PLUS upstream `dependency` outputs: if an upstream unit's state outputs change between review and apply, the pre-apply fresh-plan signature check detects the input diff and blocks apply. If a `dependency` has no real state and falls back to `mock_outputs`, restore **fails closed** (`TG_MOCK_OUTPUTS_IN_RESTORE`). |
| **Least-privilege credentials** | Per-unit `plan_role_arn` / `apply_role_arn`. Inline STS session policy allows `s3:GetObject` on the unit's own state key **plus explicitly allow-listed upstream `dependency_state_keys[]`** recorded in the verified binding, with `Deny NotResource` for all other S3 objects. Terragrunt's `iam_role` HCL attribute is disabled/stripped (`--no-iam-assume-role`) unless it matches the approved target role ARN. |
| **Code-execution containment** | Hard-reject `run_cmd`, lifecycle hooks (`before_hook`/`after_hook`/`error_hook`), `get_env()` outside allow-list, and `download_dir` escaping workspace. Container hardened identically to Terraform (`--read-only`, `--cap-drop=ALL`, `--security-opt=no-new-privileges`, `AWS_EC2_METADATA_DISABLED=true`, timeout). |
| **Fails closed on** | Any `run_cmd`/hook; unpinned remote `terraform.source`; unresolvable dynamic `find_in_parent_folders`/`read_terragrunt_config`; `iam_role` mismatch; unlisted upstream `dependency` state key; `mock_outputs` active during restore; unregistered consumer unit impacted by shared include/module; all Terraform/OpenTofu fail-closed triggers on materialized HCL. |

---

### 3.5 CloudFormation, AWS SAM, and AWS CDK

**Current code:** drift and whole-stack restore use reviewed drift-aware change sets; every drifted resource must be selected, and incomplete/unsupported evidence fails closed. Backend `orchestrator.decide_update_terraform` rejects Update IaC until stack-bound approvals are supported, even though the adapter advertises preview capability. The Update IaC row below is a future design, not an available product path. SAM/CDK prepare templates for the CloudFormation path.

**Official documentation:**
- Drift Detection (`DetectStackDrift`, `DescribeStackResourceDrifts`): <https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/using-cfn-stack-drift.html>, <https://docs.aws.amazon.com/AWSCloudFormation/latest/APIReference/API_DetectStackDrift.html>, <https://docs.aws.amazon.com/AWSCloudFormation/latest/APIReference/API_DescribeStackResourceDrifts.html>
- Change Sets & `ResourceChange` (`IncludePropertyValues`, `BeforeContext`, `AfterContext`, `PreviousDeploymentContext`, `ResourceDriftIgnoredProperties`): <https://docs.aws.amazon.com/AWSCloudFormation/latest/APIReference/API_CreateChangeSet.html>, <https://docs.aws.amazon.com/AWSCloudFormation/latest/APIReference/API_DescribeChangeSet.html>, <https://docs.aws.amazon.com/AWSCloudFormation/latest/APIReference/API_ResourceChange.html>
- **Drift-Aware Change Sets (`DeploymentMode: REVERT_DRIFT`)**: <https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/using-cfn-updating-stacks-drift-aware-change-sets.html>
- AWS SAM (`AWS::Serverless-2016-10-31`, `samconfig.toml`): <https://docs.aws.amazon.com/serverless-application-model/latest/developerguide/sam-specification.html>, <https://docs.aws.amazon.com/serverless-application-model/latest/developerguide/serverless-sam-cli-config.html>
- AWS CDK v2 (`cdk synth --no-lookups`, `cdk.context.json`, Cloud Assembly `manifest.json`): <https://docs.aws.amazon.com/cdk/v2/guide/context.html>, <https://docs.aws.amazon.com/cdk/v2/guide/cli.html>, <https://docs.aws.amazon.com/cdk/v2/guide/apps.html>

CloudFormation is the shared execution substrate for three adapters (`cloudformation`, `sam`, `cdk`): raw CFN parses static YAML/JSON; SAM adds `samconfig.toml` + `AWS::Serverless-2016-10-31` handling; CDK adds sandboxed zero-credential synthesis into a Cloud Assembly (`cdk.out/manifest.json` + `<Stack>.template.json`).

| Aspect | Concrete Design |
|---|---|
| **Drift detection** | 1. Assert stack status is stable (`CREATE_COMPLETE`, `UPDATE_COMPLETE`, `UPDATE_ROLLBACK_COMPLETE`, `IMPORT_COMPLETE`) via `DescribeStacks`. Capture `StateSnapshot(lineage=StackId, serial=LastUpdatedTime or CreationTime, state_digest=sha256(GetTemplate(Original) + resolved Parameters))`.<br/>2. Run `DetectStackDrift(StackName=...)`, poll `DescribeStackDriftDetectionStatus` until `DETECTION_COMPLETE` (with timeout).<br/>3. Paginate `DescribeStackResourceDrifts` and cross-check against `ListStackResources`: map `MODIFIED` (`PropertyDifferences[]` JSON Pointers normalized to `path_segments`) and `DELETED` to `DriftEntry`. Any stack resource absent or marked `NOT_CHECKED`/`UNKNOWN`/`UNSUPPORTED` is emitted as `DriftEntry(kind="not_checked")` **and** added to `completeness.unchecked_resources` (never silently treated as `IN_SYNC`).<br/>4. Compare the Git commit's template (synthesized if CDK) against `GetTemplate(Original)`: if they differ, record `engine_metadata.git_template_diverged=True` so operators distinguish live AWS drift from unapplied Git commits. |
| **Restore AWS (via Drift-Aware Change Sets)** | Uses AWS CloudFormation **drift-aware change sets (`DeploymentMode="REVERT_DRIFT"`)**, which perform a three-way comparison (actual live AWS state vs previous deployment state vs desired template state) and provide rollback to actual pre-deployment state on failure:<br/>1. `preview(mode="restore")` calls `CreateChangeSet(StackName=..., ChangeSetName=f"ballast-restore-{corr_id}", ChangeSetType="UPDATE", DeploymentMode="REVERT_DRIFT", TemplateBody/TemplateURL=<git_template> or UsePreviousTemplate=True when Git matches deployed, Parameters=..., Capabilities=...)`, then polls `DescribeChangeSet(IncludePropertyValues=True)` (paginated).<br/>2. Normalizes `Changes[]` (`BeforeContext`, `AfterContext`, `Details[]`, `Replacement`, `ResourceDriftIgnoredProperties`) into `ChangeSet(mode="restore_plan")`.<br/>3. **Strict guardrails**: (a) CFN has no per-resource `-target`; `gate.py`'s `SCOPE` check fails closed if any out-of-scope drifted resource is in the change set (operator must approve the full stack's drifted set or use Update IaC / Manual Handoff). (b) Any non-empty `ResourceDriftIgnoredProperties` on an allowed resource or `CreateChangeSet` returning "no changes" despite live drift (types falling back to template-only diff) **fails closed** and routes to Manual Handoff. (c) `Replacement="True"` or `"Conditional"` or `Action="Dynamic"` **fails closed** in restore mode.<br/>4. Retains the `CREATE_COMPLETE` change set in AWS and stores `ReviewedArtifact(artifact_kind="cfn_changeset_arn", remote_ref=ChangeSetArn, changeset_signature=..., expires_at=...)`.<br/>5. After human approval, `apply_reviewed()` (under `apply_role_arn`) verifies `StackId` + `LastUpdatedTime` unchanged, re-calls `DescribeChangeSet(IncludePropertyValues=True)` confirming `ExecutionStatus=="AVAILABLE"` and identical `ChangeSet.signature()`, runs a **fresh `DetectStackDrift`** verifying `drift_hash == expected_drift_hash`, then calls `ExecuteChangeSet(ClientRequestToken=corr_id)` and polls until `UPDATE_COMPLETE`.<br/>6. `verify()` runs fresh `DetectStackDrift` under `plan_role_arn` confirming all `allowed_addresses` are `IN_SYNC`.<br/>7. A cleanup sweeper deletes unexecuted `ballast-restore-*` change sets on expiry/cancellation. |
| **Update IaC (CFN / SAM / CDK)** | Patcher edits CFN/SAM template or CDK source offline (CDK Patcher runs `cdk synth --no-lookups` offline). `pr-prepare` runs static checks (blocks custom macros, `Custom::*` edits, lockfile/script tampering, `DeletionPolicy: Retain` removal on protected types); for CDK, synthesizes `base` and `head` templates in `--network=none` zero-cred container. `pr-gate` creates ephemeral `UPDATE` change sets (with `DeploymentMode="REVERT_DRIFT"` where supported, paired with `DetectStackDrift`), calls `DescribeChangeSet(IncludePropertyValues=True)`, **immediately deletes both preview change sets in `finally:`**, and runs `gate.evaluate(mode="update", baseline=base_cs, candidate=head_cs)`. Unmanaged adoption uses a dedicated `ChangeSetType="IMPORT"` change set (CFN forbids mixing imports with other mutations, enforced by `IMPORT_SAFETY`). |
| **Reviewed artifact binds to apply & limits** | `ChangeSetArn` is an AWS-side immutable plan pinned to exact template, parameters, and `DeploymentMode`, verified by re-describing its `ChangeSet.signature()` plus pre-apply `StackId`/`LastUpdatedTime` and fresh `DetectStackDrift` `drift_hash`. **Limits:** (1) `Evaluation="Dynamic"` / `Replacement="Conditional"` properties cannot be resolved pre-execution → **fail closed** unless explicitly approved; (2) write-only and `NoEcho` properties are omitted/masked by AWS and skipped by `REVERT_DRIFT`; (3) CFN does not automatically invalidate a change set on out-of-band AWS edits after creation (mitigated down to a few-second TOCTOU window by Ballast's pre-apply `DetectStackDrift` check); (4) whole-stack restore only (no `-target`); (5) nested stacks (`AWS::CloudFormation::Stack`) are not automatically drift-checked or reverted from parent stacks; (6) SAM/CDK asset uploads (`CodeUri`/Docker assets) mutate S3/ECR and are disallowed in read-only preview (property-only diffs preserving existing asset hashes work without uploads). |
| **Least-privilege credentials** | `plan_role_arn`: `cloudformation:DetectStackDrift`, `DescribeStackDriftDetectionStatus`, `DescribeStackResourceDrifts`, `DescribeStacks`, `ListStackResources`, `GetTemplate`, `CreateChangeSet`, `DescribeChangeSet`, `DeleteChangeSet` scoped strictly to `arn:aws:cloudformation:<region>:<account>:stack/<stack_name>/*` (plus `arn:aws:cloudformation:<region>:aws:transform/Serverless-2016-10-31` for SAM) + read-only service Describe/Get/List permissions for stack resource types + **explicit `Deny` on `ExecuteChangeSet`, `UpdateStack`, `DeleteStack`, `CreateStack`, `RollbackStack`, `SetStackPolicy`, and `iam:PassRole`**. `apply_role_arn`: `ExecuteChangeSet`, `DescribeChangeSet`, `DescribeStacks`, `DescribeStackEvents`, `DetectStackDrift*` scoped to stack ARN + mutation permissions (or `iam:PassRole` strictly to the pinned `stack_role_arn`). |
| **Code-execution containment** | **Raw CFN:** pure `yaml.safe_load` (with explicit safe CFN intrinsic tag constructors only) / `json.loads` — zero code execution. **SAM (v1):** direct template submission without running build hooks. **CDK (untrusted user code):** **AWS credentials are NEVER mounted into the synth container.** Two-stage hardened Docker execution: Stage 1 (dependency install from committed lockfile only: `npm ci --ignore-scripts` / `uv sync --frozen`, zero AWS/GitHub creds, allow-listed registry proxy or pre-baked org image) → Stage 2 (`cdk synth --no-lookups --output /out/cdk.out` with **`--network=none`**, `--read-only`, `--cap-drop=ALL`, `--security-opt=no-new-privileges`, `AWS_EC2_METADATA_DISABLED=true`, CPU/mem/PID limits, 180s timeout). Trusted host Python parses `cdk.out/manifest.json` + `<Stack>.template.json` as plain JSON and checks static security rules before assuming `plan_role_arn`. |
| **Fails closed on** | Stack in non-stable status; `DetectStackDrift` failure; uncached CDK lookup under `--no-lookups`; missing/modified CDK lockfile or `postinstall` script requirement; CDK asset hash change requiring S3/ECR publish in read-only mode; custom CloudFormation macros (`Transform` outside `AWS::Serverless-2016-10-31` / `AWS::LanguageExtensions`) or `Custom::*` changes; nested stack restore; `Replacement="Conditional"` or `Action="Dynamic"` in restore; `ResourceDriftIgnoredProperties` or `NOT_CHECKED` on restore target; out-of-scope stack drift during restore; unapproved `Capabilities` escalation (e.g. newly requiring `CAPABILITY_NAMED_IAM`). |

---

### 3.6 Pulumi

**Current code:** only S3 backends are supported. Restore defaults off; `BALLAST_ENABLE_PULUMI_RESTORE=true` enables only tag updates on existing EC2 instances and security groups (`pulumi.py`, `_pulumi_changes.py`). General restore, the proposed two-step Pulumi apply below, and Pulumi Cloud are not implemented. Read-only drift and guarded PR previews are available. The broader restore/backend rows below are retained proposals.

**Official documentation:**
- `pulumi preview`: <https://www.pulumi.com/docs/iac/cli/commands/pulumi_preview/>
- `pulumi refresh` (`--preview-only`, `--expect-no-changes`, `--run-program`): <https://www.pulumi.com/docs/iac/cli/commands/pulumi_refresh/>
- `pulumi up`: <https://www.pulumi.com/docs/iac/cli/commands/pulumi_up/>
- Update Plans (`--save-plan`, `--plan`): <https://www.pulumi.com/docs/iac/concepts/update-plans/>
- State & Backends (S3 DIY, Pulumi Cloud): <https://www.pulumi.com/docs/iac/concepts/state-and-backends/>
- Secrets Providers (`awskms://`, passphrase, Pulumi Cloud): <https://www.pulumi.com/docs/iac/concepts/secrets/>

| Aspect | Concrete Design |
|---|---|
| **Drift detection (ZERO user code!)** | Runs `pulumi refresh --preview-only --json --non-interactive --stack <stack>` (without `--run-program`). **Critical security property:** standard `pulumi refresh` queries the AWS provider plugin directly from stack checkpoint state and **does NOT execute user code** (`index.ts`/`__main__.py`). State checkpoint metadata (`pulumi stack export --show-secrets=false` hashed in-memory; never leaves runner) is captured before and after to verify zero state mutation (`StateSnapshot`: `lineage=backend_url#org/project/stack`, `serial=checkpoint_version`, `state_digest=sha256(urns + metadata)`). Maps JSON `steps[]` (`op`, `urn`, `type`, `id`, `oldState`, `newState`, `detailedDiff`) to `DriftEntry` (`update` → `modified`, `delete` → `deleted`). |
| **Restore AWS (Update Plans + Guarded 2-Step Apply)** | Because Pulumi forbids passing `--refresh` together with `pulumi up --plan=<file>`, and unrefreshed persisted state still matches code (causing `up --plan` alone to disagree with a refreshed plan), Restore AWS uses a **strictly guarded two-step apply**:<br/>1. `preview(mode="restore")` runs `pulumi preview --refresh --save-plan=restore.plan.json --json --non-interactive` (plus validated `--target <urn>` when `targeted=True`). Parses JSON `steps[]` (`detailedDiff`, `diffReasons`, `replaceReasons`, `oldState`, `newState`) into `ChangeSet(mode="restore_plan")`, gates in `mode="restore"`, and stores `restore.plan.json` in central private SSE-encrypted S3 with SHA-256 `artifact_digest` and unredacted `changeset_signature`.<br/>2. After human approval, `apply_reviewed()` (under `apply_role_arn`): (a) verifies `restore.plan.json` SHA-256 and pre-apply `StateSnapshot`; (b) re-runs `pulumi preview --refresh --json` and asserts `ChangeSet.signature()` == reviewed `changeset_signature`; (c) exports an encrypted pre-apply state checkpoint backup to central private S3; (d) runs `pulumi refresh --yes --non-interactive` (scoped with `--target <urn>` if targeted) and asserts refreshed resource states match the reviewed `before` snapshot; (e) immediately runs `pulumi up --plan=restore.plan.json --yes --non-interactive` (matching `--target <urn>` if targeted), constraining AWS mutations strictly to the saved plan.<br/>3. `verify()` runs zero-user-code `pulumi refresh --preview-only --expect-no-changes --json` under `plan_role_arn` confirming zero remaining drift on `allowed_addresses`. |
| **Update IaC** | Patcher edits Pulumi source / `Pulumi.<stack>.yaml` in offline sandbox. `pr-prepare` runs `consumers()` + static checks (blocking `Pulumi.yaml` backend/runtime tampering, lockfile changes, newly added `ignoreChanges`/`retainOnDelete`, and direct SDK/network calls in bot PR diffs). `pr-gate` runs `pulumi preview --refresh --json --non-interactive` on `base` and `head` against the same pre-preview state snapshot, verifies state did not mutate, and gates `ChangeSet`s in `mode="update"`. |
| **Reviewed artifact binds to apply & limits** | `restore.plan.json` (generated by `--save-plan` without `--show-secrets`) locks exact resource URNs, operations, and known inputs, enforced by `pulumi up --plan`. **Documented limits (official Pulumi Update Plans docs + CLI caveats):** (1) Inputs depending on other resources' unknown outputs are recorded as `unknown` at preview time; (2) resources instantiated inside `.apply()` callbacks whose parent output is unknown at preview time are **not recorded in the plan** (Ballast marks `completeness.complete=False` / fails closed if preview detects unexecuted dynamic resource paths or unknown outputs on restore targets); (3) `--plan` validates dynamically per execution batch rather than atomically up front, so a mid-run constraint mismatch can halt after earlier batches applied; (4) the pre-apply `pulumi refresh --yes` step updates stack state before `up --plan` executes (mitigated by the pre-apply checkpoint backup and immediate `ChangeSet.signature()` re-check); (5) pin vetted Pulumi CLI versions due to upstream `--plan` CLI regressions (e.g., `pulumi/pulumi#19219`). |
| **Least-privilege credentials** | **State backends:** Prefer **S3 DIY backend (`s3://bucket/prefix`) + AWS KMS secrets provider (`awskms://...`)** so all auth uses short-lived AWS STS OIDC with zero third-party tokens. `plan_role_arn` inline STS session policy locks `s3:GetObject`/`s3:ListBucket` strictly to the stack's S3 state prefix (`.pulumi/stacks/<project>/<stack>.json`) + `kms:Decrypt` on the pinned KMS key ARN + read-only AWS service permissions + explicit `Deny NotResource` on other S3 objects. **Pulumi Cloud backend** additionally requires a scoped read-only (plan) / write (apply) Pulumi Access Token fetched strictly on the central runner from AWS Secrets Manager (`pulumi_token_secret_ref`), never exposed to agents/backend. `apply_role_arn` adds state prefix `s3:PutObject`/`DeleteObject` (lock files) + `kms:Encrypt`/`GenerateDataKey` + resource write permissions. |
| **Code-execution containment** | **Drift & Verify:** ZERO user code runs (`refresh` without `--run-program`). **Preview & Up (user code executes):** Two-stage container isolation: Stage 1 (dependency install from locked `package-lock.json`/`uv.lock`/`go.sum`, `--ignore-scripts`, zero AWS/Pulumi creds, allow-listed registry proxy) → Stage 2 (hardened `--read-only` container, `--cap-drop=ALL`, `--security-opt=no-new-privileges`, `AWS_EC2_METADATA_DISABLED=true`, non-root UID, CPU/mem/PID/timeout limits, **egress proxy allowing ONLY target AWS regional APIs, KMS, and the configured state backend host** to block data exfiltration). During `preview`, STS credentials are strictly read-only (`plan_role_arn`), limiting blast radius even under untrusted PR code. During `apply_reviewed`, only human-approved default-branch commits ever receive `apply_role_arn`. |
| **Fails closed on** | Local filesystem backend (`file://`); passphrase secrets without runner-managed secret ref; missing/modified dependency lockfile in bot PR; `ignoreChanges` / `retainOnDelete` introduced in bot PR; `Pulumi.yaml` backend/runtime modification; `--run-program` required for refresh (unless explicitly opted in); dynamic `.apply()` resources or `unknown` outputs in restore plan; state checkpoint mutation during preview; pre-apply signature mismatch; non-zero exit code from `pulumi up --plan` (incl. exit 255) or `verify --expect-no-changes`. |

---

## 4. Shared-Code Blast Radius & Phase 4 Multi-Unit Gating

### 4.1 Shared-Code Dependency Resolution per Engine

| Engine | Shared Code Artifacts | Graph Resolution Strategy (`adapter.consumers()`) | Consumer Unit Granularity | Fail-Closed (`opaque_dependencies`) |
|---|---|---|---|---|
| **Terraform / OpenTofu** | Local modules (`./`, `../`), shared `.tfvars`, `*.tftpl`, repo-internal `file()`/`templatefile()` assets | Parse HCL AST (`hcl2`) across **both** `base_rev` and `head_rev` trees; build transitive local `module.source` + static file-reference closure (generalizing `ballast_policy/coverage.py`). | Root dir × **all** registered workspaces bound to that root | Dynamic `file()`/`path.module` expressions, unpinned remote modules, missing local module path, `archive_file`/`local_file` data sources, OpenTofu dynamic `module.source` |
| **Terragrunt** | Parent `root.hcl`, `_envcommon/*.hcl`, files loaded via `include`/`read_terragrunt_config`/`find_in_parent_folders`, local `terraform.source` modules, `terragrunt.stack.hcl` | Static HCL AST parse of `include`, `read_terragrunt_config`, `dependency.config_path`, `terraform.source` across `base` and `head`, cross-checked via zero-cred `terragrunt list --format=json` and `terragrunt dag graph`. | Each leaf Terragrunt unit (`terragrunt.hcl`) | `run_cmd()`, dynamic path expressions in `find_in_parent_folders`/`read_terragrunt_config`, unpinned remote `terraform.source`, cyclic/broken `dependency` |
| **CloudFormation / SAM** | Nested stack child templates, local `AWS::Include` fragments, shared parameter files, SAM shared layers/fragments | Parse template YAML/JSON + `samconfig.toml` + local `TemplateURL` / `AWS::Include` references; map each changed template/param/fragment to every registered stack referencing it. | Each registered CFN/SAM stack (`stack_name` + `account_id` + `region`) | Unversioned remote S3 `AWS::Include`, custom `Transform` macros, modified Lambda source requiring `sam build`/`package` |
| **AWS CDK** | Shared constructs (`lib/constructs/**`, workspace packages), `cdk.json`, `cdk.context.json`, dependency lockfiles, `bin/` app entrypoint | **Two-layer exact resolution:** (1) Static TS/JS/Python import graph for fast pre-check; (2) **Authoritative:** run zero-cred `--network=none` `cdk synth --no-lookups` on **both** `base` and `head`, then compare canonical SHA-256 of synthesized `<Stack>.template.json` for every stack in `cdk.out/manifest.json`. Any stack whose synthesized template hash differs is an affected consumer (zero false negatives). | Each stack artifact in `cdk.out/manifest.json` (`stack_name` + `account_id` + `region`) | Synth failure / uncached lookup under `--no-lookups`; non-deterministic synth (detected if re-running `base` differs from `base`); unregistered stack in `manifest.json` whose template changed |
| **Pulumi** | Shared `ComponentResource` packages/modules, `Pulumi.yaml`, dependency lockfiles | Static language import graph (TS/JS/Python/Go) from each project's entrypoint (`Pulumi.yaml` `main`) to changed paths. Edits to `Pulumi.<stack>.yaml` scope strictly to that single stack; edits to shared code/project code affect **every** stack in every project importing those files. | Each `(project_path, stack_name)` unit | Dynamic runtime imports (`importlib.import_module`, computed `require(...)`) flagged by static analyzer; changed shared workspace package consumed by unregistered Pulumi project/stack |

### 4.2 Phase 4 Design: Plan All Consumers & Gate Each Against Its Own Approval

Today `ballast_policy/coverage.py:adoption_coverage()` receives a single `(target["root"],)`, blocks if any other root consumes the changed module (`ValueError("Terraform changes affect an unregistered root: ...")`), and restricts bot adoption PRs to `private_edits` (caller-only files). Phase 4 replaces this with **multi-unit consumer gating**:

```mermaid
flowchart TD
    PR["PR (base_sha .. head_sha)"] --> PREP["Job 1: prepare (Zero AWS Creds) — consumers(), static checks, fail-closed unregistered/opaque/cap"]
    PREP -->|unregistered or opaque or cap exceeded| BLOCK1["BLOCK PR immediately (no STS creds assumed)"]
    PREP -->|all consumers registered| OP["Fetch S3 approval_v2.json & validate DynamoDB op per approved unit"]
    OP --> MATRIX["Job 2: plan-and-gate (Dynamic Matrix, fail-fast: false)"]
    MATRIX --> U1["Unit A (Approved Target, dev account): plan_role A -> preview(base+head) -> gate(approval A)"]
    MATRIX --> U2["Unit B (Collateral Consumer, staging account): plan_role B -> preview(base+head) -> gate(compare_unchanged)"]
    MATRIX --> U3["Unit C (Collateral Consumer, prod account): plan_role C -> preview(base+head) -> gate(compare_unchanged)"]
    U1 & U2 & U3 --> AGG["Job 3: aggregate-gate — verify all verdicts present, publish PR table & commit status"]
    AGG -->|ALL units allow| ALLOW["ALLOW (Commit Status: success)"]
    AGG -->|ANY unit blocks or missing| BLOCK2["BLOCK (Commit Status: failure)"]
```

**Key Phase 4 rules:**
1. **Unregistered consumer handling**: If `affected_unregistered` is non-empty, `prepare` **fails closed** (`UNREGISTERED_CONSUMERS_AFFECTED`) listing exact unit paths and onboarding links — no AWS credentials are assumed.
2. **Per-unit approval manifest (`approval_v2.json` in central S3)**:
   ```json
   {
     "schema_version": "2.0",
     "repo": "acme/cloud-infra",
     "branch": "ballast/drift-fix-fnd_abc123-rem_def456",
     "head_sha": "...",
     "base_sha": "...",
     "registered_consumers_snapshot": ["unit_dev", "unit_staging", "unit_prod"],
     "unit_approvals": {
       "unit_dev": {
         "role": "approved_target",
         "unit_identity": { "...": "..." },
         "state_snapshot": { "lineage": "...", "serial": 42 },
         "operation_ref": { "operation_key": "...", "operation_id": "...", "operation_revision": "..." },
         "approved_addresses": ["module.net.aws_security_group.web"],
         "approved_adoptions": [{ "...": "..." }],
         "expected_drift_hash": "..."
       },
       "unit_staging": { "role": "collateral_unchanged", "unit_identity": { "...": "..." } },
       "unit_prod": { "role": "collateral_unchanged", "unit_identity": { "...": "..." } }
     }
   }
   ```
3. **Collateral consumer gating (`compare_unchanged=True`)**: If a shared module/construct change is properly parameterized (e.g., new optional input defaulting to prior value), `staging` and `prod` plan **zero diff vs baseline** and pass automatically. If the change alters `staging` or `prod`'s plan, their `compare_unchanged=True` gate **blocks**, forcing the engineer either to isolate the edit or explicitly approve the change across every impacted consumer unit (acquiring per-unit DynamoDB claims in deterministic sorted `unit_key` order to prevent deadlocks).
4. **Cross-account isolation**: Each matrix job assumes **only** that consumer unit's own `plan_role_arn` and least-privilege session policy — `dev` and `prod` credentials never coexist in the same job.
5. **Fan-out safety cap**: `BALLAST_MAX_CONSUMER_UNITS` (default `25`) fails closed (`BLAST_RADIUS_EXCEEDS_LIMIT`) if a shared edit impacts more units than safe for automated CI fan-out.
6. **Completeness of aggregation**: `aggregate-gate` compares uploaded verdict unit IDs against `prepare`'s `affected_registered` list; a cancelled, timed-out, or crashed matrix job causes an automatic **BLOCK**.

#### 4.3 Phase 4 as built

* **Resolution.** `ballast_adapters.blast_radius.resolve_blast_radius` is the single entry point for the backend (advisory) and the runner (authority). A unit is `engine | account | region | path | workspace | var-file digest`. HCL: every unit sharing an affected root is a consumer; a change to a non-auto-loaded var file reaches only units that list it. Roots that are not onboarded, opaque graphs, trust-boundary edits and more than `BALLAST_MAX_CONSUMER_UNITS` (25) block with no bypass.
* **Workflow.** `ballast-pr-check.yml` runs `prepare` (no AWS credentials, `pr-consumers`), a `plan-and-gate` matrix (one job per `unit_id`, own plan role and session policy, `max-parallel: 6`), and `aggregate-gate` (`pr-aggregate`, posts the single `Ballast Policy Gate` status). New optional inputs: `consumer_targets` (JSON list of the repository's onboarded central targets) and `consumer_approvals` (SHA-256 of the engineer's amendment).
* **Approval v2.** The immutable record at `approvals/<repo>/<branch>/<head>/<base>.json` keeps every v1 field for the approved target and adds `schema_version: "2.0"`, `target_unit`, `registered_consumers_snapshot` and `unit_approvals`. Each other consumer is `collateral_unchanged` (plan must equal its own baseline) until an engineer approves it. Approvals are written to `<base>.consumers/<sha256>.json` (write-once, content-addressed) and referenced by the dispatch input, so a new head/base starts again at must-be-no-op. A `collateral_approved` entry carries `approved_addresses`, optional `approved_companions`, `acknowledged_high_risk`, `approved_replaces` and the `approved_plan_digest` the engineer reviewed. CI blocks when the consumer's plan delta differs from that digest.
* **Hard blocks.** Missing, stale or extra matrix verdicts, a failed `prepare`, a cancelled matrix and unregistered consumers all block in `aggregate-gate`. The agent endpoint `/invocations` answers 403 to any collateral approval.

---

## 5. Onboarding: Detection, Compatibility Report, UI States & Bindings

### 5.1 Engine Detection Heuristics (`detect(repo_tree)`)

Discovery executes statically against GitHub's Git Trees API (plus bounded reads of marker files ≤ 512 KB — zero code execution, zero AWS credentials). Ignored directories: `.git/`, `.terraform/`, `.terragrunt-cache/`, `.terragrunt-stack/`, `cdk.out/`, `.aws-sam/`, `node_modules/`, `.venv/`, `vendor/`, `dist/`, `build/`.

| Precedence | Engine | Marker Files / Signatures | Disambiguation & Classification Rules | Prefill Hints Extracted (Non-Auth Only) |
|---|---|---|---|---|
| 1 | **Terragrunt** | `terragrunt.hcl`, `terragrunt.stack.hcl` | Directories with `terragrunt.hcl` containing (or inheriting via `include`) a `terraform { source = ... }` block OR sibling `.tf` files are detected as **units**. Pure parent files (`root.hcl`, `_envcommon/*.hcl`, or `terragrunt.hcl` with only `remote_state`/`generate` and no `source`/`.tf`) are classified as `shared_config`, not deployable units. Suppresses raw Terraform detection inside the same directory. | `state_bucket`, `state_key`, `region` from static `remote_state` S3 block; `terragrunt_version` from `.terragrunt-version`/`.tool-versions`; `underlying_engine` (`tofu` vs `terraform`). |
| 2 | **OpenTofu** vs **Terraform** | `*.tf`, `*.tf.json`, `.terraform.lock.hcl`, `.opentofu-version`, `.terraform-version`, `.tofu` files | Directories with `*.tf`/`*.tofu` that are **either** (a) declare `backend`/`cloud` OR (b) are NOT referenced exclusively as a local `module.source` by another root in the repo are detected as **roots**; referenced-only dirs without backend are tagged `shared_module` (excluded from candidate units, tracked for Phase 4). **OpenTofu vs Terraform:** select `opentofu` if `*.tofu` files exist, OR `.opentofu-version` exists, OR `terraform { encryption { ... } }` block is present, OR `.terraform.lock.hcl` uses `registry.opentofu.org/`; otherwise default `terraform` (operator can toggle TF ↔ OT in form). | `state_bucket`, `state_key`, `region`, `workspace_key_prefix` from `backend "s3"`; `engine_version` from `.terraform-version`/`.opentofu-version`/`required_version`; `variable_files` (`*.tfvars`); KMS key ARN from `encryption.key_provider.aws_kms`. |
| 3 | **AWS CDK** | `cdk.json` (containing `"app"` key) + `cdk.context.json` | Detected at each `cdk.json` directory (`cdk_app_dir`). Stack candidates are inferred from `cdk.context.json` keys and static `new <Stack>` / `stackName` regex hints (marked advisory until verification confirms exact stack list via sandboxed `cdk synth --no-lookups`). Suppresses raw CFN detection inside `cdk.out/`. | `cdk_app_dir`, `runtime` (from `package.json`/`pyproject.toml`/`go.mod`), `cdk_version` (from lockfile), `bootstrap_qualifier`, stack/region hints from `cdk.context.json`. |
| 4 | **AWS SAM** | `template.yaml`/`template.yml`/`template.json` containing `Transform: AWS::Serverless-2016-10-31`, or `samconfig.toml` | Takes precedence over raw CloudFormation when `AWS::Serverless-2016-10-31` transform or `samconfig.toml` is present. One candidate per `[<env>.deploy.parameters]` section in `samconfig.toml` (or `default` if absent). | `template_path`, `samconfig_path`, `config_env`, `stack_name`, `region`, `capabilities`, `parameter_overrides` from `samconfig.toml`. |
| 5 | **CloudFormation** | `*.yaml`/`*.yml`/`*.json`/`*.template` with top-level `AWSTemplateFormatVersion: "2010-09-09"` OR top-level `Resources` containing `Type: AWS::*` | Excludes GitHub Actions workflows (`.github/`), K8s manifests (`apiVersion`/`kind`), Docker Compose, OpenAPI/Swagger, and files already claimed by SAM or CDK. | `template_path`, parameter names/defaults from `Parameters`, detected IAM resources → suggested `capabilities`. |
| 6 | **Pulumi** | `Pulumi.yaml` / `Pulumi.yml` + sibling `Pulumi.<stack>.yaml` | One candidate per `Pulumi.<stack>.yaml` found next to `Pulumi.yaml` (or one placeholder candidate needing stack name if none committed). | `project_path`, `stack_name`, `runtime` (from `Pulumi.yaml`), `backend_url` (from `Pulumi.yaml` `backend.url`), `region` (`aws:region`), `secrets_provider` (`secretsprovider` in `Pulumi.<stack>.yaml`). |

> **Security rule (preserved from `onboarding_ai.py`):** Prefill NEVER guesses or auto-fills `account_id`, `plan_role_arn`, or `apply_role_arn` from directory or file names. Authorization bindings always require explicit human entry and central STS verification.

### 5.2 Compatibility Report JSON Schema

Shared across backend (`onboarding.py`), UI (`RepositoryPage.tsx`), and runner (`verify_target.py` / `central_runner.py`):

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://ballast.internal/schemas/compatibility-report-v1.json",
  "title": "CompatibilityReport",
  "type": "object",
  "required": [
    "schema_version", "engine", "unit_path", "revision",
    "evaluated_at", "overall_status", "capabilities", "prefill", "rules"
  ],
  "additionalProperties": false,
  "properties": {
    "schema_version": { "const": "1.0" },
    "engine": {
      "enum": ["terraform", "opentofu", "terragrunt", "cloudformation", "sam", "cdk", "pulumi"]
    },
    "unit_path": { "type": "string" },
    "revision": { "type": "string", "pattern": "^[0-9a-f]{40}$" },
    "evaluated_at": { "type": "string", "format": "date-time" },
    "overall_status": {
      "enum": ["compatible", "compatible_with_warnings", "blocked"]
    },
    "capabilities": {
      "type": "object",
      "required": ["drift_scan", "update_iac", "restore_aws", "targeted_restore", "attribute_adoption"],
      "additionalProperties": false,
      "properties": {
        "drift_scan": { "type": "boolean" },
        "update_iac": { "type": "boolean" },
        "restore_aws": { "type": "boolean" },
        "targeted_restore": { "type": "boolean" },
        "attribute_adoption": { "type": "boolean" }
      }
    },
    "prefill": { "type": "object" },
    "rules": {
      "type": "array",
      "items": {
        "type": "object",
        "required": ["rule_id", "category", "severity", "status", "title", "message", "fix_hint"],
        "additionalProperties": false,
        "properties": {
          "rule_id": { "type": "string", "pattern": "^[A-Z0-9_]+$" },
          "category": {
            "enum": ["backend", "security", "dependencies", "drift_coverage", "restore_support", "determinism"]
          },
          "severity": { "enum": ["blocker", "warning", "info"] },
          "status": { "enum": ["pass", "fail", "warn", "skip"] },
          "title": { "type": "string" },
          "message": { "type": "string" },
          "locations": {
            "type": "array",
            "items": {
              "type": "object",
              "required": ["path"],
              "properties": {
                "path": { "type": "string" },
                "line": { "type": ["integer", "null"] }
              }
            },
            "default": []
          },
          "fix_hint": { "type": "string" },
          "doc_url": { "type": ["string", "null"] },
          "affects_capabilities": {
            "type": "array",
            "items": { "enum": ["drift_scan", "update_iac", "restore_aws", "targeted_restore", "attribute_adoption"] },
            "default": []
          }
        }
      }
    }
  }
}
```

#### Core Compatibility Rules Catalog

| Engine(s) | `rule_id` | Default Severity | Condition Checked | `fix_hint` |
|---|---|---|---|---|
| TF / OT | `TF_S3_BACKEND` | `blocker` | Root declares an S3 backend (not local/HCP without support) | Configure an `s3` backend block in the root module. |
| TF / OT | `TF_NO_PROVISIONERS` | `blocker` | No `local-exec`/`remote-exec` provisioners or `data "external"` | Remove provisioners and `external` data sources, or isolate them into an un-onboarded root. |
| TF / OT | `TF_PROVIDERS_PINNED` | `blocker` | Providers are allow-listed and pinned via a committed `.terraform.lock.hcl`, or by an Ballast-managed lockfile created at Verify access when none is committed (`warn`, not a blocker). Still blocks: unapproved providers, an invalid committed lockfile, a managed pin that no longer satisfies the constraints. | Re-pin providers on the target in Ballast, or run `terraform providers lock` (or `tofu providers lock`) and commit `.terraform.lock.hcl`. |
| TF / OT | `TF_MODULE_SOURCES` | `blocker` | Remote modules use pinned Registry versions or allow-listed pinned Git commits (Phase 2) | Pin module `version` or Git `?ref=<40-char-sha>` and allow-list the namespace/host. |
| TF / OT | `TF_FILE_READS_INTERNAL` | `blocker` | `file()`/`templatefile()` paths stay within repo root (Phase 2 copies repo-internal files) | Move referenced template/policy files inside the repository and avoid `../` escaping repo root. |
| OT | `OT_NO_EXTERNAL_KEY_PROVIDER` | `blocker` | `terraform.encryption` does not use `key_provider "external"` | Switch OpenTofu state encryption to `aws_kms` or runner-managed `pbkdf2`. |
| OT | `OT_STATIC_TRUST_BOUNDARY` | `blocker` | `backend` and `module.source` resolve statically | Replace dynamic expressions in `backend`/`module.source` with static literals or root variables. |
| TG | `TG_NO_RUN_CMD_OR_HOOKS` | `blocker` | No `run_cmd()`, `before_hook`, `after_hook`, `error_hook` | Remove shell hooks/`run_cmd` from `terragrunt.hcl` and parent includes. |
| TG | `TG_DEPENDENCY_STATES` | `warning` | Upstream `dependency` blocks resolve to known S3 state keys | Onboard upstream units or register their S3 state keys in `dependency_state_keys`. |
| CFN / SAM / CDK | `CFN_NO_CUSTOM_MACROS` | `blocker` | `Transform` only uses `AWS::Serverless-2016-10-31` or `AWS::LanguageExtensions` | Remove custom CloudFormation macros or isolate stacks using custom transforms. |
| CFN / SAM / CDK | `CFN_NESTED_STACKS` | `warning` | Presence of `AWS::CloudFormation::Stack` disables automated restore on parent | Onboard each nested stack individually or use Update IaC / Manual Handoff. |
| CFN / SAM / CDK | `CFN_DRIFT_TYPE_COVERAGE` | `warning` | Checks template resource types against AWS drift-supported type list | Resources without AWS drift support will be flagged `not_checked` and excluded from automated restore. |
| CDK | `CDK_LOCKFILE_PRESENT` | `blocker` | Committed `package-lock.json` / `yarn.lock` / `pnpm-lock.yaml` / `uv.lock` / `poetry.lock` | Commit a lockfile so sandboxed synthesis installs deterministic dependencies. |
| CDK | `CDK_CONTEXT_COMMITTED` | `warning` | `cdk.context.json` present when code calls `.fromLookup()` | Run `cdk synth` locally and commit `cdk.context.json` so `--no-lookups` succeeds offline. |
| Pulumi | `PULUMI_BACKEND_SUPPORTED` | `blocker` | Backend is `s3://` only (Pulumi Cloud and local `file://` unsupported) | Migrate stack state to an S3 backend (`pulumi login s3://...`). |
| Pulumi | `PULUMI_LOCKFILE_PRESENT` | `blocker` | Committed language lockfile (`package-lock.json`, `uv.lock`, `go.sum`, etc.) | Commit your package manager lockfile for deterministic sandbox installs. |
| Pulumi | `PULUMI_SECRETS_PROVIDER` | `blocker` | Secrets provider is `awskms://`, Pulumi Cloud, or runner-managed secret ref | Configure `awskms://` (recommended) or register the passphrase secret in Ballast runner config. |

### 5.3 Onboarding Lifecycle & UI States

```mermaid
stateDiagram-v2
    [*] --> discovered_blocked: discover() has blocker rule(s)
    [*] --> needs_input: discover() compatible / warnings only
    discovered_blocked --> needs_input: fix in repo + re-discover
    needs_input --> approved: operator submits validated binding
    approved --> verifying: trigger ballast-verify.yml
    verifying --> verified: receipt + StateSnapshot verified
    verifying --> verification_failed: STS / state / synth / plan error
    verification_failed --> approved: edit binding (Phase 3)
    verification_failed --> verifying: retry verification
    verified --> approved: edit binding (re-verify required)
    verified --> archived: archive target (preserves audit history)
    needs_input --> archived: dismiss / archive
    discovered_blocked --> archived: archive
```

| UI State | Badge & Visual Cue | Operator Actions Available | Notes |
|---|---|---|---|
| `discovered_blocked` | Red **Blocked** + engine pill + blocker count | View compatibility checklist (rule ID, file:line, copyable `fix_hint`), Re-discover, Archive | **Approve button disabled** (Invariant #6: cannot bypass blockers). |
| `needs_input` | Amber **Needs binding** + engine pill + capability pills | Review warnings, confirm prefilled binding form (only engine-relevant fields shown), copy IAM trust/policy prerequisite snippet, Approve, Archive | Re-discovery on a newer commit carries forward prior binding values (Phase 3). |
| `approved` | Blue **Approved** | Edit binding, Verify target, Archive | Validated by shared `adapter.validate_binding()`. |
| `verifying` | Animated **Verifying…** | View GitHub Actions run link, auto-polls every 5s | Dispatches `ballast-verify.yml` with `engine` + `target`. |
| `verified` | Green **Verified** + active capability badges (`Drift`, `PR Gate`, `Restore`) | Scan now, Edit binding (transitions back to `approved` for re-verification), Archive | Participates in scheduled/manual drift scans & Phase 4 consumer coverage. |
| `verification_failed` | Red **Verification failed** | Categorized actionable error (STS Auth / State Missing / Synth Error / Lockfile), View run, Edit binding, Retry verification | Preserves previous verified binding values when editing. |
| `archived` | Muted **Archived** | View historical audit trail, Restore to `approved` (requires re-verify) | Excluded from scans and active targets; findings history retained. |

### 5.4 Binding Fields per Engine

All engines share **Common Binding Fields**: `engine`, `repo`, `branch`, `revision`, `path`, `environment`, `account_id`, `region`, `plan_role_arn`, `apply_role_arn` (optional; required for Restore AWS), `runner` (`"central"` for all new engines; `"existing"` legacy Terraform only).

Engine-specific fields live in `engine_config` and are validated identically by `adapter.validate_binding()` in both `onboarding.py` and `central_runner.py` (Roadmap Phase 3):

| Engine | Required `engine_config` Fields | Optional `engine_config` Fields |
|---|---|---|
| **Terraform** | `workspace` (default `"default"`), `state_bucket`, `state_key`, `engine_version` (`>= 1.5.0`) | `workspace_key_prefix` (default `"env:"`), `var_files[]`, `allowed_assume_roles[]` (Ph 2), `remote_state_keys[]` (Ph 2), `secret_var_refs{}` (Ph 2) |
| **OpenTofu** | `workspace` (default `"default"`), `state_bucket`, `state_key`, `engine_version` (`>= 1.7.0`) | All Terraform optional fields + `encryption_kms_key_arn`, `encryption_passphrase_secret_ref` |
| **Terragrunt** | `underlying_engine` (`"opentofu"` \| `"terraform"`), `underlying_version`, `terragrunt_version`, `state_bucket`, `state_key` | `dependency_state_keys[]`, `allowed_assume_roles[]`, `secret_var_refs{}`, `stack_generated` (`bool`) |
| **CloudFormation** | `stack_name`, `template_path` | `parameter_files[]`, `capabilities[]` (`CAPABILITY_IAM`, `CAPABILITY_NAMED_IAM`, `CAPABILITY_AUTO_EXPAND`), `stack_role_arn`, `drift_revert_enabled` (default `true`) |
| **AWS SAM** | `stack_name`, `template_path`, `config_env` (default `"default"`) | `samconfig_path`, `parameter_files[]`, `capabilities[]` (always includes `CAPABILITY_AUTO_EXPAND`), `stack_role_arn`, `drift_revert_enabled` |
| **AWS CDK** | `stack_name`, `cdk_app_dir`, `runtime` (`node20` \| `python312` \| `go122` \| `java21`), `cdk_version` | `context_overrides{}` (non-secret), `capabilities[]`, `bootstrap_qualifier` (default `"hnb659fds"`), `stack_role_arn`, `drift_revert_enabled` |
| **Pulumi** | `project_path`, `stack_name`, `backend_type` (`"s3"`; `"pulumi_cloud"` is a future proposal), `backend_url`, `secrets_provider`, `pulumi_version`, `runtime` | `pulumi_token_secret_ref` (required if `pulumi_cloud`), `passphrase_secret_ref` (if passphrase secrets), `kms_key_arn` (derived if `awskms://`), `allow_refresh_run_program` (default `false`) |

---

## 6. Migration Plan & Workflow Architecture

### 6.1 Module Movement & Refactoring Map

| Current Location | Target Location & Role | Backward-Compatibility Strategy |
|---|---|---|
| `packages/ballast_policy/ballast_policy/plan.py` | Keep in `ballast_policy`; add `changeset.py`, `resource_types.py`, `risk.py`, `compatibility.py`. Add `terraform_plan_to_changeset()`. | Retain `AttrChange`, `ResourceChange`, `load_plan`, `resource_changes`, `resource_drift`, `attribute_changes`, `canonical_ordered` untouched as exports. |
| `packages/ballast_policy/ballast_policy/gate.py` | Evaluate `ChangeSet` internally; accept `ChangeSet \| dict[str, Any]` at `evaluate()`. | Auto-convert legacy Terraform `dict` via `terraform_plan_to_changeset()` on entry. Existing `test_policy.py` (1,747 lines) runs unmodified and proves parity! |
| `packages/ballast_policy/ballast_policy/drift.py`, `redact.py`, `adoption.py`, `workspace.py` | Operate natively on `ChangeSet`; keep legacy `dict` wrappers (`drift_entries`, `drift_hash`, `redact_plan`, `adoption_findings`, `_plan_signature`). | All existing CLI subcommands (`python -m ballast_policy ...`) and unit tests remain green. |
| `packages/ballast_policy/ballast_policy/static_check.py`, `coverage.py` | Extract Terraform logic into `packages/ballast_adapters/ballast_adapters/terraform.py` (Phase 1–2); keep thin re-exports in `ballast_policy` until all callers migrate. | `test_adoption_coverage.py` and `static_check` tests stay green without breaking imports. |
| `scripts/central_runner.py`, `scripts/verify_target.py` | Extract Docker runner → `ballast_adapters/docker_exec.py`; extract TF target/projection/session-policy/plan/apply/verify → `ballast_adapters/hcl_base.py` + `terraform.py`. Scripts become ~150-line engine-agnostic CLI dispatchers defaulting `engine="terraform"`. | Re-export `parse_target`, `plan_session_policy`, `copy_config`, `effective_state_key`, `check_approved_role`, `run_tf_docker` from `central_runner.py` during Phase 1 so `test_central_runner.py` stays green. |
| `packages/ballast_adapters/` *(new)* | `base.py`, `registry.py`, `docker_exec.py`, `hcl_base.py`, `terraform.py` (Ph 1), `opentofu.py` (Ph 2), `cloudformation.py`/`sam.py`/`cdk.py` (Ph 5), `pulumi.py` (Ph 6), `terragrunt.py` (Ph 7). | Installed as editable/path dependency in `backend/pyproject.toml` and added to `sys.path` in `central_runner.py` (lazy engine imports so CFN doesn't require `hcl2`, TF doesn't require `boto3`). |
| `backend/app/models.py`, `store.py` | Add `engine: str = "terraform"`, `state_digest: str \| None = None`, `changeset_json: str = "{}"` to `Finding` via SQLite `ALTER TABLE` in `Store.init_db()`. Store `engine` + `engine_config` + `compatibility` inside `OnboardingRecord.payload` JSON. | Zero breaking DB migrations; `redacted_plan_json` retained alongside `changeset_json` during transition. |
| `backend/app/services/onboarding.py`, `onboarding_verification.py`, `orchestrator.py`, `operations.py` | Delegate discovery/compatibility/binding validation to `ballast_adapters`. Include `engine` and `state_digest` in `operations.py:scope()`/`revision()`. Ingest `changeset.redacted.json` (with fallback to `plan.redacted.json`). Pass `engine` in workflow dispatch payloads. | Backward-compatible fallback for legacy `existing` Terraform workflows (`drift-check.yml`, `restore.yml`, `pr-plan.yml`). |

### 6.2 Ordered Phase Execution (Keeping Tests Green Every PR)

| Order | Phase | Deliverable | Green-Test Verification Gate |
|---|---|---|---|
| 1 | **Phase 1A** | Add `changeset.py`, `resource_types.py`, `risk.py`, `compatibility.py` to `ballast_policy`; refactor `gate.py`/`drift.py`/`redact.py`/`adoption.py`/`workspace.py` to run on `ChangeSet` with `dict` shims. | Full `test_policy.py` + new `test_changeset.py` parity tests pass. |
| 2 | **Phase 1B** | Create `packages/ballast_adapters` with `base.py`, `registry.py`, `docker_exec.py`, `hcl_base.py`, `terraform.py`. Refactor `central_runner.py` and `verify_target.py` to dispatch via `get_adapter(engine)` (default `"terraform"`). | Full `test_central_runner.py`, `test_adoption_coverage.py`, `test_api.py` pass unchanged. |
| 3 | **Phase 1C** | Add `engine` + `changeset_json` + `state_digest` to `models.py`/`store.py`/`orchestrator.py`/`operations.py`; add optional `engine` input (default `"terraform"`) to the 4 repository-owned reusable workflows. | All backend tests + frontend `npm run build` pass. |
| 4 | **Phase 2** | Harden `HclPlanAdapter` (allow-listed `assume_role`, lockfile-pinned ranges, git/private modules, repo-internal `file()`/`templatefile()`, SSM/SM `TF_VAR_*`, state-derived session policies, `terraform_remote_state`) + add `OpenTofuAdapter`. | Terraform + OpenTofu fixture & negative safety tests pass. |
| 5 | **Phase 3** | Wire `detect_all()` + `compatibility()` + `validate_binding()` into `onboarding.py` & `RepositoryPage.tsx`; add edit/archive/re-discovery carry-over and per-engine binding forms. | Onboarding API tests + compatibility schema tests + frontend build pass. |
| 6 | **Phase 4** | Upgrade `ballast-pr-check.yml` to 3-job matrix (`prepare` → per-consumer `plan-and-gate` → `aggregate-gate`); implement `approval_v2.json` and multi-unit `consumers()` gating. | Multi-unit blast-radius tests + `test_adoption_coverage.py` pass. |
| 7 | **Phase 5** | Implement `CloudFormationAdapter`, `SamAdapter`, `CdkAdapter` (with zero-cred `--network=none` CDK synth container and `REVERT_DRIFT` change sets). | CFN/SAM/CDK contract, fixture, and negative safety tests pass. |
| 8 | **Phase 6** | Implement `PulumiAdapter` (zero-code `refresh`, guarded 2-step restore apply, S3+KMS and Pulumi Cloud backends, egress-proxy container). | Pulumi contract, fixture, and negative safety tests pass. |
| 9 | **Phase 7** | Implement `TerragruntAdapter` (two-stage render + `HclPlanAdapter` composition, `dag graph` consumer resolution, `dependency_state_keys` session policy). | Terragrunt contract, fixture, and negative safety tests pass. |

### 6.3 Repository-owned reusable workflows

The four reusable workflows (`ballast-verify.yml`, `ballast-drift.yml`, `ballast-pr-check.yml`, `ballast-restore.yml`) run inside each IaC repository. Ballast installs pinned callers by PR and dispatches that repository and branch. There is no central execution mode. They retain the shared `central_runner.py` / `verify_target.py` implementation and digest-pinned engine containers. Restore signs in with the repository pipeline's own apply role; Ballast provisions and assumes no customer write role. See [repository workflow setup](repo-owned-workflows.md) and [multi-account access](multi-account.md).

---

## 7. Risks, Open Decisions & Test Strategy

### 7.1 Technical & Security Risk Register

| Risk | Severity | Engines | Mitigation |
|---|---|---|---|
| **Arbitrary code execution during preview/synth** (supply chain or malicious PR exfiltrating creds/state) | Critical | CDK, Pulumi, SAM (build) | CDK synth runs with **zero credentials** + `--network=none` + `--ignore-scripts`. Pulumi drift/verify run **zero user code** (`refresh`). Pulumi `preview` runs with read-only `plan_role_arn` + egress proxy restricted to AWS APIs + state backend; bot PR diffs statically reject lockfile/SDK/network tampering. |
| **CloudFormation partial drift coverage & `REVERT_DRIFT` fallbacks** | High | CFN, SAM, CDK | Cross-check `ListStackResources` vs `DescribeStackResourceDrifts`; expose `unchecked_resources` in `ChangeSet.completeness`; fail closed on `NOT_CHECKED`, `ResourceDriftIgnoredProperties`, or empty `REVERT_DRIFT` change set when drift exists; route cleanly to Manual Handoff. |
| **Pulumi Update Plan maturity & 2-step restore state mutation** | High | Pulumi | Pin vetted Pulumi CLI versions; fail closed on unknown outputs or `.apply()`-hidden resources in restore; export encrypted pre-apply state checkpoint to central S3 before running `refresh --yes` + `up --plan`; feature-flag `BALLAST_ENABLE_PULUMI_RESTORE`. |
| **CloudFormation `CreateChangeSet` control-plane mutations & orphan change sets** | Medium | CFN, SAM, CDK | Explicit `Deny ExecuteChangeSet` in `plan_role_arn` session policy; `DeleteChangeSet` in `finally:` for all PR previews; scheduled sweeper deletes expired `ballast-restore-*` change sets. |
| **TOCTOU window between pre-apply check and cloud API write** | Medium | All | Immediate pre-apply re-check (`fresh.tfplan` / `DetectStackDrift` / `pulumi preview --refresh`) seconds before apply; GitHub `concurrency:` + DynamoDB CAS operation locks; mandatory post-apply `verify` under `plan_role_arn`. |
| **Phase 4 shared-module fan-out overload** | Medium | All | Enforce `BALLAST_MAX_CONSUMER_UNITS` (default 25) failing closed with `BLAST_RADIUS_EXCEEDS_LIMIT`; throttle GitHub Actions matrix `max-parallel` (e.g. 6). |
| **OpenTofu dynamic trust-boundary expressions & `external` key provider** | High | OpenTofu | Static AST blocker on `key_provider "external"` and unresolvable dynamic `backend`/`module.source` expressions (`OT_STATIC_TRUST_BOUNDARY`). |
| **CDK/SAM asset uploads mutating S3/ECR during read-only preview** | Medium | CDK, SAM | Compare synthesized asset hashes against deployed stack parameters; block automated preview/PR when new asset upload is required (`CFN_ASSET_UPLOAD_REQUIRED`). |

### 7.2 Open Decisions for the Product Owner

| # | Decision | Options | Recommendation |
|---|---|---|---|
| 1 | **CloudFormation partial-stack & unsupported-type Restore AWS** | (A) Route partial-stack drift or `REVERT_DRIFT`-unsupported resource types directly to Manual Handoff / Update IaC; (B) Allow whole-stack restore if operator explicitly acknowledges all drifted resources in the stack. | **(B) for full-stack drift with explicit multi-finding selection**, and **(A) fail-closed Manual Handoff** whenever any target resource is `NOT_CHECKED` or has `ResourceDriftIgnoredProperties`. |
| 2 | **Pulumi Restore AWS rollout** | (A) Ship Phase 6 with guarded 2-step Restore AWS (`refresh` + `up --plan`) behind `BALLAST_ENABLE_PULUMI_RESTORE`; (B) Ship Phase 6 as Drift + Update IaC first, enabling Restore AWS in Phase 6b after soaking Update Plans. | **(A) build behind `BALLAST_ENABLE_PULUMI_RESTORE` (default `false` initially)** so architecture is end-to-end tested while production opt-in is controlled. |
| 3 | **Pulumi state backend priority** | (A) S3 DIY + AWS KMS first, Pulumi Cloud second (Phase 6b); (B) Both in Phase 6a. | **(A) S3 DIY + AWS KMS first** — zero third-party SaaS token management, pure AWS STS OIDC; add Pulumi Cloud in Phase 6b. |
| 4 | **CDK / Pulumi Stage-1 dependency installation network policy** | (A) Allow locked Stage-1 install (`--ignore-scripts`, zero creds) against public/private registries via allow-listed egress proxy, then `--network=none` for CDK synth; (B) Require pre-baked org runner images (`--network=none` end-to-end). | **(A) default with enterprise strict toggle (`BALLAST_SANDBOX_OFFLINE_ONLY=true`)** supporting (B) for air-gapped orgs. |
| 5 | **Phase 4 unregistered consumers & fan-out cap** | Confirm hard-block on unregistered consumers (vs admin override) and default `BALLAST_MAX_CONSUMER_UNITS`. | **Hard-block unregistered consumers** (Invariant #3) with default `BALLAST_MAX_CONSUMER_UNITS=25`. |
| 6 | **Central runner exclusivity for new engines** | Confirm OpenTofu, Terragrunt, CFN/SAM/CDK, and Pulumi support `runner="central"` only (no generated in-target-repo workflows). | **Superseded:** all engines execute through repository-owned SHA-pinned callers of the reusable `ballast-*` workflows; no central execution mode. |
| 7 | **AI Patcher scope for imperative languages (CDK / Pulumi)** | (A) Enable AI Patcher for all engines behind AST + diff-size + synth/preview gates; (B) Limit AI Patcher initially to declarative HCL/YAML/JSON while CDK/Pulumi launch with Investigation + human PR gating. | **Gate via `BALLAST_PATCHER_ENABLED_ENGINES`** (default declarative engines first; opt-in CDK/Pulumi once sandbox synth/preview tests soak). |
| 8 | **Remediation direction naming (`update_terraform` → `update_iac`)** | Introduce `update_iac` in Phase 1 (accepting `update_terraform` as legacy alias) vs deferring rename to Phase 3. | **Add `update_iac` alias in Phase 1** with full backward compatibility in SQLite rows and frontend types. |

### 7.3 Test Strategy

#### Test Suite Structure & Fixtures per Engine

All fixtures live under `ballast-platform/backend/tests/fixtures/engines/<engine>/` (committed JSON/YAML/HCL snapshots — zero cloud calls required in unit CI):

| Engine | Required Fixture Scenarios |
|---|---|
| **Terraform** | Clean plan; tag/SG/RDS modified drift; deleted resource drift; `import`/`moved`/`removed`; `replace_paths` stateful vs immutable revision; sensitive secrets in `before`/`after`/`output_changes`; multi-root shared module repo. |
| **OpenTofu** | `tofu show -json` plan with `registry.opentofu.org` lockfile; `encryption { key_provider "aws_kms" }`; `encryption { key_provider "external" }` (blocked); dynamic `module.source` (blocked); `ephemeral` resource block. |
| **Terragrunt** | Multi-unit repo with `root.hcl` + `_envcommon/vpc.hcl` + `dependency "vpc"` + local module; `terragrunt.stack.hcl`; `run_cmd()` / `before_hook` (blocked); `mock_outputs` active during restore (blocked); `iam_role` mismatch (blocked). |
| **CloudFormation / SAM / CDK** | `DescribeStackResourceDrifts` (`MODIFIED`, `DELETED`, `NOT_CHECKED`); `DescribeChangeSet(IncludePropertyValues=True)` with `REVERT_DRIFT` (`BeforeContext`/`AfterContext`/`ResourceDriftIgnoredProperties`); `Replacement="Conditional"` & `Action="Dynamic"`; SAM `AWS::Serverless-2016-10-31` + `samconfig.toml`; custom macro (blocked); CDK `cdk.out/manifest.json` + synthesized templates (`base` vs `head` multi-stack diff); CDK uncached lookup & missing lockfile (blocked). |
| **Pulumi** | `pulumi refresh --preview-only --json` (modified + deleted drift); `pulumi preview --refresh --json` (`detailedDiff`, `diffReasons`, `replaceReasons`, secret outputs); Update Plan `restore.plan.json`; `.apply()` unknown output in restore (blocked); `file://` backend (blocked); shared `ComponentResource` monorepo. |

#### Mandatory Test Layers

1. **Adapter Contract Suite (`test_adapter_contract.py`)** — parametrized over every registered `EngineAdapter`:
   - `detect()` determinism (identical output on repeated runs; ignores `.terraform/`, `cdk.out/`, `node_modules/`).
   - `compatibility()` validates against `compatibility-report-v1.json` JSON Schema; every failed blocker sets affected capabilities to `False` and provides non-empty `fix_hint`.
   - `validate_binding()` rejects account/role mismatch, path traversal, invalid versions, and unknown extra fields.
   - `ChangeSet.signature()` is deterministic, order-insensitive on `UNORDERED_SET_ATTRIBUTES`, sensitive to any attribute/mask/action/completeness delta, and volatile-attribute invariant.
   - `redact_changeset()` passes `contains_unredacted_secret()` across all fixture secret needles (passwords, tokens, KMS keys, env pairs, JSON-encoded strings).
   - `session_policy(phase="drift"|"preview")` NEVER grants write permissions to AWS resources and ALWAYS denies unauthorized S3 `GetObject` (where S3 state is used) or `cloudformation:ExecuteChangeSet` (for CFN/SAM/CDK).
2. **Negative Safety Test Matrix (`test_policy_negative_safety.py`)** — explicitly asserts `decision == "block"` or hard exception for:
   - Protected resource delete or replace across **every** engine type syntax (`aws_db_instance`, `AWS::RDS::DBInstance`, `aws:rds/instance:Instance`), including CloudFormation `Replacement="Conditional"`.
   - High-risk attribute changes (`0.0.0.0/0`, IAM trust/policy edits, lowered backup retention, disabled deletion protection) across snake_case, PascalCase, and camelCase attribute spellings.
   - Self-tampering on Ballast control-plane IAM roles / drift report buckets across all engines.
   - Unapproved companion updates, unapproved creates (wrong type or count), unapproved imports (`unknown=True` or ID mismatch), unapproved `forget`/`removed`/`retainOnDelete`.
   - Drift suppression smuggling (`ignore_changes`, `ignoreChanges`, `override.tf`, `ResourceDriftIgnoredProperties`).
   - Code-execution escapes (`local-exec`, `data "external"`, OpenTofu `external` key provider, Terragrunt `run_cmd`/hooks, CFN custom macros, CDK `postinstall` / uncached lookup, symlinks, gitlinks, executable file modes, lockfile tampering).
   - Review-to-apply binding failures: tampered artifact SHA-256, stale commit SHA, mutated state lineage/serial/digest, live AWS drift between review and apply (`fresh` signature mismatch).
   - Phase 4 blast-radius bypasses: shared edit touching unregistered consumer, collateral consumer planning non-zero diff under `compare_unchanged=True`, missing matrix verdict in `aggregate-gate`, fan-out exceeding `BALLAST_MAX_CONSUMER_UNITS`.
3. **Container & Local Integration Tests** (CI job with Docker):
   - Offline `terraform`/`tofu`/`terragrunt` plan normalization against real CLI binaries in container.
   - Offline `cdk synth --no-lookups` inside `--network=none` container verifying uncached lookup failure and multi-stack template diffing.
   - CloudFormation API flow tested with `botocore.stub.Stubber` / Moto verifying `DetectStackDrift` → `REVERT_DRIFT` `CreateChangeSet` → `DescribeChangeSet` → `ExecuteChangeSet` → cleanup `DeleteChangeSet`.
4. **Workflow Contract Test** (aligned with Roadmap Phase 8):
   - Parses `.github/workflows/ballast-*.yml` to verify inputs/outputs match `central_runner.py`, `orchestrator.py`, and `onboarding_verification.py`, every job enforces the trusted default-branch check, and all `pip install` steps enforce `--require-hashes`.

## Accepted decisions (product owner defaults, 2026-12-09)

Historical decisions: the current implementation notes above supersede broader Pulumi restore/backend and CloudFormation Update IaC proposals.

These are the recommended answers to the open questions above. They apply until the product owner overrides them.

1. CloudFormation Restore AWS: whole-stack drift-aware change set (`REVERT_DRIFT`) only when every drifted resource in the stack is selected. Partial-stack drift, `NOT_CHECKED` resources, or `ResourceDriftIgnoredProperties` fail closed to Update IaC or manual handoff.
2. Pulumi Restore AWS ships behind `BALLAST_ENABLE_PULUMI_RESTORE=false`.
3. Pulumi backends: S3 + KMS first; Pulumi Cloud later.
4. CDK/Pulumi installs: locked install with `--ignore-scripts`, no AWS credentials, through an allow-listed registry proxy, then synth with `--network=none`. `BALLAST_SANDBOX_OFFLINE_ONLY=true` enables offline-only mode.
5. Phase 4: PRs that touch unregistered consumers are blocked with no bypass. `BALLAST_MAX_CONSUMER_UNITS=25`.
6. Non-Terraform engines run only on the central runner.
7. AI patcher starts with declarative engines (Terraform, OpenTofu, Terragrunt, CloudFormation, SAM) via `BALLAST_PATCHER_ENABLED_ENGINES`. CDK and Pulumi are opt-in later.
8. Introduce `update_iac` in Phase 1 and keep `update_terraform` as a backward-compatible alias.

## Autonomy decision (product owner, 2026-12-10)

Supersedes the per-step approval designs above.

- **Human checkpoints:** exactly two. (1) The engineer selects Restore AWS, Update IaC or Defer in Ballast. (2) For Update IaC, the engineer reviews the PR in GitHub before merging. If the change is not acceptable, the engineer asks the agent in Ballast to revise it; there is no other approval step.
- **Restore AWS** runs end to end after selection: plan, deterministic gate, apply, verify. The selection itself is the authorization: Ballast writes an authorization document at selection time bound to the finding fingerprint, drift hash, commit and state identity, and the runner checks it before apply. No post-plan receipt, no GitHub environment reviewers.
- **Update IaC:** the PR gate plans every affected environment and posts the plan for each as a PR check and comment. Hard-safety violations block. Risky but allowed changes, companion updates and changes in other environments are shown prominently in the PR for the merge review instead of needing separate approvals.
- **Hard blocks that no merge can override:** plan errors or incomplete plans, stale evidence or a moved base, environments that are affected but not onboarded or exceed the cap, delete or replace of protected resource types, changes to Ballast's own trust and IAM controls, static security violations (provisioners, unapproved sources, suppressed drift), and containment failures.

### Implementation notes

- **Restore authorization.** `ballast_policy.restore_authorization` defines a document that binds the engineer (`decided_by`), finding fingerprints, addresses, drift hash, commit, a digest of the dispatched target JSON (which carries the reviewed identity), state lineage and serial, engine, correlation ID and targeted flag, with `issued_at` and `expires_at`. Only a signed-in engineer session can obtain it at selection time. The backend writes it create-only and server-side encrypted to `restore-authorizations/<correlation_id>.json` in the approvals bucket and dispatches only the correlation ID and the document's SHA-256 (`authorization_sha256`). This is the trust model of the PR approval records: the bucket policy denies writes to `approvals/*` and `restore-authorizations/*` for every principal except the backend role, and the CI roles can only read. There is no shared secret (the earlier shared-key HMAC design is removed). The plan job fetches the document with the plan role under a session policy limited to that object, requires the hash to match and checks it against the dispatch before checking out the candidate. The apply job fetches and hashes it again and checks the gated plan against it before the apply role is assumed. Any fetch error fails closed. `BALLAST_ENABLE_RESTORE` is an operator kill switch (enabled unless set to `false`). The apply job declares no GitHub environment and uses the default-branch OIDC subject already trusted by the repository deploy role; read-only jobs keep `ballast-onboarding`. No extra trust edit or human checkpoint is required.
- **PR gate.** Gate checks have four statuses: `pass`, `warn`, `review` and `fail`. Only `fail` blocks. `COMPANION_UPDATES`, `HIGH_RISK_CHANGE`, `ENVIRONMENT_CHANGES`, `OUTPUT_CHANGES`, `NEW_RESOURCES_CREATED`, `APPROVED_REPLACE` and `IMMUTABLE_REVISION` are `review`. Environments the engineer did not select run with `collateral=True`: every planned change there is a `review` item, and the hard blocks still apply. `ballast_policy.pr_report` renders the check run (`Ballast Policy Gate`), the commit status and the single updating PR comment from redacted ChangeSets only.
- **Removed.** `approved_companions`, `acknowledged_high_risk`, collateral consumer approvals (amendment documents, `approve_consumers`, `/consumer-approvals`), the post-plan restore receipt (`approve-apply`, `apply-review`, `restore_approval.py`), the reapprove endpoint (replaced by an unprivileged `rerun-gate`) and the sandbox reviewer onboarding check. Approval records written by earlier releases are still read. Their companion, high-risk and amendment fields grant nothing.

## Trust model decision (product owner, 2026-12-11)

Supersedes the hostile-repository threat model used for the Phase 2 projection allow-lists.

- **Ballast trusts a target repository as much as that repository's own CI does.** Scans run code a human already merged on the default branch, so they need no static allow-lists on providers, resource types, provider-block keys, file reads, module sources or version pins. Those findings become warnings in the compatibility report and on findings, not blockers.
- **Hard blocks (the only ones):**
  1. Agents never receive credentials, state contents or mutation rights.
  2. Restore AWS applies only the saved plan that passed the gate.
  3. That plan touches only the resources the engineer selected, with no delete or replace of an existing resource, and the state is unchanged since the selection. (Re-creating a deleted selected resource is allowed.)
  4. An agent-authored PR diff may not add provisioners, `external` or `http` data sources, new providers, or new module sources. The check is on the diff only, not the whole repository.
  5. The PR policy-gate result is bound to its head and base commits.
- **Plan credentials:** the plan role is read-only. Ballast does not narrow it further with a per-service session policy unless the operator opts in.
- **Everything else** that used to block becomes information on the finding, on the PR check, or in the compatibility report.
- **Stale evidence never blocks an engineer (product owner, 2026-12-11).** Scanning and starting a fix are routine for any engineer or team. If a finding's scan predates the target's current settings (rebind, re-verify, new lockfile, new commit), Ballast records why, re-scans with the current settings itself, and continues the engineer's choice when the selected drift is unchanged. If the drift changed, the engineer is asked to choose again. The only operational block is a fix that is already running or waiting for the same finding or state.

- **Repository decisions (product owner, 2026-12-11):** every open item across the repository's targets must be Restore AWS, Update IaC or Defer before submission. Updates share one branch and PR by default. Engineer-approved `pr_group=root` targets open one PR per root directory, with all its workspaces together. CI proposes this only for a separate deploy unit. Patches touching the same file automatically combine their groups, recorded in the audit and result. Every PR has independent approvals and a publication journal. Same-resource restores wait only for their group's PR. A batch stays active until every PR and restore finishes. Restores run once per state workspace.
- A restore on the same resource as an update waits for merge, then Ballast refreshes evidence and continues it automatically only if the selected drift still matches. Restores on other resources can run immediately alongside the PR.

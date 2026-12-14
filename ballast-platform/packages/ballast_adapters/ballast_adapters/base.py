"""EngineAdapter protocol and engine-neutral execution/discovery types."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any, Callable, Literal, Protocol

from ballast_policy.changeset import ChangeSet, EngineKind, StateSnapshot, UnitIdentity
from ballast_policy.compatibility import CompatibilityReport


@dataclass(frozen=True)
class RepoTree:
    """Revision-pinned read-only view of a repository (GitHub Tree API or local git checkout)."""

    repo: str
    branch: str
    revision: str
    files: frozenset[str]
    local_dir: Path | None = None
    reader: Callable[[str], str] | None = field(default=None, repr=False, compare=False)

    def can_read_text(self) -> bool:
        return self.local_dir is not None or self.reader is not None

    def read_text(self, rel_path: str, *, max_bytes: int = 524_288) -> str:
        """Bounded safe file read from local_dir or injected reader callback."""
        norm = rel_path.replace("\\", "/").removeprefix("./")
        posix = PurePosixPath(norm)
        if not norm or posix.is_absolute() or ".." in posix.parts:
            raise ValueError(f"Unsafe repository path: {rel_path!r}")
        norm = posix.as_posix()
        if norm not in self.files:
            raise FileNotFoundError(f"File not in repository tree: {rel_path!r}")
        if self.reader is not None:
            content = self.reader(norm)
            if len(content.encode("utf-8")) > max_bytes:
                raise ValueError(f"File exceeds max_bytes ({max_bytes}): {rel_path!r}")
            return content
        if self.local_dir is None:
            raise RuntimeError("RepoTree has neither local_dir nor reader configured.")
        base = self.local_dir.resolve()
        target = (base / norm).resolve()
        if not target.is_relative_to(base):
            raise ValueError(f"Path escapes repository directory: {rel_path!r}")
        cur = Path(os.path.abspath(base))
        for part in posix.parts:
            cur = cur / part
            if cur.is_symlink():
                raise ValueError(f"Symlink traversal blocked: {rel_path!r}")
        size = target.stat().st_size
        if size > max_bytes:
            raise ValueError(f"File exceeds max_bytes ({max_bytes}): {rel_path!r}")
        return target.read_text(encoding="utf-8")


@dataclass(frozen=True)
class DetectedUnit:
    """Discovery candidate returned by adapter.detect(repo_tree)."""

    engine: EngineKind
    path: str
    suggested_workspace: str
    evidence_files: tuple[str, ...]
    prefill: dict[str, Any] = field(default_factory=dict)
    parent_unit_path: str | None = None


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
    engine_config: dict[str, Any]


@dataclass(frozen=True)
class RevisionSpec:
    """Input to adapter.preview()."""

    commit_sha: str
    mode: Literal["update", "restore"]
    target_addresses: tuple[str, ...] = ()
    baseline_commit_sha: str | None = None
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
    changeset_signature: str
    artifact_digest: str
    local_path: Path | None = None
    remote_ref: str | None = None
    expires_at: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class PreviewResult:
    changeset: ChangeSet
    artifact: ReviewedArtifact | None = None
    baseline_changeset: ChangeSet | None = None


@dataclass(frozen=True)
class ApplyResult:
    succeeded: bool
    post_state: StateSnapshot
    applied_addresses: tuple[str, ...]
    engine_run_ref: str | None = None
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
    shared_path_consumers: dict[str, tuple[str, ...]]
    trust_boundary_violations: tuple[str, ...]
    scoped_paths: frozenset[str]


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
    requires_code_sandbox: bool
    supports_existing_runner: bool


@dataclass
class ExecutionContext:
    """Runner workspace enforcing strict separation between zero-cred prep and STS execution."""

    repo_dir: Path
    work_dir: Path
    out_dir: Path
    aws_credentials_active: bool
    timeout_seconds: int = 900
    approved_module_namespaces: frozenset[str] | None = None
    secret_env_refs: dict[str, str] = field(default_factory=dict)
    metadata: dict[str, Any] = field(default_factory=dict)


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

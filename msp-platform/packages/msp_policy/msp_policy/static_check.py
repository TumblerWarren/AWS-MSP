"""Pre-credential static diff & HCL security checks for Terraform patch PRs (stdlib-only)."""

from __future__ import annotations

import json
import re
from pathlib import Path, PurePosixPath
from typing import Iterable

ALLOWED_PATCH_EXTENSIONS: frozenset[str] = frozenset({".tf", ".tfvars", ".json", ".tftpl"})

_DISALLOWED_HCL_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("backend_block", re.compile(r'^\s*backend\s+"', re.IGNORECASE)),
    ("local_exec", re.compile(r'provisioner\s+"(?:local-exec|remote-exec)"', re.IGNORECASE)),
    ("external_data_source", re.compile(r'data\s+"external"\s+"', re.IGNORECASE)),
    ("provider_block", re.compile(r'^\s*provider\s+"[A-Za-z0-9_-]+"', re.IGNORECASE)),
    ("remote_module_source", re.compile(r'^\s*source\s*=\s*"(?!\.\.?/)[^"]+"', re.IGNORECASE)),
)


def _strip_hcl_comment(line: str) -> str:
    s = line.lstrip()
    if s.startswith("#") or s.startswith("//"):
        return ""
    return line


def adoption_suppression_errors(content: str, rel_path: str) -> list[str]:
    """Block bot PR edits to overrides or Terraform files with drift suppression."""
    filename = PurePosixPath(rel_path).name
    if filename in ("override.tf", "override.tf.json") or filename.endswith(("_override.tf", "_override.tf.json")):
        return [f"Reconciliation cannot change a Terraform override file: {rel_path}"]
    if filename.endswith(".tf.json") and content:
        try:
            content = json.dumps(json.loads(content))
        except ValueError:
            return [f"Invalid JSON Terraform configuration: {rel_path}"]
    if filename.endswith((".tf", ".tf.json")) and re.search(r"\bignore_changes\b", content):
        return [f"Reconciliation cannot change a Terraform file containing ignore_changes: {rel_path}"]
    return []


def scan_hcl_content(content: str, rel_path: str) -> list[str]:
    """Return error reasons if added HCL/JSON lines introduce disallowed constructs."""
    errors: list[str] = []
    suffix = Path(rel_path).suffix.lower()
    if suffix not in ALLOWED_PATCH_EXTENSIONS:
        errors.append(f"Disallowed file extension in {rel_path}")
        return errors

    if rel_path.endswith(".tf.json"):
        for pat_name, rx in _DISALLOWED_HCL_PATTERNS:
            if pat_name == "provider_block" and '"provider"' in content:
                errors.append(f"Disallowed provider override in {rel_path}")
            elif pat_name == "backend_block" and '"backend"' in content:
                errors.append(f"Disallowed backend configuration in {rel_path}")
            elif pat_name == "local_exec" and ("local-exec" in content or "remote-exec" in content):
                errors.append(f"Disallowed provisioner in {rel_path}")
            elif pat_name == "external_data_source" and '"external"' in content:
                errors.append(f"Disallowed external data source in {rel_path}")
        return errors

    if suffix == ".tf":
        in_block_comment = False
        for raw_line in content.splitlines():
            stripped = raw_line.strip()
            if "/*" in stripped:
                in_block_comment = True
            if in_block_comment:
                if "*/" in stripped:
                    in_block_comment = False
                continue
            code = _strip_hcl_comment(raw_line)
            if not code:
                continue
            for pat_name, rx in _DISALLOWED_HCL_PATTERNS:
                if rx.search(code):
                    errors.append(f"Disallowed HCL construct ({pat_name}) in {rel_path}: {stripped[:80]}")
    return errors


def validate_changed_paths(
    paths: Iterable[str],
    *,
    allowed_roots: Iterable[str],
    work_dir: Path | None = None,
) -> dict[str, list[str]]:
    """Validate changed repo-relative paths against root containment, symlinks, and extensions."""
    errors: list[str] = []
    warnings: list[str] = []
    roots = [PurePosixPath(r.strip("/")) for r in allowed_roots if r.strip("/")]

    for rel in sorted(set(paths)):
        norm = rel.replace("\\", "/").strip("/")
        p = PurePosixPath(norm)
        if not norm or ".." in p.parts:
            errors.append(f"Invalid path traversal: {rel}")
            continue
        if p.parts[0] in (".github", "scripts"):
            errors.append(f"Bot PRs may not modify workflow or script files: {rel}")
            continue
        if p.suffix.lower() not in ALLOWED_PATCH_EXTENSIONS:
            errors.append(f"Unsupported file type '{p.suffix}' for {rel}; allowed: {sorted(ALLOWED_PATCH_EXTENSIONS)}")
            continue
        if not roots or not any(p.is_relative_to(r) for r in roots):
            errors.append(f"Changed file outside approved Terraform root(s): {rel}")
            continue
        if norm.endswith(".tf.json"):
            warnings.append(f"JSON Terraform override/config touched: {rel}")
        elif norm.endswith(".auto.tfvars") or norm.endswith(".auto.tfvars.json"):
            warnings.append(f"Auto-loaded tfvars touched (stack-wide impact): {rel}")

        if work_dir is not None:
            base_resolved = work_dir.resolve()
            cur = work_dir
            symlink_hit = False
            for part in p.parts:
                cur = cur / part
                if cur.is_symlink():
                    errors.append(f"Symlink detected in path {rel} ({part})")
                    symlink_hit = True
                    break
            if not symlink_hit and cur.exists():
                resolved_file = cur.resolve()
                matched_root = next((r for r in roots if p.is_relative_to(r)), None)
                if matched_root:
                    expected_root = (base_resolved / matched_root).resolve()
                    try:
                        resolved_file.relative_to(expected_root)
                    except ValueError:
                        errors.append(f"Resolved path escapes Terraform root: {rel}")
                if not cur.is_file():
                    errors.append(f"Changed target is not a regular file: {rel}")

    return {"errors": errors, "warnings": warnings}


def _collect_git_diff_entries(
    base_sha: str,
    head_sha: str,
    *,
    repo_dir: Path | None = None,
) -> tuple[list[tuple[str, str]], list[str]]:
    import subprocess

    git_prefix = ["git"] if repo_dir is None else ["git", "-C", str(repo_dir)]
    raw_out = subprocess.check_output(
        [*git_prefix, "diff", "--no-renames", "--raw", "-z", f"{base_sha}..{head_sha}"],
        text=True,
    )
    tokens = [t for t in raw_out.split("\0") if t != ""]
    entries: list[tuple[str, str]] = []
    errors: list[str] = []
    i = 0
    while i + 1 < len(tokens):
        meta = tokens[i]
        rel = tokens[i + 1]
        i += 2
        parts = meta.lstrip(":").split()
        status = parts[4] if len(parts) >= 5 else "M"
        entries.append((rel, status))
        if len(parts) >= 2:
            new_mode = parts[1]
            if new_mode == "120000":
                errors.append(f"Symlink file mode forbidden in PR: {rel}")
            elif new_mode == "160000":
                errors.append(f"Git submodule / gitlink mode forbidden in PR: {rel}")
            elif new_mode == "100755":
                errors.append(f"Executable file mode (100755) forbidden in Terraform PR: {rel}")
    return entries, errors


def _read_git_blob_at(head_sha: str, rel: str, *, repo_dir: Path | None = None) -> str:
    import subprocess

    git_prefix = ["git"] if repo_dir is None else ["git", "-C", str(repo_dir)]
    proc = subprocess.run(
        [*git_prefix, "show", f"{head_sha}:{rel}"],
        capture_output=True,
        text=True,
        check=False,
    )
    return proc.stdout if proc.returncode == 0 else ""


def run_git_static_check(
    base_sha: str,
    head_sha: str,
    *,
    allowed_roots: Iterable[str],
    repo_dir: Path | None = None,
    protect_adoption: bool = False,
) -> dict[str, list[str]]:
    """Run pre-credential static git diff verification scanning FULL file contents at head_sha."""
    entries, errors = _collect_git_diff_entries(base_sha, head_sha, repo_dir=repo_dir)
    changed_paths = [rel for rel, _ in entries]
    deleted_paths = {rel for rel, status in entries if status.startswith("D")}

    path_res = validate_changed_paths(changed_paths, allowed_roots=allowed_roots, work_dir=repo_dir)
    errors.extend(path_res["errors"])
    warnings = list(path_res["warnings"])

    for rel in changed_paths:
        content = _read_git_blob_at(head_sha, rel, repo_dir=repo_dir)
        if protect_adoption:
            base_content = _read_git_blob_at(base_sha, rel, repo_dir=repo_dir)
            errors.extend(dict.fromkeys(
                adoption_suppression_errors(base_content, rel) + adoption_suppression_errors(content, rel)
            ))
        if rel in deleted_paths:
            continue
        norm = rel.replace("\\", "/")
        if norm.endswith(".terraform.lock.hcl"):
            errors.append(f"Modifying provider lockfile forbidden in bot PR: {rel}")
            continue
        if content:
            errors.extend(scan_hcl_content(content, rel))

    return {"errors": errors, "warnings": warnings, "changed_paths": changed_paths}


def scan_pr_security_full(
    base_sha: str,
    head_sha: str,
    *,
    repo_dir: Path | None = None,
) -> dict[str, list[str]]:
    """Pre-credential security check for human PRs inspecting FULL changed TF files at head_sha."""
    entries, errors = _collect_git_diff_entries(base_sha, head_sha, repo_dir=repo_dir)
    changed_paths = [rel for rel, _ in entries]
    deleted_paths = {rel for rel, status in entries if status.startswith("D")}
    warnings: list[str] = []

    for rel in changed_paths:
        norm = rel.replace("\\", "/")
        if norm.endswith(".terraform.lock.hcl"):
            errors.append(f"Modifying .terraform.lock.hcl requires manual review outside pre-credential plan: {rel}")
            continue
        if rel in deleted_paths or not (norm.endswith(".tf") or norm.endswith(".tf.json")):
            continue
        content = _read_git_blob_at(head_sha, rel, repo_dir=repo_dir)
        if not content:
            continue
        for err in scan_hcl_content(content, rel):
            if any(
                tag in err
                for tag in ("local_exec", "external_data_source", "backend_block", "provider_block", "provisioner", "external", "backend", "provider")
            ):
                errors.append(err)

    return {"errors": errors, "warnings": warnings, "changed_paths": changed_paths}

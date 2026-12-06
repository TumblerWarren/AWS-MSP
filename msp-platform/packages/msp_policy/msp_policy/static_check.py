"""Pre-credential static diff & HCL security checks for Terraform patch PRs (stdlib-only)."""

from __future__ import annotations

import json
import re
from pathlib import Path, PurePosixPath
from typing import Any, Iterable

from .coverage import is_pinned_registry_module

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


_EXECUTION_RISK_TAGS: tuple[str, ...] = (
    "local_exec",
    "external_data_source",
    "provisioner",
    "external",
    "Invalid JSON",
)


def _normalize_dirs(dirs: Iterable[str]) -> list[PurePosixPath]:
    out: list[PurePosixPath] = []
    for raw_dir in dirs:
        raw = raw_dir.replace("\\", "/").strip()
        if raw in (".", "./"):
            out.append(PurePosixPath("."))
        elif raw.strip("/"):
            out.append(PurePosixPath(raw.strip("/")))
    return out


def _path_in_dirs(rel: str, dirs: list[PurePosixPath]) -> bool:
    norm = rel.replace("\\", "/").strip("/")
    if not norm:
        return False
    p = PurePosixPath(norm)
    return any((p.parent == d if d == PurePosixPath(".") else p.is_relative_to(d)) for d in dirs)


def _extract_trust_boundary_blocks(content: str, rel_path: str) -> tuple[list[Any], list[Any], list[tuple[str, str, str]]] | None:
    if not content.strip():
        return [], [], []
    if rel_path.endswith(".tf.json"):
        try:
            data = json.loads(content)
        except Exception as exc:
            raise ValueError(f"Invalid JSON Terraform configuration: {rel_path}") from exc
    else:
        try:
            import hcl2
        except ImportError:
            return None
        try:
            data = hcl2.loads(content)
        except Exception as exc:
            raise ValueError(f"Invalid HCL Terraform configuration: {rel_path}") from exc
    if not isinstance(data, dict):
        raise ValueError(f"Invalid Terraform configuration structure: {rel_path}")

    backend_blocks: list[Any] = []
    provider_blocks: list[Any] = []
    remote_modules: list[tuple[str, str, str]] = []
    terraform = data.get("terraform", [])
    for block in terraform if isinstance(terraform, list) else [terraform]:
        if not isinstance(block, dict):
            continue
        for field in ("backend", "cloud"):
            if field in block:
                backend_blocks.append({field: block[field]})
        if "required_providers" in block:
            provider_blocks.append({"required_providers": block["required_providers"]})
    providers = data.get("provider", [])
    provider_blocks.extend(providers if isinstance(providers, list) else [providers])
    modules = data.get("module", [])
    for block in modules if isinstance(modules, list) else [modules]:
        if not isinstance(block, dict):
            continue
        for mod_name, conf in block.items():
            confs = conf if isinstance(conf, list) else [conf]
            for entry in confs:
                if not isinstance(entry, dict):
                    raise ValueError(f"Invalid Terraform module block for {mod_name} in {rel_path}")
                src = entry.get("source")
                if not isinstance(src, str) or not src.startswith(("./", "../")):
                    ver = entry.get("version")
                    remote_modules.append((str(mod_name), str(src or ""), str(ver or "")))
    remote_modules.sort()
    return backend_blocks, provider_blocks, remote_modules


def _strip_hcl_block_comments(content: str) -> str:
    """Replace HCL /* ... */ comments outside strings, #/ // comments, and heredocs while keeping line structure."""
    out: list[str] = []
    i = 0
    n = len(content)
    in_string = False
    in_comment = False
    heredoc_tag: str | None = None
    heredoc_indented = False
    heredoc_re = re.compile(r"<<(-?)([A-Za-z_][A-Za-z0-9_-]*)[ \t]*\r?\n")

    while i < n:
        ch = content[i]
        nxt = content[i + 1] if i + 1 < n else ""
        if heredoc_tag is not None:
            nl = content.find("\n", i)
            line = content[i:] if nl == -1 else content[i : nl + 1]
            out.append(line)
            trimmed = line.rstrip("\r\n")
            if (trimmed.lstrip(" \t") if heredoc_indented else trimmed) == heredoc_tag:
                heredoc_tag = None
            i = n if nl == -1 else nl + 1
            continue
        if in_comment:
            if ch == "*" and nxt == "/":
                in_comment = False
                out.append("  ")
                i += 2
            else:
                out.append("\n" if ch == "\n" else " ")
                i += 1
            continue
        if in_string:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(nxt)
                i += 2
                continue
            if ch == '"':
                in_string = False
            i += 1
            continue
        if ch == "#" or (ch == "/" and nxt == "/"):
            nl = content.find("\n", i)
            line = content[i:] if nl == -1 else content[i : nl + 1]
            out.append(line)
            i = n if nl == -1 else nl + 1
            continue
        if ch == "<" and nxt == "<":
            m = heredoc_re.match(content, i)
            if m:
                heredoc_indented = bool(m.group(1))
                heredoc_tag = m.group(2)
                out.append(m.group(0))
                i = m.end()
                continue
        if ch == '"':
            in_string = True
            out.append(ch)
            i += 1
            continue
        if ch == "/" and nxt == "*":
            in_comment = True
            out.append("  ")
            i += 2
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _iter_json_dicts(obj: Any) -> Iterable[dict[str, Any]]:
    if isinstance(obj, dict):
        yield obj
        for value in obj.values():
            yield from _iter_json_dicts(value)
    elif isinstance(obj, list):
        for item in obj:
            yield from _iter_json_dicts(item)


def scan_hcl_content(content: str, rel_path: str, *, include_trust_boundary: bool = True) -> list[str]:
    """Return error reasons if added HCL/JSON lines introduce disallowed constructs."""
    errors: list[str] = []
    suffix = Path(rel_path).suffix.lower()
    if suffix not in ALLOWED_PATCH_EXTENSIONS:
        errors.append(f"Disallowed file extension in {rel_path}")
        return errors

    if rel_path.endswith(".tf.json"):
        try:
            data = json.loads(content) if content.strip() else {}
        except ValueError:
            return [f"Invalid JSON Terraform configuration: {rel_path}"]
        if not isinstance(data, dict):
            return [f"Invalid JSON Terraform configuration: {rel_path}"]
        for node in _iter_json_dicts(data):
            if "provisioner" in node:
                prov = node["provisioner"]
                prov_list = prov if isinstance(prov, list) else [prov]
                for pblock in prov_list:
                    if isinstance(pblock, dict) and ("local-exec" in pblock or "remote-exec" in pblock):
                        errors.append(f"Disallowed provisioner in {rel_path}")
                    else:
                        errors.append(f"Disallowed provisioner in {rel_path}")
            data_blocks = node.get("data")
            if data_blocks is not None:
                for dblock in (data_blocks if isinstance(data_blocks, list) else [data_blocks]):
                    if isinstance(dblock, dict) and "external" in dblock:
                        errors.append(f"Disallowed external data source in {rel_path}")
        if include_trust_boundary:
            if "provider" in data:
                errors.append(f"Disallowed provider override in {rel_path}")
            tf_blocks = data.get("terraform")
            for tblock in (tf_blocks if isinstance(tf_blocks, list) else [tf_blocks]):
                if isinstance(tblock, dict):
                    if "backend" in tblock or "cloud" in tblock:
                        errors.append(f"Disallowed backend configuration in {rel_path}")
                    if "required_providers" in tblock:
                        errors.append(f"Disallowed required_providers override in {rel_path}")
            mod_blocks = data.get("module")
            for mblock in (mod_blocks if isinstance(mod_blocks, list) else [mod_blocks]):
                if not isinstance(mblock, dict):
                    continue
                for conf in mblock.values():
                    for entry in (conf if isinstance(conf, list) else [conf]):
                        src = entry.get("source") if isinstance(entry, dict) else None
                        if not isinstance(src, str) or not src.startswith(("./", "../")):
                            errors.append(f"Disallowed remote module source in {rel_path}")
        return list(dict.fromkeys(errors))

    if suffix == ".tf":
        cleaned = _strip_hcl_block_comments(content)
        for raw_line in cleaned.splitlines():
            stripped = raw_line.strip()
            code = _strip_hcl_comment(raw_line)
            if not code.strip():
                continue
            for pat_name, rx in _DISALLOWED_HCL_PATTERNS:
                if not include_trust_boundary and pat_name in ("backend_block", "provider_block", "remote_module_source"):
                    continue
                if rx.search(code):
                    errors.append(f"Disallowed HCL construct ({pat_name}) in {rel_path}: {stripped[:80]}")
        try:
            import hcl2
        except ImportError:
            hcl2 = None  # type: ignore[assignment]
        if hcl2 is not None and content.strip():
            try:
                ast_doc = hcl2.loads(content)
            except Exception:
                ast_doc = None
            if isinstance(ast_doc, dict):
                for node in _iter_json_dicts(ast_doc):
                    if "provisioner" in node:
                        errors.append(f"Disallowed provisioner in {rel_path}")
                    data_blocks = node.get("data")
                    if data_blocks is not None:
                        for dblock in (data_blocks if isinstance(data_blocks, list) else [data_blocks]):
                            if isinstance(dblock, dict) and "external" in dblock:
                                errors.append(f"Disallowed external data source in {rel_path}")
    return list(dict.fromkeys(errors))


def validate_changed_paths(
    paths: Iterable[str],
    *,
    allowed_roots: Iterable[str],
    work_dir: Path | None = None,
) -> dict[str, list[str]]:
    """Validate changed repo-relative paths against root containment, symlinks, and extensions."""
    errors: list[str] = []
    warnings: list[str] = []
    roots: list[PurePosixPath] = []
    for raw_root in allowed_roots:
        norm_root = raw_root.replace("\\", "/").strip()
        if norm_root in (".", "./"):
            roots.append(PurePosixPath("."))
        elif norm_root.strip("/"):
            roots.append(PurePosixPath(norm_root.strip("/")))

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
        if not roots or not any((p.parent == r if r == PurePosixPath(".") else p.is_relative_to(r)) for r in roots):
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
                matched_root = next((r for r in roots if (p.parent == r if r == PurePosixPath(".") else p.is_relative_to(r))), None)
                if matched_root:
                    expected_root = (base_resolved / matched_root).resolve()
                    try:
                        resolved_file.relative_to(expected_root)
                    except ValueError:
                        errors.append(f"Resolved path escapes Terraform root: {rel}")
                if not cur.is_file():
                    errors.append(f"Changed target is not a regular file: {rel}")

    return {"errors": errors, "warnings": warnings}


def _mode_error(mode: str, rel: str) -> str | None:
    if mode == "120000":
        return f"Symlink file mode forbidden in PR: {rel}"
    if mode == "160000":
        return f"Git submodule / gitlink mode forbidden in PR: {rel}"
    if mode == "100755":
        return f"Executable file mode (100755) forbidden in Terraform PR: {rel}"
    return None


def _collect_git_diff_entries(
    base_sha: str,
    head_sha: str,
    *,
    repo_dir: Path | None = None,
    scoped_dirs: Iterable[str] | None = None,
) -> tuple[list[tuple[str, str]], list[str]]:
    import subprocess

    git_prefix = ["git"] if repo_dir is None else ["git", "-C", str(repo_dir)]
    raw_out = subprocess.check_output(
        [*git_prefix, "diff", "--no-renames", "--raw", "-z", f"{base_sha}..{head_sha}"],
        text=True,
        encoding="utf-8",
    )
    normalized_dirs = _normalize_dirs(scoped_dirs) if scoped_dirs is not None else None
    tokens = [t for t in raw_out.split("\0") if t != ""]
    entries: list[tuple[str, str]] = []
    errors: list[str] = []
    i = 0
    while i + 1 < len(tokens):
        meta = tokens[i]
        rel = tokens[i + 1]
        i += 2
        if normalized_dirs is not None and not _path_in_dirs(rel, normalized_dirs):
            continue
        parts = meta.lstrip(":").split()
        status = parts[4] if len(parts) >= 5 else "M"
        entries.append((rel, status))
        if len(parts) >= 2:
            err = _mode_error(parts[1], rel)
            if err:
                errors.append(err)
    return entries, errors


def _list_git_tf_files_in_dirs(
    head_sha: str,
    dirs: Iterable[str],
    *,
    repo_dir: Path | None = None,
) -> tuple[list[str], list[str]]:
    import subprocess

    normalized_dirs = _normalize_dirs(dirs)
    if not normalized_dirs:
        return [], []
    git_prefix = ["git"] if repo_dir is None else ["git", "-C", str(repo_dir)]
    raw_out = subprocess.check_output(
        [*git_prefix, "ls-tree", "-rz", "--full-tree", head_sha],
        text=True,
        encoding="utf-8",
    )
    files: list[str] = []
    errors: list[str] = []
    for record in filter(None, raw_out.split("\0")):
        metadata, rel = record.split("\t", 1)
        if not _path_in_dirs(rel, normalized_dirs):
            continue
        mode = metadata.split()[0]
        err = _mode_error(mode, rel)
        if err:
            errors.append(err)
        p = PurePosixPath(rel)
        if not p.name.startswith(".") and rel.endswith((".tf", ".tf.json")):
            files.append(rel)
    return files, errors


def _read_git_blob_at(head_sha: str, rel: str, *, repo_dir: Path | None = None) -> str:
    import subprocess

    git_prefix = ["git"] if repo_dir is None else ["git", "-C", str(repo_dir)]
    proc = subprocess.run(
        [*git_prefix, "show", f"{head_sha}:{rel}"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )
    return proc.stdout if proc.returncode == 0 else ""


def _trust_boundary_change_errors(
    base_sha: str,
    head_sha: str,
    rel: str,
    head_content: str,
    *,
    repo_dir: Path | None = None,
) -> list[str]:
    base_content = _read_git_blob_at(base_sha, rel, repo_dir=repo_dir)
    try:
        base_blocks = _extract_trust_boundary_blocks(base_content, rel)
        head_blocks = _extract_trust_boundary_blocks(head_content, rel)
    except ValueError:
        return [f"Unable to parse Terraform configuration for security check in {rel}"]
    if base_blocks is None or head_blocks is None:
        return [
            err for err in scan_hcl_content(head_content, rel, include_trust_boundary=True)
            if any(tag in err for tag in ("backend_block", "provider_block", "remote_module_source", "backend", "provider"))
        ]
    if base_blocks[:2] != head_blocks[:2]:
        return [f"Disallowed backend or provider configuration change in {rel}"]
    if base_blocks[2] != head_blocks[2]:
        return [f"Disallowed remote module source or version change in {rel}"]
    for mod_name, source, version in head_blocks[2]:
        if not is_pinned_registry_module(source, version):
            return [f"Disallowed unpinned or non-registry remote module ({mod_name}) in {rel}"]
    return []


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
            errors.extend(scan_hcl_content(content, rel, include_trust_boundary=False))
        if norm.endswith((".tf", ".tf.json")):
            errors.extend(_trust_boundary_change_errors(base_sha, head_sha, rel, content, repo_dir=repo_dir))

    if protect_adoption:
        all_tf, _ = _list_git_tf_files_in_dirs(head_sha, allowed_roots, repo_dir=repo_dir)
        scanned = {rel.replace("\\", "/") for rel in changed_paths}
        for rel in all_tf:
            if rel.replace("\\", "/") in scanned:
                continue
            head_tf = _read_git_blob_at(head_sha, rel, repo_dir=repo_dir)
            base_tf = _read_git_blob_at(base_sha, rel, repo_dir=repo_dir)
            for err in adoption_suppression_errors(base_tf, rel) + adoption_suppression_errors(head_tf, rel):
                if err not in errors:
                    errors.append(err)

    return {"errors": errors, "warnings": warnings, "changed_paths": changed_paths}


def scan_pr_security_full(
    base_sha: str,
    head_sha: str,
    *,
    repo_dir: Path | None = None,
    scoped_dirs: Iterable[str] | None = None,
    extra_scan_dirs: Iterable[str] | None = None,
    check_immutable_blocks: bool = True,
) -> dict[str, list[str]]:
    """Pre-credential security check for human PRs inspecting FULL changed TF files at head_sha."""
    entries, errors = _collect_git_diff_entries(
        base_sha,
        head_sha,
        repo_dir=repo_dir,
        scoped_dirs=scoped_dirs,
    )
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
        if content:
            for err in scan_hcl_content(content, rel, include_trust_boundary=False):
                if any(tag in err for tag in _EXECUTION_RISK_TAGS):
                    errors.append(err)
        if check_immutable_blocks:
            errors.extend(_trust_boundary_change_errors(base_sha, head_sha, rel, content, repo_dir=repo_dir))

    if extra_scan_dirs:
        extra_files, mode_errors = _list_git_tf_files_in_dirs(head_sha, extra_scan_dirs, repo_dir=repo_dir)
        errors.extend(mode_errors)
        scanned = {rel.replace("\\", "/") for rel in changed_paths}
        for rel in extra_files:
            if rel.replace("\\", "/") in scanned:
                continue
            content = _read_git_blob_at(head_sha, rel, repo_dir=repo_dir)
            if content:
                for err in scan_hcl_content(content, rel, include_trust_boundary=False):
                    if any(tag in err for tag in _EXECUTION_RISK_TAGS):
                        errors.append(err)

    return {"errors": errors, "warnings": warnings, "changed_paths": changed_paths}

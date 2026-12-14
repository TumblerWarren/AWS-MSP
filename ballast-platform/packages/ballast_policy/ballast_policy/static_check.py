"""Pre-credential static diff & HCL security checks for Terraform patch PRs (stdlib-only)."""

from __future__ import annotations

import json
import re
from collections import Counter
from pathlib import Path, PurePosixPath
from typing import Any, Iterable

from .coverage import is_approved_remote_module, is_pinned_registry_module

ALLOWED_PATCH_EXTENSIONS: frozenset[str] = frozenset({".tf", ".tofu", ".tfvars", ".json", ".tftpl", ".hcl"})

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


def _override_file_errors(rel_path: str) -> list[str]:
    filename = PurePosixPath(rel_path).name
    if filename in ("override.tf", "override.tf.json", "override.tofu", "override.tofu.json") or filename.endswith(
        ("_override.tf", "_override.tf.json", "_override.tofu", "_override.tofu.json")
    ):
        return [f"Reconciliation cannot change a Terraform override file: {rel_path}"]
    return []


def _parse_tf_ast(content: str, rel_path: str) -> dict[str, Any] | None:
    if not content.strip():
        return {}
    if rel_path.endswith((".tf.json", ".tofu.json")):
        try:
            data = json.loads(content)
        except Exception as exc:
            raise ValueError(f"Invalid JSON Terraform configuration: {rel_path}") from exc
    elif rel_path.endswith((".tf", ".tofu")):
        try:
            import hcl2
        except ImportError:
            return None
        try:
            data = hcl2.loads(_strip_hcl_block_comments(content))
        except Exception as exc:
            raise ValueError(f"Invalid HCL Terraform configuration: {rel_path}") from exc
    else:
        return {}
    if not isinstance(data, dict):
        raise ValueError(f"Invalid Terraform configuration structure: {rel_path}")
    return data


def _strip_hcl_interp(raw: str) -> str:
    s = raw.strip()
    if s.startswith("${") and s.endswith("}"):
        return s[2:-1].strip()
    return s


def _normalize_ignore_changes(raw: Any) -> Any:
    if raw is None:
        return None
    if isinstance(raw, str):
        norm = _strip_hcl_interp(raw)
        if norm == "all":
            return "ALL"
        return ("OPAQUE", norm)
    if isinstance(raw, list):
        items: set[str] = set()
        for item in raw:
            if isinstance(item, str):
                norm = _strip_hcl_interp(item)
                if norm == "all":
                    return "ALL"
                if norm:
                    items.add(norm)
            else:
                items.add(json.dumps(item, sort_keys=True, default=str))
        return frozenset(items)
    return ("OPAQUE", json.dumps(raw, sort_keys=True, default=str))


def _merge_ignore_changes(left: Any, right: Any) -> Any:
    if left is None:
        return right
    if right is None:
        return left
    if left == "ALL" or right == "ALL":
        return "ALL"
    if isinstance(left, frozenset) and isinstance(right, frozenset):
        return left | right
    return ("OPAQUE", json.dumps([left, right], sort_keys=True, default=str))


def _record_lifecycle_blocks(
    specs: dict[str, dict[str, Any]], key: str, raw_lifecycle: Any
) -> None:
    blocks = raw_lifecycle if isinstance(raw_lifecycle, list) else [raw_lifecycle]
    entry = specs.setdefault(key, {"ignore_changes": None, "prevent_destroy": False})
    for block in blocks:
        if not isinstance(block, dict):
            continue
        if "ignore_changes" in block:
            ic = _normalize_ignore_changes(block["ignore_changes"])
            entry["ignore_changes"] = _merge_ignore_changes(entry["ignore_changes"], ic)
        if block.get("prevent_destroy") is True:
            entry["prevent_destroy"] = True


def _extract_lifecycle_specs(data: dict[str, Any]) -> dict[str, dict[str, Any]]:
    specs: dict[str, dict[str, Any]] = {}
    resources = data.get("resource")
    if resources is not None:
        res_blocks = resources if isinstance(resources, list) else [resources]
        for rblock in res_blocks:
            if not isinstance(rblock, dict):
                continue
            for rtype, instances in rblock.items():
                if not isinstance(instances, dict):
                    continue
                for rname, raw_body in instances.items():
                    bodies = raw_body if isinstance(raw_body, list) else [raw_body]
                    for body in bodies:
                        if isinstance(body, dict) and "lifecycle" in body:
                            _record_lifecycle_blocks(specs, f"resource.{rtype}.{rname}", body["lifecycle"])

    def _walk_non_resource(node: Any, path: str) -> None:
        if isinstance(node, dict):
            for k, v in node.items():
                if k == "resource":
                    continue
                if k == "lifecycle":
                    _record_lifecycle_blocks(specs, f"{path}.lifecycle" if path else "lifecycle", v)
                else:
                    _walk_non_resource(v, f"{path}.{k}" if path else str(k))
        elif isinstance(node, list):
            for idx, item in enumerate(node):
                _walk_non_resource(item, f"{path}[{idx}]")

    _walk_non_resource(data, "")
    return specs


def _ignore_changes_widened(base_ic: Any, head_ic: Any) -> bool:
    if head_ic is None:
        return False
    if isinstance(head_ic, frozenset) and not head_ic:
        return False
    if base_ic is None:
        return True
    if head_ic == "ALL":
        return base_ic != "ALL"
    if base_ic == "ALL":
        return False
    if isinstance(base_ic, frozenset) and isinstance(head_ic, frozenset):
        for item in head_ic:
            if item in base_ic:
                continue
            if any(item.startswith((b + ".", b + "[")) for b in base_ic):
                continue
            return True
        return False
    return head_ic != base_ic


def lifecycle_diff_errors(base_content: str, head_content: str, rel_path: str) -> list[str]:
    """Compare base vs head AST to block newly added/widened ignore_changes, overrides, and removed prevent_destroy."""
    override_errs = _override_file_errors(rel_path)
    if override_errs:
        return override_errs
    filename = PurePosixPath(rel_path).name
    if not filename.endswith((".tf", ".tf.json", ".tofu", ".tofu.json")):
        return []
    try:
        base_ast = _parse_tf_ast(base_content, rel_path) if base_content.strip() else {}
        head_ast = _parse_tf_ast(head_content, rel_path) if head_content.strip() else {}
    except ValueError as exc:
        return [str(exc)]
    if base_ast is None or head_ast is None:
        return adoption_suppression_errors(head_content, rel_path)

    base_specs = _extract_lifecycle_specs(base_ast)
    head_specs = _extract_lifecycle_specs(head_ast)
    errors: list[str] = []
    for key, head_spec in sorted(head_specs.items()):
        base_spec = base_specs.get(key, {"ignore_changes": None, "prevent_destroy": False})
        if _ignore_changes_widened(base_spec["ignore_changes"], head_spec["ignore_changes"]):
            errors.append(f"PR adds or widens lifecycle.ignore_changes in {rel_path} ({key})")
    for key, base_spec in sorted(base_specs.items()):
        if base_spec["prevent_destroy"]:
            head_spec = head_specs.get(key, {"ignore_changes": None, "prevent_destroy": False})
            if not head_spec["prevent_destroy"]:
                errors.append(f"PR removes or disables lifecycle.prevent_destroy in {rel_path} ({key})")
    return errors


def adoption_suppression_errors(content: str, rel_path: str) -> list[str]:
    """Block bot PR edits to overrides or Terraform files with drift suppression."""
    override_errs = _override_file_errors(rel_path)
    if override_errs:
        return override_errs
    filename = PurePosixPath(rel_path).name
    if not filename.endswith((".tf", ".tf.json", ".tofu", ".tofu.json")) or not content.strip():
        return []
    try:
        ast_doc = _parse_tf_ast(content, rel_path)
    except ValueError:
        return [
            f"Invalid JSON Terraform configuration: {rel_path}"
            if filename.endswith(".tf.json")
            else f"Invalid HCL Terraform configuration: {rel_path}"
        ]
    if ast_doc is not None:
        specs = _extract_lifecycle_specs(ast_doc)
        if any(spec["ignore_changes"] is not None for spec in specs.values()):
            return [f"Reconciliation cannot change a Terraform file containing ignore_changes: {rel_path}"]
        return []
    cleaned = "\n".join(_strip_hcl_comment(line) for line in _strip_hcl_block_comments(content).splitlines())
    if re.search(r"\bignore_changes\b", cleaned):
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
    data = _parse_tf_ast(content, rel_path)
    if data is None:
        return None
    if not data:
        return [], [], []

    backend_blocks: list[Any] = []
    provider_blocks: list[Any] = []
    remote_modules: list[tuple[str, str, str]] = []
    terraform = data.get("terraform", [])
    for block in terraform if isinstance(terraform, list) else [terraform]:
        if not isinstance(block, dict):
            continue
        for field in ("backend", "cloud", "encryption"):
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

    if rel_path.endswith((".tf.json", ".tofu.json")):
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

    if suffix in (".tf", ".tofu"):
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
                    enc_blocks = node.get("encryption")
                    if enc_blocks is not None:
                        for eblock in (enc_blocks if isinstance(enc_blocks, list) else [enc_blocks]):
                            if isinstance(eblock, dict):
                                kps = eblock.get("key_provider") or []
                                for kp in (kps if isinstance(kps, list) else [kps]):
                                    if isinstance(kp, dict):
                                        bad_kps = set(kp) - {"aws_kms", "pbkdf2"}
                                        if bad_kps:
                                            errors.append(
                                                f"Disallowed OpenTofu encryption key_provider {sorted(bad_kps)} in {rel_path}"
                                            )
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
        if not p.name.startswith(".") and rel.endswith((".tf", ".tf.json", ".tofu", ".tofu.json")):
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
    allow_version_ranges: bool = False,
    approved_sources: Iterable[str] | None = None,
    allowed_registries: tuple[str, ...] = ("registry.terraform.io",),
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
        if not (
            is_pinned_registry_module(source, version)
            or is_approved_remote_module(
                source,
                version or None,
                approved_sources=approved_sources,
                allow_version_ranges=allow_version_ranges,
                allowed_registries=allowed_registries,
            )
        ):
            return [f"Disallowed unpinned or non-registry remote module ({mod_name}) in {rel}"]
    return []


def _blocks(value: Any) -> list[dict[str, Any]]:
    return [block for block in (value if isinstance(value, list) else [value]) if isinstance(block, dict)]


def _agent_restricted_blocks(doc: dict[str, Any]) -> Counter[tuple[str, ...]]:
    found: Counter[tuple[str, ...]] = Counter()

    def record(*identity: str) -> None:
        found[identity] += 1

    for block in _blocks(doc.get("provider")):
        for name, body in block.items():
            for entry in _blocks(body):
                record("provider", name, str(entry.get("alias", "")))
    for block in _blocks(doc.get("terraform")):
        for required in _blocks(block.get("required_providers")):
            for name, entry in required.items():
                source = entry.get("source", f"hashicorp/{name}") if isinstance(entry, dict) else f"hashicorp/{name}"
                record("required provider", name, str(source))

    for block in _blocks(doc.get("module")):
        for name, body in block.items():
            for entry in _blocks(body):
                if "source" in entry:
                    record("module source", name, str(entry["source"]))

    def data_sources(value: Any, *scope: str) -> None:
        for block in _blocks(value):
            for provider in ("external", "http"):
                for labels in _blocks(block.get(provider)):
                    for name in labels:
                        record("data source", *scope, provider, name)

    data_sources(doc.get("data"))
    for block in _blocks(doc.get("check")):
        for name, body in block.items():
            for entry in _blocks(body):
                data_sources(entry.get("data"), name)
    for block in _blocks(doc.get("resource")):
        for kind, resources in block.items():
            for labels in _blocks(resources):
                for name, body in labels.items():
                    for entry in _blocks(body):
                        for provisioner in _blocks(entry.get("provisioner")):
                            for provisioner_type in provisioner:
                                record("provisioner", kind, name, provisioner_type)
                        for dynamic in _blocks(entry.get("dynamic")):
                            if "provisioner" in dynamic:
                                record("provisioner", kind, name, "dynamic")
    return found


def _module_versions(doc: dict[str, Any]) -> dict[str, Any]:
    return {name: entry["version"] for block in _blocks(doc.get("module")) for name, body in block.items()
            for entry in _blocks(body) if "version" in entry}


def agent_file_diff(base_content: str, head_content: str, rel: str) -> tuple[list[str], list[str]]:
    """Return forbidden additions and advisory changes in a changed configuration file."""
    review = lifecycle_diff_errors(base_content, head_content, rel)
    if rel.endswith(".terraform.lock.hcl"):
        review.append(f"Provider lockfile changed in {rel}")
    def parse(content: str) -> dict[str, Any] | None:
        try:
            result = _parse_tf_ast(content, rel)
            if result is None:
                review.append(f"HCL parser is unavailable for {rel}")
            return result
        except ValueError as exc:
            review.append(str(exc))
            return None

    base, head = parse(base_content), parse(head_content)
    if head is None:
        return [], list(dict.fromkeys(review))
    base = base or {}
    additions = _agent_restricted_blocks(head) - _agent_restricted_blocks(base)
    # Omit source values, which can contain credentials.
    errors = [
        f"Agent PR adds a {kind} in {rel} ({identity[-1] if kind == 'provisioner' else identity[0]})"
        for kind, *identity in additions
    ]
    if base.get("provider") != head.get("provider") and not any(kind == "provider" for kind, *_ in additions):
        review.append(f"Terraform provider configuration changed in {rel}")
    if base.get("module") != head.get("module"):
        base_versions = _module_versions(base)
        head_versions = _module_versions(head)
        if base_versions != head_versions:
            review.append(f"Terraform module version changed in {rel}")
    for section in ("backend", "cloud", "encryption"):
        def values(doc: dict[str, Any]) -> list[Any]:
            return [block[section] for block in _blocks(doc.get("terraform")) if section in block]
        if values(base) != values(head):
            review.append(f"Terraform {section} configuration changed in {rel}")
    return list(dict.fromkeys(errors)), review


def run_git_static_check(
    base_sha: str,
    head_sha: str,
    *,
    allowed_roots: Iterable[str],
    repo_dir: Path | None = None,
    protect_adoption: bool = False,
    allow_version_ranges: bool = False,
    approved_sources: Iterable[str] | None = None,
    allowed_registries: tuple[str, ...] = ("registry.terraform.io",),
) -> dict[str, list[str]]:
    """Inspect only changed files and compare their base and head declarations."""
    entries, mode_notices = _collect_git_diff_entries(base_sha, head_sha, repo_dir=repo_dir)
    changed_paths = [rel for rel, _ in entries]
    paths = validate_changed_paths(changed_paths, allowed_roots=allowed_roots, work_dir=repo_dir)
    review = [*mode_notices, *paths["errors"], *paths["warnings"]]
    errors: list[str] = []
    for rel in changed_paths:
        if not rel.endswith((".tf", ".tf.json", ".tofu", ".tofu.json", ".terraform.lock.hcl")):
            continue
        rejected, notices = agent_file_diff(
            _read_git_blob_at(base_sha, rel, repo_dir=repo_dir),
            _read_git_blob_at(head_sha, rel, repo_dir=repo_dir),
            rel,
        )
        errors.extend(rejected)
        review.extend(notices)
    return {"errors": errors, "warnings": list(dict.fromkeys(review)), "changed_paths": changed_paths}


def scan_pr_security_full(
    base_sha: str,
    head_sha: str,
    *,
    repo_dir: Path | None = None,
    scoped_dirs: Iterable[str] | None = None,
    extra_scan_dirs: Iterable[str] | None = None,
    check_immutable_blocks: bool = True,
    allow_version_ranges: bool = False,
    approved_sources: Iterable[str] | None = None,
    allowed_registries: tuple[str, ...] = ("registry.terraform.io",),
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
        if rel in deleted_paths or not (norm.endswith((".tf", ".tf.json", ".tofu", ".tofu.json"))):
            continue
        content = _read_git_blob_at(head_sha, rel, repo_dir=repo_dir)
        if content:
            for err in scan_hcl_content(content, rel, include_trust_boundary=False):
                if any(tag in err for tag in _EXECUTION_RISK_TAGS) or "key_provider" in err:
                    errors.append(err)
        if check_immutable_blocks:
            errors.extend(
                _trust_boundary_change_errors(
                    base_sha,
                    head_sha,
                    rel,
                    content,
                    repo_dir=repo_dir,
                    allow_version_ranges=allow_version_ranges,
                    approved_sources=approved_sources,
                    allowed_registries=allowed_registries,
                )
            )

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
                    if any(tag in err for tag in _EXECUTION_RISK_TAGS) or "key_provider" in err:
                        errors.append(err)

    return {"errors": errors, "warnings": warnings, "changed_paths": changed_paths}

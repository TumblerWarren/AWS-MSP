"""Resolve Terraform roots affected by a prospective adoption PR."""

from __future__ import annotations

import fnmatch
import json
import os
import posixpath
import re
import subprocess
from collections import defaultdict, deque
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any, Iterable

_FILE_READ = re.compile(
    r"\b(?:file|filebase64|fileexists|fileset|templatefile|filemd5|filesha1|filesha256|"
    r"filesha512|filebase64sha256|filebase64sha512)\s*(?:/\*.*?\*/\s*)*\("
    r"|\bpath\s*\.\s*(?:module|root|cwd)\b",
    re.DOTALL,
)
_FILE_DATA_SOURCES = {"archive_file", "local_file", "local_sensitive_file"}
_STATIC_FILE_CALL_RE = re.compile(
    r'\b(?P<func>file|filebase64|fileexists|templatefile|filemd5|filesha1|filesha256|'
    r'filesha512|filebase64sha256|filebase64sha512)\s*\(\s*"\$\{path\.(?P<scope>module|root)\}/(?P<rel>[^"\r\n\\]+)"\s*(?=[,)])'
)
_ALL_FILE_CALL_RE = re.compile(
    r'\b(?P<func>file|filebase64|fileexists|fileset|templatefile|filemd5|filesha1|filesha256|'
    r'filesha512|filebase64sha256|filebase64sha512)\s*\('
)

_PUBLIC_REGISTRIES = ("registry.terraform.io", "registry.opentofu.org")
_REGISTRY_SOURCE_RE = re.compile(
    r"^(?:(?:registry\.terraform\.io|registry\.opentofu\.org)/)?"
    r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?/"
    r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?/"
    r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?"
    r"(?://[A-Za-z0-9_./-]+)?$"
)
_PRIVATE_REGISTRY_SOURCE_RE = re.compile(
    r"^(?P<host>[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?\.[a-z]{2,})/"
    r"(?P<ns>[a-z0-9](?:[a-z0-9_-]*[a-z0-9])?)/"
    r"(?P<name>[a-z0-9](?:[a-z0-9_-]*[a-z0-9])?)/"
    r"(?P<prov>[a-z0-9](?:[a-z0-9_-]*[a-z0-9])?)"
    r"(?://[A-Za-z0-9_./-]+)?$"
)
_EXACT_VERSION_RE = re.compile(r"^(?:=\s*)?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$")
_VERSION_CLAUSE_RE = re.compile(
    r"^(?:=|!=|>=|<=|>|<|~>)?\s*\d+(?:\.\d+(?:\.\d+(?:-[0-9A-Za-z.-]+)?)?)?$"
)
_HEX40_RE = re.compile(r"^[0-9a-fA-F]{40}$")


def is_exact_version_pin(version: Any) -> bool:
    return isinstance(version, str) and bool(_EXACT_VERSION_RE.fullmatch(version.strip()))


def is_valid_version_constraint(version: Any) -> bool:
    if not isinstance(version, str) or not version.strip():
        return False
    parts = [p.strip() for p in version.split(",")]
    return bool(parts) and all(bool(_VERSION_CLAUSE_RE.fullmatch(p)) for p in parts)


def is_pinned_registry_module(source: Any, version: Any) -> bool:
    """Allow Terraform Registry modules only when source is registry-qualified and version is an exact pin."""
    if not isinstance(source, str) or not isinstance(version, str):
        return False
    src = source.strip()
    ver = version.strip()
    if not src or ".." in src or any(tok in src for tok in ("${", "%{", "\\", "\n", "\r")):
        return False
    return bool(_REGISTRY_SOURCE_RE.fullmatch(src) and _EXACT_VERSION_RE.fullmatch(ver))


def is_registry_module_source(
    source: Any,
    *,
    allowed_registries: tuple[str, ...] = ("registry.terraform.io",),
) -> bool:
    if not isinstance(source, str):
        return False
    src = source.strip()
    if not src or ".." in src or any(tok in src for tok in ("${", "%{", "\\", "\n", "\r")):
        return False
    if not _REGISTRY_SOURCE_RE.fullmatch(src):
        return False
    for reg in _PUBLIC_REGISTRIES:
        if src.startswith(f"{reg}/") and reg not in allowed_registries:
            return False
    return True


def _normalize_module_pattern(raw: str) -> str:
    pat = raw.strip()
    for prefix in ("git::", "https://", "ssh://"):
        if pat.startswith(prefix):
            pat = pat[len(prefix) :]
    if pat.startswith("git@") and ":" in pat:
        pat = pat.removeprefix("git@").replace(":", "/", 1)
    elif "@" in pat.split("/", 1)[0]:
        pat = pat.split("@", 1)[1]
    pat = pat.split("?", 1)[0].strip().rstrip("/")
    if pat.endswith(".git"):
        pat = pat[:-4]
    return pat.lower()


def approved_module_sources(override: Iterable[str] | None = None) -> tuple[str, ...] | None:
    """Parse MSP_APPROVED_MODULE_SOURCES host/org patterns; never allows wildcard-all."""
    if override is not None:
        raw_items = [str(item).strip() for item in override if str(item).strip()]
    else:
        raw = os.environ.get("MSP_APPROVED_MODULE_SOURCES", "").strip()
        if not raw:
            return None
        if raw.startswith("["):
            parsed = json.loads(raw)
            if not isinstance(parsed, list):
                raise ValueError("MSP_APPROVED_MODULE_SOURCES JSON must be a list")
            raw_items = [str(item).strip() for item in parsed if str(item).strip()]
        else:
            raw_items = [part.strip() for part in raw.split(",") if part.strip()]
    patterns: list[str] = []
    for item in raw_items:
        norm = _normalize_module_pattern(item)
        if not re.fullmatch(r"[a-z0-9.-]+\.[a-z]{2,}/[a-z0-9_.-]+(?:/[a-z0-9_.*?-]+)*", norm) or ".." in norm:
            raise ValueError("MSP_APPROVED_MODULE_SOURCES requires a literal host and organization")
        patterns.append(norm)
    return tuple(patterns) if patterns else None


def extract_git_module_target(source: str) -> tuple[str, str] | None:
    """Parse git module source, returning (normalized_host_org_repo, 40_hex_ref) or None."""
    if not isinstance(source, str):
        return None
    match = re.fullmatch(
        r"git::https://(?P<host>[a-z0-9.-]+\.[a-z]{2,})/"
        r"(?P<org>[A-Za-z0-9][A-Za-z0-9_.-]*)/(?P<repo>[A-Za-z0-9][A-Za-z0-9_.-]*)"
        r"(?://[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*)?\?ref=(?P<ref>[0-9a-fA-F]{40})",
        source,
    )
    if not match or ".." in source:
        return None
    host, org, repo, ref = match.groups()
    return f"{host}/{org.lower()}/{repo.removesuffix('.git').lower()}", ref.lower()


def extract_private_registry_target(source: str) -> str | None:
    """Parse private registry module source into normalized host/namespace/name/provider."""
    if not isinstance(source, str):
        return None
    src = source.strip()
    if not src or ".." in src or any(tok in src for tok in ("${", "%{", "\\", "\n", "\r", " ")):
        return None
    m = _PRIVATE_REGISTRY_SOURCE_RE.fullmatch(src)
    if not m:
        return None
    host = m.group("host").lower()
    if host in _PUBLIC_REGISTRIES:
        return None
    return f"{host}/{m.group('ns').lower()}/{m.group('name').lower()}/{m.group('prov').lower()}"


def matches_module_source_pattern(norm_target: str, pattern: str) -> bool:
    norm_pat = _normalize_module_pattern(pattern)
    if not norm_pat or "/" not in norm_pat:
        return False
    if "*" in norm_pat or "?" in norm_pat:
        return fnmatch.fnmatchcase(norm_target, norm_pat)
    return norm_target == norm_pat or norm_target.startswith(norm_pat + "/")


def is_approved_remote_module(
    source: Any,
    version: Any = None,
    *,
    approved_sources: Iterable[str] | None = None,
    allow_version_ranges: bool = False,
    allowed_registries: tuple[str, ...] = ("registry.terraform.io",),
) -> bool:
    """Validate public registry, private registry, or git module source + pin."""
    if not isinstance(source, str):
        return False
    src = source.strip()
    if is_registry_module_source(src, allowed_registries=allowed_registries):
        if allow_version_ranges:
            return is_valid_version_constraint(version)
        return is_exact_version_pin(version)

    patterns = approved_module_sources(approved_sources)
    if not patterns:
        return False

    git_info = extract_git_module_target(src)
    if git_info is not None:
        norm_repo, _ref = git_info
        return version is None and any(matches_module_source_pattern(norm_repo, pat) for pat in patterns)

    priv_target = extract_private_registry_target(src)
    if priv_target is not None:
        return is_exact_version_pin(version) and any(matches_module_source_pattern(priv_target, pat) for pat in patterns)

    return False


def _strip_hcl_comments(content: str) -> str:
    """Strip HCL #, //, and /* ... */ comments outside strings and heredocs."""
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
            out.append("\n" if nl != -1 else "")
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


def is_safe_static_relpath(rel: str) -> bool:
    if not isinstance(rel, str) or not rel:
        return False
    if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]*(?:/[A-Za-z0-9_][A-Za-z0-9_.-]*)*", rel):
        return False
    if any(tok in rel for tok in ("${", "%{", "\\", "\n", "\r", "\x00", '"')):
        return False
    parts = PurePosixPath(rel).parts
    return bool(parts) and all(p not in ("", ".", "..") for p in parts)


def extract_static_file_reads(content: str, *, is_json: bool = False, allow_parent: bool = False) -> tuple[list[tuple[str, str, str]], bool]:
    """Extract static repo-internal file reads via path.module/path.root.

    Returns ([(func, scope, rel_path), ...], has_opaque_file_read).
    """
    text = content if is_json else _strip_hcl_comments(content)
    refs: list[tuple[str, str, str]] = []

    def _consume(match: re.Match[str]) -> str:
        func = match.group("func")
        scope = match.group("scope")
        rel = match.group("rel")
        if not is_safe_static_relpath(rel) and not (allow_parent and "${" not in rel and "%{" not in rel):
            return match.group(0)
        norm_rel = PurePosixPath(rel).as_posix()
        refs.append((func, scope, norm_rel))
        return ""

    remainder = _STATIC_FILE_CALL_RE.sub(_consume, text)
    has_opaque = bool(_FILE_READ.search(remainder))
    return refs, has_opaque


def _norm_dir(value: str) -> str:
    raw = (value or "").replace("\\", "/").strip()
    if raw in ("", ".", "./"):
        return "."
    return str(PurePosixPath(raw.strip("/")))


def _path_in_tf_dir(path: PurePosixPath, directory: str) -> bool:
    if directory == ".":
        return path.parent == PurePosixPath(".")
    return path.is_relative_to(directory)


@dataclass
class Configuration:
    modules: set[str] = field(default_factory=set)
    remote_modules: set[tuple[str, str]] = field(default_factory=set)
    unpinned_remote_modules: set[tuple[str, str]] = field(default_factory=set)
    referenced_files: set[str] = field(default_factory=set)
    root_referenced_files: set[tuple[str, str]] = field(default_factory=set)
    opaque: bool = False
    backend: list[dict[str, Any]] = field(default_factory=list)
    providers: list[dict[str, Any]] = field(default_factory=list)


def _iter_data_blocks(node: Any) -> Iterable[dict[str, Any]]:
    if isinstance(node, dict):
        data_val = node.get("data")
        if data_val is not None:
            for block in data_val if isinstance(data_val, list) else [data_val]:
                if isinstance(block, dict):
                    yield block
        for key, value in node.items():
            if key != "data":
                yield from _iter_data_blocks(value)
    elif isinstance(node, list):
        for item in node:
            yield from _iter_data_blocks(item)


def _parse_tf_file(
    repo: Path,
    revision: str,
    entries: dict[str, str],
    metadata: str,
    name: str,
    config: Configuration,
    *,
    allow_version_ranges: bool = False,
    approved_sources: Iterable[str] | None = None,
    allowed_registries: tuple[str, ...] = ("registry.terraform.io",),
) -> None:
    import hcl2
    from lark.exceptions import LarkError

    path = PurePosixPath(name)
    if metadata.split()[0] not in {"100644", "100755"}:
        config.opaque = True
        return
    raw = subprocess.check_output(
        ["git", "-C", str(repo), "show", f"{revision}:{name}"],
        text=True,
        encoding="utf-8",
    )
    try:
        data = json.loads(raw) if name.endswith(".json") else hcl2.loads(raw)
        terraform = data.get("terraform", [])
        for block in terraform if isinstance(terraform, list) else [terraform]:
            _record_terraform(config, block)
        providers = data.get("provider", [])
        config.providers.extend(providers if isinstance(providers, list) else [providers])
        modules = data.get("module", [])
        for block in modules if isinstance(modules, list) else [modules]:
            if not isinstance(block, dict):
                continue
            for raw_module in block.values():
                for module in raw_module if isinstance(raw_module, list) else [raw_module]:
                    if not isinstance(module, dict):
                        config.opaque = True
                        continue
                    source = module.get("source")
                    if not isinstance(source, str) or not source.startswith(("./", "../")):
                        if is_approved_remote_module(
                            source,
                            module.get("version"),
                            approved_sources=approved_sources,
                            allow_version_ranges=allow_version_ranges,
                            allowed_registries=allowed_registries,
                        ):
                            config.remote_modules.add((source.strip(), str(module.get("version") or "").strip()))
                        else:
                            config.unpinned_remote_modules.add((str(source or "").strip(), str(module.get("version") or "").strip()))
                            config.opaque = True
                        continue
                    if any(token in source for token in ("${", "%{", "\\", "\n", "\r", ":")):
                        config.opaque = True
                        continue
                    target = posixpath.normpath(posixpath.join(str(path.parent), source))
                    if target == ".." or target.startswith("../"):
                        raise ValueError(f"Local module source escapes the repository in {name}")
                    config.modules.add(target)

        parsed = json.dumps(data).replace(r'\"', '"')
        raw_refs, raw_opaque = extract_static_file_reads(raw, is_json=name.endswith(".json"))
        parsed_refs, parsed_opaque = extract_static_file_reads(parsed, is_json=True)
        config.opaque |= raw_opaque or parsed_opaque

        for func, scope, rel in raw_refs + parsed_refs:
            if scope == "module":
                resolved = rel if path.parent == PurePosixPath(".") else posixpath.normpath(posixpath.join(str(path.parent), rel))
                if resolved == ".." or resolved.startswith("../"):
                    config.opaque = True
                    continue
                if entries.get(resolved, "").split(" ", 1)[0] not in {"100644", "100755"}:
                    config.opaque = True
                    continue
                if func == "templatefile":
                    template = subprocess.check_output(
                        ["git", "-C", str(repo), "show", f"{revision}:{resolved}"],
                        encoding="utf-8",
                    )
                    if _FILE_READ.search(template):
                        config.opaque = True
                        continue
                config.referenced_files.add(resolved)
            elif scope == "root":
                config.root_referenced_files.add((func, rel))

        config.opaque |= any(
            _FILE_DATA_SOURCES.intersection(block)
            for block in _iter_data_blocks(data)
        )
    except (ValueError, TypeError, AttributeError, KeyError, LarkError):
        config.opaque = True


def _load_configurations(
    repo: Path,
    revision: str,
    *,
    roots: Iterable[str] | None = None,
    allow_version_ranges: bool = False,
    approved_sources: Iterable[str] | None = None,
    allowed_registries: tuple[str, ...] = ("registry.terraform.io",),
    file_suffixes: tuple[str, ...] = (".tf", ".tf.json"),
) -> tuple[dict[str, Configuration], dict[str, str]]:
    records = subprocess.check_output(
        ["git", "-C", str(repo), "ls-tree", "-rz", "--full-tree", revision],
        text=True,
        encoding="utf-8",
    ).split("\0")
    entries = dict(record.split("\t", 1)[::-1] for record in filter(None, records))
    configs: dict[str, Configuration] = defaultdict(Configuration)
    if roots is None:
        for record in filter(None, records):
            metadata, name = record.split("\t", 1)
            path = PurePosixPath(name)
            if path.name.startswith(".") or not name.endswith(file_suffixes):
                continue
            _parse_tf_file(
                repo,
                revision,
                entries,
                metadata,
                name,
                configs[str(path.parent)],
                allow_version_ranges=allow_version_ranges,
                approved_sources=approved_sources,
                allowed_registries=allowed_registries,
            )
        return configs, entries

    dir_records: dict[str, list[tuple[str, str]]] = defaultdict(list)
    for record in filter(None, records):
        metadata, name = record.split("\t", 1)
        path = PurePosixPath(name)
        if path.name.startswith(".") or not name.endswith(file_suffixes):
            continue
        dir_records[str(path.parent)].append((metadata, name))

    queue = deque(_norm_dir(r) for r in roots if (r or "").strip())
    visited: set[str] = set()
    while queue:
        directory = queue.popleft()
        if directory in visited:
            continue
        visited.add(directory)
        if directory not in dir_records:
            continue
        config = Configuration()
        for metadata, name in dir_records[directory]:
            _parse_tf_file(
                repo,
                revision,
                entries,
                metadata,
                name,
                config,
                allow_version_ranges=allow_version_ranges,
                approved_sources=approved_sources,
                allowed_registries=allowed_registries,
            )
        configs[directory] = config
        queue.extend(config.modules)
    return configs, entries


def _configurations(repo: Path, revision: str, *, roots: Iterable[str] | None = None) -> dict[str, Configuration]:
    configs, _ = _load_configurations(repo, revision, roots=roots)
    return configs


def _record_terraform(config: Configuration, block: dict[str, Any]) -> None:
    for field in ("backend", "cloud"):
        if field in block:
            config.backend.append({field: block[field]})
    if "required_providers" in block:
        config.providers.append({"required_providers": block["required_providers"]})


def _closure(root: str, configs: dict[str, Configuration]) -> set[str]:
    seen: set[str] = set()
    pending = [root]
    while pending:
        directory = pending.pop()
        if directory not in seen and directory in configs:
            seen.add(directory)
            pending.extend(configs[directory].modules)
    return seen


def _resolve_root_referenced_files(
    repo: Path,
    revision: str,
    root: str,
    dependencies: set[str],
    configs: dict[str, Configuration],
    entries: dict[str, str],
) -> dict[str, set[str]]:
    """Resolve ${path.root}/<rel> references for each module in a root's closure."""
    resolved_by_dir: dict[str, set[str]] = defaultdict(set)
    for directory in dependencies:
        for func, rel in configs[directory].root_referenced_files:
            resolved = rel if root == "." else posixpath.normpath(posixpath.join(root, rel))
            if resolved == ".." or resolved.startswith("../"):
                raise ValueError(f"Cannot verify repository file or module dependencies for {root}")
            if entries.get(resolved, "").split(" ", 1)[0] not in {"100644", "100755"}:
                raise ValueError(f"Cannot verify repository file or module dependencies for {root}")
            if func == "templatefile":
                template = subprocess.check_output(
                    ["git", "-C", str(repo), "show", f"{revision}:{resolved}"],
                    encoding="utf-8",
                )
                if _FILE_READ.search(template):
                    raise ValueError(f"Cannot verify repository file or module dependencies for {root}")
            resolved_by_dir[directory].add(resolved)
    return resolved_by_dir


def _backend_identity(config: Configuration, *, fallback_key: str | None = None) -> tuple[str, str]:
    if len(config.backend) == 1 and "backend" in config.backend[0]:
        raw = config.backend[0]["backend"]
        blocks = raw if isinstance(raw, list) else [raw]
        if len(blocks) == 1 and set(blocks[0]) == {"s3"}:
            settings = blocks[0]["s3"]
            key, prefix = settings.get("key") or fallback_key, settings.get("workspace_key_prefix", "env:")
            if all(isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9_./:-]+", value) for value in (key, prefix)):
                return key, prefix.rstrip("/")
    raise ValueError("Cannot verify the registered S3 backend state key and workspace prefix")


ONBOARD_HINT = (
    "Onboard it in MSP (Repositories > Discover > Approve target) with its own account, role and workspace, "
    "or change the PR so it no longer touches code that root uses."
)


def unregistered_root_message(roots: Iterable[str]) -> str:
    return f"Terraform changes affect an unregistered root: {', '.join(roots)}. {ONBOARD_HINT}"


def adoption_coverage(
    repo: Path,
    base: str,
    merged: str,
    registered: tuple[str, ...],
    changed: list[str],
    *,
    fallback_keys: dict[str, str] | None = None,
    allow_version_ranges: bool = False,
    approved_sources: Iterable[str] | None = None,
    allowed_registries: tuple[str, ...] = ("registry.terraform.io",),
    file_suffixes: tuple[str, ...] = (".tf", ".tf.json"),
    unregistered_out: list[dict[str, Any]] | None = None,
    warnings_out: list[tuple[str, str]] | None = None,
) -> tuple[list[dict[str, str | bool]], set[str]]:
    """Return known affected roots, optionally reporting opaque and unregistered consumers."""
    def warn(root: str, message: str) -> None:
        if warnings_out is not None and (root, message) not in warnings_out:
            warnings_out.append((root, message))

    registered = tuple(_norm_dir(r) for r in registered)
    before, before_entries = _load_configurations(
        repo,
        base,
        allow_version_ranges=allow_version_ranges,
        approved_sources=approved_sources,
        allowed_registries=allowed_registries,
        file_suffixes=file_suffixes,
    )
    after, after_entries = _load_configurations(
        repo,
        merged,
        allow_version_ranges=allow_version_ranges,
        approved_sources=approved_sources,
        allowed_registries=allowed_registries,
        file_suffixes=file_suffixes,
    )
    changed_paths = [PurePosixPath(path) for path in filter(None, changed)]
    hits: set[str] = set()
    covered: set[str] = set()
    consumers: dict[str, set[str]] = defaultdict(set)
    unregistered_roots: dict[str, set[str]] = defaultdict(set)

    for rev, configs, entries in ((base, before, before_entries), (merged, after, after_entries)):
        module_dirs = {module for config in configs.values() for module in config.modules}
        roots = set(registered) | (configs.keys() - module_dirs)
        roots.update(directory for directory, config in configs.items() if config.backend)
        for root in roots:
            dependencies = _closure(root, configs)
            if any(
                configs[directory].opaque or (configs[directory].modules - configs.keys())
                for directory in dependencies
            ):
                warn(root, "Some file or module dependencies could not be resolved statically.")
            try:
                root_ref_files = _resolve_root_referenced_files(repo, rev, root, dependencies, configs, entries)
            except ValueError:
                warn(root, "Some root-relative file dependencies could not be resolved.")
                root_ref_files = {}
            affected = {
                directory for directory in dependencies
                if any(
                    _path_in_tf_dir(path, directory)
                    or path.as_posix() in configs[directory].referenced_files
                    or path.as_posix() in root_ref_files.get(directory, ())
                    for path in changed_paths
                )
            }
            if affected:
                if root not in registered:
                    unregistered_roots[root].update(
                        path.as_posix() for path in changed_paths
                        if any(
                            _path_in_tf_dir(path, directory)
                            or path.as_posix() in configs[directory].referenced_files
                            or path.as_posix() in root_ref_files.get(directory, ())
                            for directory in affected
                        )
                    )
                    continue
                hits.add(root)
                covered.update(affected)
                for directory in affected:
                    consumers[directory].add(root)

    if unregistered_out is not None:
        unregistered_out.extend(
            {"path": root, "shared_paths": sorted(paths), "howto": ONBOARD_HINT}
            for root, paths in sorted(unregistered_roots.items())
        )

    for directory in covered | hits:
        previous = before.get(directory, Configuration())
        candidate = after.get(directory, Configuration())
        if previous.backend != candidate.backend or previous.providers != candidate.providers:
            warn(directory, "Terraform backend or provider configuration changed.")
        if previous.remote_modules != candidate.remote_modules:
            warn(directory, "Terraform remote module source or version changed.")

    norm_fallbacks = {_norm_dir(k): v for k, v in (fallback_keys or {}).items()}
    matrix = []
    for root in registered:
        if root in hits:
            try:
                key, prefix = _backend_identity(before.get(root, Configuration()), fallback_key=norm_fallbacks.get(root))
            except ValueError:
                warn(root, "The bound state key or workspace prefix could not be resolved from configuration.")
                key, prefix = norm_fallbacks.get(root, ""), "env:"
            # Restrict automatic adoption to caller-level files. A local module
            # can have additional users beyond this repository's dependency graph.
            private_edits = (
                all(path.parent == PurePosixPath(root) for path in changed_paths)
                and consumers[root] == {root}
            )
            matrix.append({
                "root_dir": root,
                "state_key": key,
                "workspace_prefix": prefix,
                "private_edits": private_edits,
            })
    return matrix, covered


def planned_scope(
    repo: Path,
    base: str,
    merged: str,
    registered: tuple[str, ...],
    changed: list[str],
    *,
    allow_version_ranges: bool = False,
    approved_sources: Iterable[str] | None = None,
    allowed_registries: tuple[str, ...] = ("registry.terraform.io",),
    file_suffixes: tuple[str, ...] = (".tf", ".tf.json"),
) -> tuple[list[dict[str, str]], set[str], set[str]]:
    """Resolve registered roots affected by a PR plus transitive modules and trust invariance."""
    registered = tuple(_norm_dir(r) for r in registered)
    before, before_entries = _load_configurations(
        repo,
        base,
        roots=registered,
        allow_version_ranges=allow_version_ranges,
        approved_sources=approved_sources,
        allowed_registries=allowed_registries,
        file_suffixes=file_suffixes,
    )
    after, after_entries = _load_configurations(
        repo,
        merged,
        roots=registered,
        allow_version_ranges=allow_version_ranges,
        approved_sources=approved_sources,
        allowed_registries=allowed_registries,
        file_suffixes=file_suffixes,
    )
    changed_paths = [PurePosixPath(path) for path in filter(None, changed)]
    hits: set[str] = set()
    scoped_dirs: set[str] = set()
    newly_attached_dirs: set[str] = set()

    for root in registered:
        before_deps = _closure(root, before)
        after_deps = _closure(root, after)
        all_deps = before_deps | after_deps
        before_root_files = _resolve_root_referenced_files(repo, base, root, before_deps, before, before_entries)
        after_root_files = _resolve_root_referenced_files(repo, merged, root, after_deps, after, after_entries)
        affected = {
            directory for directory in all_deps
            if any(
                _path_in_tf_dir(path, directory)
                or path.as_posix() in before.get(directory, Configuration()).referenced_files
                or path.as_posix() in after.get(directory, Configuration()).referenced_files
                or path.as_posix() in before_root_files.get(directory, ())
                or path.as_posix() in after_root_files.get(directory, ())
                for path in changed_paths
            )
        }
        if not affected:
            continue
        hits.add(root)
        scoped_dirs |= all_deps
        for directory in after_deps - before_deps:
            newly_attached_dirs.add(directory)
            candidate = after.get(directory, Configuration())
            if candidate.backend or candidate.providers:
                raise ValueError(f"Terraform backend or provider configuration changed in {directory}")
            if candidate.remote_modules or candidate.unpinned_remote_modules:
                raise ValueError(f"Terraform remote module source or version changed in {directory}")
        for directory in before_deps:
            previous = before.get(directory, Configuration())
            candidate = after.get(directory, Configuration())
            if previous.backend != candidate.backend or previous.providers != candidate.providers:
                raise ValueError(f"Terraform backend or provider configuration changed in {directory}")
            if candidate.unpinned_remote_modules or previous.remote_modules != candidate.remote_modules:
                raise ValueError(f"Terraform remote module source or version changed in {directory}")

    matrix = [{"root_dir": root} for root in registered if root in hits]
    return matrix, scoped_dirs, newly_attached_dirs

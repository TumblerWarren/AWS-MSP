"""Resolve Terraform roots affected by a prospective adoption PR."""

from __future__ import annotations

import json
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
_LOCAL_TEMPLATE = re.compile(r'\btemplatefile\(\s*"\$\{path\.module\}/([A-Za-z0-9][A-Za-z0-9_.-]*\.tftpl)"\s*,')


@dataclass
class Configuration:
    modules: set[str] = field(default_factory=set)
    opaque: bool = False
    backend: list[dict[str, Any]] = field(default_factory=list)
    providers: list[dict[str, Any]] = field(default_factory=list)


def _parse_tf_file(
    repo: Path,
    revision: str,
    entries: dict[str, str],
    metadata: str,
    name: str,
    config: Configuration,
) -> None:
    import hcl2

    path = PurePosixPath(name)
    if metadata.split()[0] not in {"100644", "100755"}:
        raise ValueError(f"Cannot resolve Terraform configuration at {name}")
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
            for module in block.values():
                source = module.get("source")
                if (
                    not isinstance(source, str)
                    or not source.startswith(("./", "../"))
                    or any(token in source for token in ("${", "%{", "\\", "\n", "\r", ":"))
                ):
                    config.opaque = True
                    continue
                target = posixpath.normpath(posixpath.join(str(path.parent), source))
                if target == ".." or target.startswith("../"):
                    raise ValueError(f"Local module source escapes the repository in {name}")
                config.modules.add(target)
        data_sources = data.get("data", [])
        # Literal templates in the same directory are covered by the
        # root/module path test below. Dynamic paths remain opaque.
        def resolve_template(match: re.Match[str]) -> str:
            template_path = str(path.parent / match[1])
            if entries.get(template_path, "").split(" ", 1)[0] not in {"100644", "100755"}:
                return match[0]
            template = subprocess.check_output(
                ["git", "-C", str(repo), "show", f"{revision}:{template_path}"],
                encoding="utf-8",
            )
            return match[0] if _FILE_READ.search(template) else ""

        parsed = json.dumps(data).replace(r'\"', '"')
        config.opaque |= any(_FILE_READ.search(_LOCAL_TEMPLATE.sub(resolve_template, source)) for source in (raw, parsed))
        config.opaque |= any(
            _FILE_DATA_SOURCES.intersection(block)
            for block in (data_sources if isinstance(data_sources, list) else [data_sources])
        )
    except Exception as exc:
        raise ValueError(f"Cannot resolve Terraform dependencies in {name}") from exc


def _configurations(repo: Path, revision: str, *, roots: Iterable[str] | None = None) -> dict[str, Configuration]:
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
            if path.name.startswith(".") or not name.endswith((".tf", ".tf.json")):
                continue
            _parse_tf_file(repo, revision, entries, metadata, name, configs[str(path.parent)])
        return configs

    dir_records: dict[str, list[tuple[str, str]]] = defaultdict(list)
    for record in filter(None, records):
        metadata, name = record.split("\t", 1)
        path = PurePosixPath(name)
        if path.name.startswith(".") or not name.endswith((".tf", ".tf.json")):
            continue
        dir_records[str(path.parent)].append((metadata, name))

    queue = deque(str(PurePosixPath(r.strip("/"))) for r in roots if r.strip("/"))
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
            _parse_tf_file(repo, revision, entries, metadata, name, config)
        configs[directory] = config
        queue.extend(config.modules)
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


def _backend_identity(config: Configuration) -> tuple[str, str]:
    if len(config.backend) == 1 and "backend" in config.backend[0]:
        raw = config.backend[0]["backend"]
        blocks = raw if isinstance(raw, list) else [raw]
        if len(blocks) == 1 and set(blocks[0]) == {"s3"}:
            settings = blocks[0]["s3"]
            key, prefix = settings.get("key"), settings.get("workspace_key_prefix", "env:")
            if all(isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9_./:-]+", value) for value in (key, prefix)):
                return key, prefix.rstrip("/")
    raise ValueError("Cannot verify the registered S3 backend state key and workspace prefix")


def adoption_coverage(
    repo: Path, base: str, merged: str, registered: tuple[str, ...], changed: list[str]
) -> tuple[list[dict[str, str | bool]], set[str]]:
    """Cover local module consumers in both revisions, or reject unverifiable coverage."""
    before, after = (_configurations(repo, rev) for rev in (base, merged))
    changed_paths = [PurePosixPath(path) for path in filter(None, changed)]
    hits: set[str] = set()
    covered: set[str] = set()
    consumers: dict[str, set[str]] = defaultdict(set)

    for configs in (before, after):
        module_dirs = {module for config in configs.values() for module in config.modules}
        roots = set(registered) | (configs.keys() - module_dirs)
        roots.update(directory for directory, config in configs.items() if config.backend)
        for root in roots:
            dependencies = _closure(root, configs)
            if any(
                configs[directory].opaque or (configs[directory].modules - configs.keys())
                for directory in dependencies
            ):
                raise ValueError(f"Cannot verify repository file or module dependencies for {root}")
            affected = {
                directory for directory in dependencies
                if any(path.is_relative_to(directory) for path in changed_paths)
            }
            if affected:
                if root not in registered:
                    raise ValueError(f"Terraform changes affect an unregistered root: {root}")
                hits.add(root)
                covered.update(affected)
                for directory in affected:
                    consumers[directory].add(root)

    for directory in covered | hits:
        previous = before.get(directory, Configuration())
        candidate = after.get(directory, Configuration())
        if previous.backend != candidate.backend or previous.providers != candidate.providers:
            raise ValueError(f"Terraform backend or provider configuration changed in {directory}")

    matrix = []
    for root in registered:
        if root in hits:
            key, prefix = _backend_identity(before[root])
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
    repo: Path, base: str, merged: str, registered: tuple[str, ...], changed: list[str]
) -> tuple[list[dict[str, str]], set[str], set[str]]:
    """Resolve registered roots affected by a PR plus transitive modules and trust invariance."""
    before = _configurations(repo, base, roots=registered)
    after = _configurations(repo, merged, roots=registered)
    changed_paths = [PurePosixPath(path) for path in filter(None, changed)]
    hits: set[str] = set()
    scoped_dirs: set[str] = set()
    newly_attached_dirs: set[str] = set()

    for root in registered:
        before_deps = _closure(root, before)
        after_deps = _closure(root, after)
        all_deps = before_deps | after_deps
        affected = {
            directory for directory in all_deps
            if any(path.is_relative_to(directory) for path in changed_paths)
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
        for directory in before_deps:
            previous = before.get(directory, Configuration())
            candidate = after.get(directory, Configuration())
            if previous.backend != candidate.backend or previous.providers != candidate.providers:
                raise ValueError(f"Terraform backend or provider configuration changed in {directory}")

    matrix = [{"root_dir": root} for root in registered if root in hits]
    return matrix, scoped_dirs, newly_attached_dirs

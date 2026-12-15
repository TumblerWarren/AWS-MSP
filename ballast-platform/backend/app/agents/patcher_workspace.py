"""Transfer sanitized Git workspace files across the Terraform sandbox boundary."""

from __future__ import annotations

import io
import json
import re
import stat
import subprocess
import tarfile
import tempfile
import unicodedata
from dataclasses import dataclass
from pathlib import Path, PurePosixPath, PureWindowsPath

from agents.sandbox.session.base_sandbox_session import BaseSandboxSession
from ballast_policy.static_check import validate_changed_paths
from ballast_policy.redact import SENSITIVE_KEY_RE

from .patcher_sandbox import SANDBOX_REPO, SANDBOX_USER
from .terraform_inputs import InputResolver, variable_paths

MAX_FILES = 5000
MAX_REPO_BYTES = 32 * 1024 * 1024
MAX_SOURCE_BYTES = 8 * 1024 * 1024
MAX_PATCH_FILE_BYTES = 128 * 1024
_MODE_IGNORED = {"120000", "160000"}
_PRIVATE_DIRS = {
    ".aws", ".azure", ".docker", ".git", ".gnupg", ".kube", ".ssh", ".terraform",
    ".venv", "__pycache__", "node_modules",
}
_PRIVATE_NAME = re.compile(
    r"(?:^|[._-])(?:credentials?|secrets?|id_rsa|id_ed25519)(?:$|[._-])|"
    r"^\.env(?:$|[._-])|^\.?(?:netrc|npmrc|pypirc|terraformrc)$|"
    r"\.(?:tfstate|tfplan|tfvars)(?:$|\.)|"
    r"\.(?:pem|pfx|p12|key|jks|kdbx|db|sqlite\d*)(?:$|\.)",
    re.IGNORECASE,
)
_INVALID_PATH = re.compile(r'[\\:<>"|?*\x00-\x1f\x7f]')
_PRIVATE_KEY = re.compile(rb"-----BEGIN [A-Z ]*PRIVATE KEY-----")
_CREDENTIAL = re.compile(rb"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b|\bgh[pousr]_[A-Za-z0-9]{30,}\b")
_LITERAL_CREDENTIAL = re.compile(
    rb'(?im)(?:^|[\s{,])["\']?[\w.-]*(?:password|passwd|secret_key|secret_access_key|session_token|client_secret|'
    rb'api_key|access_token|private_key|credentials|token)["\']?\s*[:=]\s*["\'][^"\'$\r\n]+'
)
_VAR_SUFFIXES = (".tfvars", ".tfvars.json")

# Executed by the controller in the container after the model exits. Descriptor-relative
# reads prevent a background process from changing inspected files into symlinks or FIFOs.
_EXPORT = r"""
import io, json, os, pathlib, stat, sys, tarfile

root, manifest, max_source, max_total, max_files = sys.argv[1:]
max_source, max_total, max_files = map(int, (max_source, max_total, max_files))
with open(manifest, encoding="utf-8") as source:
    tracked = set(json.load(source))
parents = {
    parent.as_posix()
    for name in tracked for parent in pathlib.PurePosixPath(name).parents
    if parent.parts
}

def fail(error):
    raise error

total = count = 0
scanned = 0
with tarfile.open(fileobj=sys.stdout.buffer, mode="w|") as archive:
    for directory, dirs, files, fd in os.fwalk(root, onerror=fail, follow_symlinks=False):
        dirs[:] = [d for d in dirs if d not in {".git", ".terraform", "__pycache__", "node_modules", ".venv"}]
        for leaf in [*files, *dirs]:
            scanned += 1
            if scanned > max_files * 10:
                raise ValueError("Too many sandbox workspace entries")
            name = os.path.relpath(os.path.join(directory, leaf), root)
            if name in parents and not stat.S_ISDIR(os.stat(leaf, dir_fd=fd, follow_symlinks=False).st_mode):
                raise ValueError("Sandbox output contains a non-directory in a tracked parent path")
            if name not in tracked and not name.lower().endswith((".tf", ".tf.json", ".tofu", ".tofu.json", ".hcl", ".terraform.lock.hcl")):
                continue
            count += 1
            if count > max_files:
                raise ValueError("Too many sandbox files")
            opened = os.open(leaf, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
            with os.fdopen(opened, "rb") as file:
                info = os.fstat(file.fileno())
                if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                    raise ValueError("Sandbox output must use independent regular files")
                data = file.read(min(max_source, max_total - total) + 1)
                total += len(data)
                if len(data) > max_source or total > max_total:
                    raise ValueError("Sandbox file limit exceeded")
                item = tarfile.TarInfo(name)
                item.mode = stat.S_IMODE(info.st_mode)
                item.size = len(data)
                archive.addfile(item, io.BytesIO(data))
"""


@dataclass(frozen=True)
class _File:
    mode: int
    content: bytes


@dataclass(frozen=True)
class PreparedAdoption:
    files: dict[str, _File]
    plan: list[dict]
    inputs: list[str]
    runtime_names: frozenset[str]


def _git(
    repo: Path, *args: str, data: bytes | None = None, check: bool = True
) -> subprocess.CompletedProcess[bytes]:
    pathspec = [] if args[0] == "check-ignore" else ["--literal-pathspecs"]
    return subprocess.run(
        ["git", "--no-optional-locks", *pathspec, "-C", str(repo), *args],
        input=data, capture_output=True, check=check, timeout=60,
    )


def _path(name: str) -> PurePosixPath:
    path = PurePosixPath(name)
    if (
        not path.parts or path.is_absolute() or path.as_posix() != name or _INVALID_PATH.search(name)
        or any(p == ".." or p.endswith((" ", ".")) or "~" in p
               or PureWindowsPath(p).is_reserved() for p in path.parts)
    ):
        raise ValueError("Invalid checkout-relative path in Terraform sandbox transfer.")
    return path


def _is_private(path: PurePosixPath, *, bound_input: bool = False) -> bool:
    parts = list(path.parts)
    if bound_input and parts[-1].endswith(_VAR_SUFFIXES):
        parts[-1] = parts[-1].split(".tfvars", 1)[0]
    return any(p.casefold() in _PRIVATE_DIRS or _PRIVATE_NAME.search(p) for p in parts)


def _private_content(content: bytes) -> bool:
    if _PRIVATE_KEY.search(content) or _CREDENTIAL.search(content) or _LITERAL_CREDENTIAL.search(content):
        return True
    if content.lstrip().startswith(b"{"):
        try:
            obj = json.loads(content)
        except ValueError:
            return False
        if isinstance(obj, dict):
            return (
                {"terraform_version", "serial", "lineage"} <= obj.keys()
                or {"format_version", "planned_values"} <= obj.keys()
                or any(SENSITIVE_KEY_RE.search(key) for key in obj)
            )
    return False


def _regular_path(repo: Path, path: PurePosixPath) -> Path:
    current = repo
    for index, part in enumerate(path.parts):
        current /= part
        try:
            info = current.lstat()
        except FileNotFoundError:
            return repo / path
        if getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            raise ValueError("Junctions and other reparse points are forbidden in sandbox transfers.")
        if index < len(path.parts) - 1:
            if not stat.S_ISDIR(info.st_mode):
                raise ValueError("Sandbox transfers require regular parent directories.")
        elif not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise ValueError("Sandbox transfers require independent regular files.")
    return current


def _check_case(name: str, entries: dict[str, str]) -> None:
    path = _path(name)
    for part in (path, *path.parents[:-1]):
        actual = part.as_posix()
        canonical = unicodedata.normalize("NFC", actual).casefold()
        if actual != entries.setdefault(canonical, actual):
            raise ValueError("Checkout paths differ only in case or Unicode normalization.")


def _tracked(repo: Path):
    for entry in _git(repo, "ls-files", "--stage", "-z").stdout.decode("utf-8").split("\0"):
        if entry:
            metadata, name = entry.split("\t", 1)
            mode, _, stage = metadata.split()
            yield name, mode, stage


def snapshot_checkout(repo: Path, root: str, *, inputs: list[str] | None = None) -> dict[str, _File]:
    files: dict[str, _File] = {}
    case_entries: dict[str, str] = {}
    total = 0
    input_names = set(inputs or ())
    for name, mode, stage in _tracked(repo):
        bound_input = name in input_names
        if mode in _MODE_IGNORED or _is_private(PurePosixPath(name), bound_input=bound_input):
            continue
        if stage != "0" or mode not in {"100644", "100755"}:
            raise ValueError("The Terraform checkout contains unresolved or unsupported Git entries.")
        relative = _path(name)
        _check_case(name, case_entries)
        path = _regular_path(repo, relative)
        try:
            with path.open("rb") as source:
                content = source.read(min(MAX_SOURCE_BYTES, MAX_REPO_BYTES - total) + 1)
        except FileNotFoundError:
            continue  # Existing local deletion is outside the sandbox's baseline.
        total += len(content)
        if len(content) > MAX_SOURCE_BYTES or total > MAX_REPO_BYTES or len(files) >= MAX_FILES:
            raise ValueError("The Terraform checkout exceeds the sandbox transfer limits.")
        if _private_content(content):
            continue
        if bound_input and SENSITIVE_KEY_RE.search(content.decode("utf-8", errors="replace")):
            continue
        files[name] = _File(int(mode[-3:], 8), content)
    approved_root = PurePosixPath(".") if root.strip() in ("", ".", "./") else _path(root)
    if not any(_is_terraform(name) and _path(name).parent == approved_root for name in files):
        raise ValueError("No tracked Terraform configuration in the approved stack root.")
    return files


def prepare_adoption(
    repo: Path, root: str, variable_files: tuple[str, ...], approvals: list[dict],
    *, runtime_names: frozenset[str] = frozenset(), secret_names: frozenset[str] = frozenset(),
) -> PreparedAdoption:
    for name in variable_files:
        if not _path(name).as_posix().endswith(_VAR_SUFFIXES):
            raise ValueError("Expected a bound Terraform variable file.")
    inputs = variable_paths(root, variable_files, (name for name, _, _ in _tracked(repo)))
    files = snapshot_checkout(repo, root, inputs=inputs)
    resolver = InputResolver({name: file.content for name, file in files.items()}, root, inputs, runtime_names)
    hidden = resolver.sensitive_inputs(secret_names) | resolver.sensitive_defaults(secret_names)
    hidden.update(name for name in inputs if name not in resolver.inputs)
    if hidden.intersection(files):
        files = {name: file for name, file in files.items() if name not in hidden}
        resolver = InputResolver({name: file.content for name, file in files.items()}, root, inputs, runtime_names)
    return PreparedAdoption(files, resolver.plan(approvals), inputs, runtime_names)


def _is_terraform(name: str) -> bool:
    return name.endswith((".tf", ".tf.json", ".tofu", ".tofu.json")) or _path(name).name == "terragrunt.hcl"


async def _exec(
    session: BaseSandboxSession, *command: str, user: str | None = None, timeout: float = 60
) -> bytes:
    result = await session.exec(*command, shell=False, user=user, timeout=timeout)
    if not result.ok():
        raise RuntimeError("The Terraform sandbox workspace transfer failed.")
    return result.stdout


async def seed_workspace(session: BaseSandboxSession, files: dict[str, _File]) -> None:
    archive = io.BytesIO()
    with tarfile.open(fileobj=archive, mode="w") as tar:
        for name, file in files.items():
            item = tarfile.TarInfo(f"repo/{name}")
            item.mode = file.mode
            item.size = len(file.content)
            tar.addfile(item, io.BytesIO(file.content))
    archive.seek(0)
    await session.hydrate_workspace(archive)
    await session.write(Path("/workspace/input-paths.json"), io.BytesIO(json.dumps(sorted(files)).encode()))
    await _exec(session, "/usr/bin/chown", "-R", SANDBOX_USER, SANDBOX_REPO)
    await _exec(
        session, "/bin/sh", "-ec",
        'cd "$1"; git init -q; git -c core.autocrlf=false add -f -- .; '
        'git -c user.name="Terraform Sandbox" -c user.email=sandbox@local commit -qm baseline',
        "sh", SANDBOX_REPO, user=SANDBOX_USER,
    )


async def read_workspace(session: BaseSandboxSession, *, inputs: set[str] | None = None) -> dict[str, _File]:
    payload = await _exec(
        session, "/usr/bin/python3", "-I", "-c", _EXPORT, SANDBOX_REPO, "/workspace/input-paths.json",
        str(MAX_SOURCE_BYTES), str(MAX_REPO_BYTES), str(MAX_FILES),
    )
    return _read_archive(payload, inputs=inputs)


def _read_archive(payload: bytes, *, inputs: set[str] | None = None) -> dict[str, _File]:
    if len(payload) > MAX_REPO_BYTES + MAX_FILES * 4096:
        raise ValueError("Terraform sandbox output exceeds the transfer limit.")
    files: dict[str, _File] = {}
    case_entries: dict[str, str] = {}
    total = 0
    with tarfile.open(fileobj=io.BytesIO(payload), mode="r:") as archive:
        for item in archive:
            name = item.name
            _check_case(name, case_entries)
            total += item.size
            if (
                item.type != tarfile.REGTYPE or name in files
                or _is_private(_path(name), bound_input=name in (inputs or ()))
                or not 0 <= item.size <= MAX_SOURCE_BYTES or total > MAX_REPO_BYTES or len(files) >= MAX_FILES
            ):
                raise ValueError("Invalid file in Terraform sandbox output.")
            with archive.extractfile(item) as source:
                content = source.read()
            files[name] = _File(item.mode, content)
    return files


def validate_edit_paths(changed, root: str, *, allowed_files: set[str] | None = None, work_dir: Path | None = None):
    """Path findings for an agent patch. Callers report these for review; they are not hard blocks."""
    if allowed_files is None:
        return validate_changed_paths(changed, allowed_roots=[root], work_dir=work_dir)
    outside = sorted(set(changed) - allowed_files)
    directories = {str(_path(name).parent) for name in changed}
    result = validate_changed_paths(changed, allowed_roots=directories, work_dir=work_dir)
    if outside:
        result["errors"] = [
            "Changed files outside the Terraform edit plan: " + ", ".join(outside[:20]), *result["errors"],
        ]
    return result


def _verified_changes(repo: Path, before: dict[str, _File], after: dict[str, _File],
                      allowed_files: set[str] | None = None, *, allow_dirty: bool = False) -> list[str]:
    all_names = before.keys() | after.keys()
    case_entries: dict[str, str] = {}
    for name in all_names:
        _check_case(name, case_entries)
    changed = sorted(name for name in all_names if before.get(name) != after.get(name))
    diff_args = ("diff", "--no-ext-diff", "--no-textconv", "--no-renames", "--name-only", "-z")
    dirty = set() if allow_dirty else {
        name for args in (diff_args, (*diff_args, "--cached"))
        for name in _git(repo, *args).stdout.decode("utf-8").split("\0")
    }
    for name in changed:
        path = _path(name)
        if _is_private(path, bound_input=allowed_files is not None and name in allowed_files):
            raise ValueError("The sandbox proposed a private file.")
        target = _regular_path(repo, path)
        original = before.get(name)
        candidate = after.get(name)
        if any(file.mode != 0o644 or len(file.content) > MAX_PATCH_FILE_BYTES
               or b"\0" in file.content or _private_content(file.content) for file in (original, candidate) if file):
            raise ValueError("Patched Terraform files must be non-executable UTF-8 text within the file size limit.")
        for file in (original, candidate):
            if file:
                content = file.content.decode("utf-8")
                if name.endswith(_VAR_SUFFIXES) and SENSITIVE_KEY_RE.search(content):
                    raise ValueError("Sensitive variable files cannot be transferred.")
        if (
            name in dirty
            or (original is None and target.exists())
            or (original is not None and (not target.is_file() or target.read_bytes() != original.content))
        ):
            raise ValueError("The selected Terraform path already changed in the trusted checkout.")
        if original is None:
            result = _git(repo, "check-ignore", "-q", "--", name, check=False)
            if result.returncode != 1:
                raise ValueError("The sandbox proposed an ignored or invalid Terraform path.")
    return changed


def apply_workspace_changes(
    repo: Path, root: str, before: dict[str, _File], after: dict[str, _File],
    *, allowed_files: set[str] | None = None, allow_dirty: bool = False,
) -> tuple[str, list[str]]:
    changed = _verified_changes(repo, before, after, allowed_files, allow_dirty=allow_dirty)
    if not changed:
        return "", []
    # Calculate the diff with trusted Git in a disposable repository. Sandbox Git
    # metadata, staged content, config, hooks, and reported diffs are untrusted.
    with tempfile.TemporaryDirectory(prefix="ballast-terraform-diff-") as tmp:
        scratch = Path(tmp)
        _git(scratch, "init", "-q", "--template=")
        for name in changed:
            if name in before:
                target = scratch / name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(before[name].content)
        if any(name in before for name in changed):
            _git(scratch, "-c", "core.autocrlf=false", "add", "-f", "--", ".")
        for name in changed:
            target = scratch / name
            if name in after:
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(after[name].content)
            else:
                target.unlink()
        added = [name for name in changed if name not in before]
        if added:
            paths = "\0".join(added).encode("utf-8") + b"\0"
            _git(scratch, "add", "-fN", "--pathspec-from-file=-", "--pathspec-file-nul", data=paths)
        diff = _git(
            scratch, "-c", "core.autocrlf=false", "diff", "--no-ext-diff", "--no-textconv", "--no-color",
            "--no-renames", "--text", "--src-prefix=a/", "--dst-prefix=b/",
        ).stdout
    if not diff:
        raise ValueError("The sandbox changes did not produce an applicable Terraform diff.")
    _git(repo, "apply", "--whitespace=nowarn", "-", data=diff)
    return diff.decode("utf-8"), changed

"""Infer onboarding hints from checked-in CI and metadata without running either."""

from __future__ import annotations

import itertools
import posixpath
import re
import shlex
from dataclasses import dataclass, field
from pathlib import PurePosixPath
from typing import Any, Iterator

import hcl2
import yaml

from .base import RepoTree

BACKEND_FIELDS = {
    "bucket": "state_bucket",
    "key": "state_key",
    "region": "backend_region",
    "workspace_key_prefix": "workspace_key_prefix",
}
WORKSPACE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,89}")
VERSION = re.compile(r"\d+\.\d+\.\d+")
AWS_ROLE = re.compile(r"arn:aws:iam::([0-9]{12}):role/[A-Za-z0-9_+=,.@/-]+")
_EXPRESSION = re.compile(r"\$\{\{(.*?)\}\}", re.DOTALL)
_REFERENCE = re.compile(r"""\b(secrets|vars)(?:\.([A-Za-z_]\w*)\b|\[['"]([A-Za-z_]\w*)['"]\])""")
_UNKNOWN = re.compile(r"\$\{(secrets\.[A-Za-z_][A-Za-z0-9_]*|vars\.[A-Za-z_][A-Za-z0-9_]*|unresolved)\}")
_SHELL_ENV = re.compile(r"\$(?:\{([A-Za-z_]\w*)\}|([A-Za-z_]\w*))")
_ENGINES = {"terraform": "terraform", "tofu": "opentofu", "terragrunt": "terragrunt"}


@dataclass(frozen=True)
class Hint:
    value: str | list[str] | dict[str, Any] | None
    source: str
    references: tuple[str, ...] = ()
    incomplete: bool = False

    @property
    def needs_input(self) -> bool:
        return self.value is None or self.incomplete

    def provenance(self) -> dict[str, Any]:
        return {"source": self.source, "needs_input": self.needs_input, "references": self.references}


@dataclass
class EnvironmentHints:
    engine: str
    root: str
    fields: dict[str, Hint]
    tf_vars: dict[str, Hint] = field(default_factory=dict)


def is_workflow(path: str) -> bool:
    return bool(re.fullmatch(r"\.github/workflows/[^/]+\.ya?ml", path))


class _MarkedMap(dict):
    lines: dict[str, int]
    styles: dict[str, str | None]


class _Loader(yaml.BaseLoader):
    def construct_mapping(self, node, deep=False):
        result = _MarkedMap(super().construct_mapping(node, deep=deep))
        result.lines = {key.value: value.start_mark.line + 1 for key, value in node.value}
        result.styles = {key.value: getattr(value, "style", None) for key, value in node.value}
        return result


# Use the marked mapping directly instead of the loader's default plain-dict constructor.
_Loader.add_constructor("tag:yaml.org,2002:map", _Loader.construct_mapping)


def _map(value: Any) -> dict:
    return value if isinstance(value, dict) else {}


def _items(value: Any) -> list:
    return value if isinstance(value, list) else []


def _source(path: str, block: dict, key: str, offset: int = 0) -> str:
    line = getattr(block, "lines", {}).get(key)
    return f"{path}:{line + offset}" if line else path


def _read(tree: RepoTree, path: str) -> str:
    try:
        return tree.read_text(path) if tree.can_read_text() else ""
    except (OSError, ValueError):
        return ""


def _yaml(tree: RepoTree, path: str) -> dict:
    try:
        return _map(yaml.load(_read(tree, path), Loader=_Loader))
    except (yaml.YAMLError, RecursionError):
        return {}


def _path(base: str, value: str) -> str | None:
    if not value or value.startswith("/") or re.search(r"[$~*?\\:\r\n\x00]", value):
        return None
    path = posixpath.normpath(posixpath.join(base, value))
    return None if path == ".." or path.startswith("../") else path


def _unknown(reference: str = "unresolved") -> str:
    return "$" + "{" + reference + "}"


def _resolve(value: Any, contexts: dict[str, dict]) -> str:
    if not isinstance(value, str):
        return _unknown()

    def substitute(match: re.Match) -> str:
        expression = match[1].strip()
        if re.fullmatch(r"\w+(?:\.[\w-]+)+", expression):
            parts = expression.split(".")
            if parts[0] == "env" and parts[1].startswith("TF_VAR_"):
                return _unknown()
            resolved: Any = contexts
            for part in parts:
                resolved = _map(resolved).get(part)
            if isinstance(resolved, Hint):
                return resolved.value if isinstance(resolved.value, str) else (
                    "".join(_unknown(ref) for ref in resolved.references) or _unknown()
                )
            if isinstance(resolved, str) and "${{" in resolved and parts[0] == "matrix":
                return _resolve(resolved, {})
            if isinstance(resolved, str):
                return resolved
        refs = [f"{kind}.{dot or bracket}" for kind, dot, bracket in _REFERENCE.findall(expression)]
        return "".join(_unknown(ref) for ref in refs) or _unknown()

    return _EXPRESSION.sub(substitute, value)


def _hint(value: str, source: str) -> Hint:
    if not value or "$" in value:
        refs = tuple(dict.fromkeys(ref for ref in _UNKNOWN.findall(value) if ref != "unresolved"))
        return Hint(None, source, refs)
    return Hint(value, source)


def _env(path: str, block: dict, contexts: dict) -> dict[str, Hint]:
    env = _map(block.get("env"))
    return {
        name: _hint(_resolve(value, contexts), _source(path, env, name))
        for name, value in env.items()
    }


def _matrix(job: dict) -> Iterator[dict]:
    matrix = _map(job.get("strategy")).get("matrix", {})
    if isinstance(matrix, str):
        yield {}
        return
    matrix = _map(matrix)
    axes = {key: _items(value) for key, value in matrix.items() if key not in {"include", "exclude"}}
    includes = [_map(item) for item in _items(matrix.get("include"))]
    excludes = [_map(item) for item in _items(matrix.get("exclude"))]
    if not axes:
        yield from itertools.islice(includes or [{}], 256)
        return
    if any(not values for values in axes.values()):
        return
    # GitHub permits at most 256 jobs in a matrix.
    rows = [
        dict(zip(axes, values)) for values in itertools.islice(itertools.product(*axes.values()), 256)
    ]
    rows = [row for row in rows if not any(row | excluded == row for excluded in excludes)]
    expanded = [row.copy() for row in rows]
    for addition in includes:
        matched = False
        for original, row in zip(rows, expanded):
            if all(original[key] == addition[key] for key in original.keys() & addition.keys()):
                row.update(addition)
                matched = True
        if not matched:
            expanded.append(addition)
    yield from expanded[:256]


def _backend_file(tree: RepoTree, path: str) -> dict[str, Hint] | None:
    raw = _read(tree, path)
    if not raw:
        return None
    try:
        doc = hcl2.loads(raw)
    except Exception:
        return None
    result = {
        field: _hint(doc[key], path)
        for key, field in BACKEND_FIELDS.items()
        if isinstance(doc.get(key), str)
    }
    result.update(_state_account_hint(doc.get("role_arn"), path))
    assumed = doc.get("assume_role")
    if isinstance(assumed, list):
        assumed = next(iter(assumed), {})
    if isinstance(assumed, dict):
        result.update(_state_account_hint(assumed.get("role_arn"), path))
    return result


def _state_account_hint(role: Any, source: str) -> dict[str, Hint]:
    match = AWS_ROLE.fullmatch(str(role or ""))
    return {"state_account_id": Hint(match[1], source)} if match else {}


def _options(args: list[str], name: str) -> Iterator[str]:
    for index, arg in enumerate(args):
        if arg.startswith(name + "="):
            yield arg.split("=", 1)[1]
        elif arg == name and index + 1 < len(args):
            yield args[index + 1]


def _backend_options(tree: RepoTree, root: str, args: list[str], source: str) -> Iterator[tuple[str, Hint]]:
    for option in _options(args, "-backend-config"):
        name, separator, value = option.partition("=")
        if separator and not option.startswith(("./", "../")):
            if name in BACKEND_FIELDS:
                yield BACKEND_FIELDS[name], _hint(value, source)
            if name in {"role_arn", "assume_role.role_arn"}:
                yield from _state_account_hint(value, source).items()
            if name == "assume_role":
                try:
                    assumed = hcl2.loads("assume_role = " + value).get("assume_role", {})
                    yield from _state_account_hint(assumed.get("role_arn"), source).items()
                except Exception:
                    pass
            continue
        path = _path(root, option)
        config = _backend_file(tree, path) if path is not None else None
        if config is not None:
            yield from config.items()
        else:
            references = _hint(option, source).references
            for field in BACKEND_FIELDS.values():
                yield field, Hint(None, source, references)


def _var_files(tree: RepoTree, root: str, args: list[str], source: str) -> Hint:
    files: list[str] = []
    unresolved: list[str] = []
    incomplete = False
    for option in _options(args, "-var-file"):
        rel = _path(".", option)
        if rel is not None and rel.endswith((".tfvars", ".tfvars.json")) and (
            posixpath.normpath(posixpath.join(root, rel)) in tree.files
        ):
            if rel in files:
                files.remove(rel)
            files.append(rel)
        else:
            incomplete = True
            unresolved.extend(_hint(option, source).references)
    return Hint(files, source, tuple(dict.fromkeys(unresolved)), incomplete)


def _commands(run: str) -> Iterator[tuple[int, list[str]]]:
    start = 0
    lines: list[str] = []
    for index, line in enumerate(run.splitlines()):
        if not lines:
            start = index
        if line.rstrip().endswith("\\"):
            lines.append(line.rstrip()[:-1])
            continue
        lines.append(line)
        lexer = shlex.shlex(" ".join(lines), posix=True, punctuation_chars=";&|<>")
        lexer.whitespace_split = True
        lines.clear()
        try:
            tokens = list(lexer)
        except ValueError:
            continue
        command: list[str] = []
        for token in [*tokens, ";"]:
            if token in (";", "&&", "||", "|", "&", ";;"):
                if command:
                    yield start, command
                command = []
            else:
                command.append(token)


def _shell_value(value: str, env: dict[str, Hint]) -> str:
    def substitute(match: re.Match) -> str:
        name = match[1] or match[2]
        hint = env.get(name)
        if hint is None or name.startswith("TF_VAR_"):
            return _unknown()
        if hint.value is None:
            return "".join(_unknown(ref) for ref in hint.references) or _unknown()
        return hint.value if isinstance(hint.value, str) else _unknown()

    return _SHELL_ENV.sub(substitute, value)


def _workflow_job(
    tree: RepoTree, path: str, defaults: dict, job: dict, contexts: dict, env: dict[str, Hint],
) -> Iterator[EnvironmentHints]:
    aws: dict[str, Hint] = {}
    versions: dict[str, Hint] = {}
    backends: dict[tuple[str, str], dict[str, Hint]] = {}
    selected: dict[tuple[str, str], Hint] = {}
    fallback: dict[tuple[str, str], EnvironmentHints] = {}
    deployed: set[tuple[str, str]] = set()
    last_plan: dict[tuple[str, str], EnvironmentHints] = {}
    saved_plans: dict[tuple[str, str, str], EnvironmentHints] = {}
    for raw_step in _items(job.get("steps")):
        step = _map(raw_step)
        step_env = env | _env(path, step, {**contexts, "env": env})
        scope = {**contexts, "env": step_env}
        uses = str(step.get("uses", "")).split("@", 1)[0]
        inputs = _map(step.get("with"))
        version_setup = {
            "hashicorp/setup-terraform": ("terraform", "terraform_version"),
            "opentofu/setup-opentofu": ("opentofu", "tofu_version"),
        }.get(uses)
        if version_setup:
            engine, key = version_setup
            if key in inputs:
                versions[engine] = _hint(_resolve(inputs[key], scope), _source(path, inputs, key))
        if uses == "aws-actions/configure-aws-credentials":
            aws = {
                dest: _hint(_resolve(inputs[key], scope), _source(path, inputs, key))
                for key, dest in (("role-to-assume", "ci_role_arn"), ("aws-region", "ci_region"))
                if key in inputs
            }
            role = aws.get("ci_role_arn")
            if role and isinstance(role.value, str) and not AWS_ROLE.fullmatch(role.value):
                aws["ci_role_arn"] = Hint(None, role.source)
        if not isinstance(step.get("run"), str):
            continue
        cwd = _path(".", _resolve(step.get("working-directory", defaults.get("working-directory", ".")), scope))
        literal_block = getattr(step, "styles", {}).get("run") == "|"
        # Tokenize the author-written script before substituting values, keeping expressions
        # with embedded whitespace together and preventing data from becoming shell syntax.
        expressions: dict[str, str] = {}

        def placeholder(match: re.Match) -> str:
            token = f"\x01{len(expressions)}\x02"
            expressions[token] = _resolve(match[0], scope)
            return token

        run = _EXPRESSION.sub(placeholder, step["run"])
        shell_env = step_env.copy()
        for offset, tokens in _commands(run):
            source = _source(path, step, "run", offset + 1 if literal_block else 0)
            command_env = shell_env.copy()
            args = [
                re.sub(r"\x01\d+\x02", lambda match: expressions[match[0]], _shell_value(token, shell_env))
                for token in tokens
            ]
            exported = bool(args and args[0] == "export")
            if exported:
                args.pop(0)
            while args and re.match(r"^[A-Za-z_]\w*=", args[0]):
                name, value = args.pop(0).split("=", 1)
                command_env[name] = _hint(value, source)
            if exported or not args:
                shell_env = command_env
                continue
            if cwd is None or not args:
                continue
            if args[0] == "cd" and len(args) == 2:
                cwd = _path(cwd, args[1])
                continue
            engine = _ENGINES.get(args.pop(0))
            if engine is None or not args:
                continue
            root = cwd
            if args[0].startswith(("-chdir=", "--terragrunt-working-dir=", "--working-dir=")):
                root = _path(cwd, args.pop(0).split("=", 1)[1])
            elif args[0] in {"-chdir", "--terragrunt-working-dir", "--working-dir"} and len(args) > 1:
                args.pop(0)
                root = _path(cwd, args.pop(0))
            if engine == "terragrunt" and args[:2] == ["run", "--"]:
                args = args[2:]
            if root is None or not args:
                continue
            verb, *options = args
            if verb not in {"init", "workspace", "plan", "apply", "destroy"}:
                continue
            key = (engine, root)
            backend = backends.setdefault(key, {})
            if verb == "init":
                backend.update(_backend_options(tree, root, options, source))
            if verb == "workspace" and len(options) >= 2 and options[0] in {"select", "new"}:
                names = [option for option in options[1:] if not option.startswith("-")]
                if names:
                    selected[key] = _hint(names[0], source)
            workspace = command_env.get("TF_WORKSPACE") or selected.get(key) or Hint("default", source)
            if workspace.value is not None and not WORKSPACE.fullmatch(workspace.value):
                workspace = Hint(None, workspace.source)
            fields = {**backend, **aws, "workspace": workspace}
            if engine in versions:
                fields["engine_version"] = versions[engine]
            elif engine == "terragrunt" and len(versions) == 1:
                underlying, pin = next(iter(versions.items()))
                fields["underlying_version"] = pin
                fields["underlying_engine"] = Hint(underlying, pin.source)
            tf_vars = {
                name[7:]: Hint(None, hint.source, hint.references, incomplete=hint.needs_input)
                for name, hint in command_env.items() if re.fullmatch(r"TF_VAR_[A-Za-z_]\w*", name)
            }
            if verb in {"plan", "apply", "destroy"}:
                files = _var_files(tree, root, options, source)
                fields["var_files"] = files
                prior = last_plan.get(key)
                saved = next((saved_plans[(*key, arg)] for arg in options
                              if (*key, arg) in saved_plans), None)
                if saved is not None:
                    prior = saved
                if verb == "apply" and not files.value and not files.needs_input and prior and any(
                    (*key, arg) in saved_plans or arg.endswith((".tfplan", ".plan")) for arg in options
                ):
                    fields["var_files"] = prior.fields["var_files"]
                    tf_vars = prior.tf_vars | tf_vars
            candidate = EnvironmentHints(engine, root, fields, tf_vars)
            if verb == "plan":
                last_plan[key] = candidate
                for output in _options(options, "-out"):
                    saved_plans[(*key, output)] = candidate
            if verb in {"plan", "apply", "destroy"}:
                yield candidate
                deployed.add(key)
            fallback[key] = candidate
    for key, candidate in fallback.items():
        if key not in deployed:
            yield candidate


def infer_workflows(tree: RepoTree) -> Iterator[EnvironmentHints]:
    """Read GitHub Actions and local reusable workflows from the same pinned tree."""
    workflows = {path: _yaml(tree, path) for path in sorted(tree.files) if is_workflow(path)}
    visits = 0

    def walk(path: str, supplied: dict, secrets: dict, stack: tuple[str, ...]) -> Iterator[EnvironmentHints]:
        nonlocal visits
        if path in stack or len(stack) >= 5:
            return
        doc = workflows[path]
        call = _map(_map(doc.get("on")).get("workflow_call"))
        inputs = {
            name: _map(spec)["default"] for name, spec in _map(call.get("inputs")).items()
            if "default" in _map(spec)
        } | supplied
        base_contexts = {"inputs": inputs, "secrets": secrets}
        workflow_env = _env(path, doc, base_contexts)
        workflow_defaults = _map(_map(doc.get("defaults")).get("run"))
        for raw_job in _map(doc.get("jobs")).values():
            job = _map(raw_job)
            for matrix in _matrix(job):
                visits += 1
                if visits > 4096:
                    return
                contexts = {**base_contexts, "matrix": matrix, "env": workflow_env}
                called = str(job.get("uses", "")).removeprefix("./")
                if called in workflows and str(job.get("uses")).startswith("./"):
                    overrides = {name: _resolve(value, contexts) for name, value in _map(job.get("with")).items()}
                    mapping = job.get("secrets")
                    mapped = secrets if mapping == "inherit" else {
                        name: _resolve(value, contexts) for name, value in _map(mapping).items()
                    }
                    yield from walk(called, overrides, mapped, (*stack, path))
                else:
                    env = workflow_env | _env(path, job, contexts)
                    defaults = workflow_defaults | _map(_map(job.get("defaults")).get("run"))
                    candidates = list(_workflow_job(tree, path, defaults, job, contexts, env))
                    # One resolved root in this job/matrix invocation is a separate CI deploy unit.
                    if len({candidate.root for candidate in candidates}) == 1:
                        for candidate in candidates:
                            candidate.fields["pr_group"] = Hint("root", "deployed separately in your CI")
                    yield from candidates

    for path, doc in workflows.items():
        triggers = doc.get("on")
        if triggers == "workflow_call" or set(_map(triggers)) == {"workflow_call"} or triggers == ["workflow_call"]:
            continue
        dispatch = _map(_map(triggers).get("workflow_dispatch"))
        choices = {name: _items(_map(spec).get("options")) or [_map(spec).get("default", "")]
                   for name, spec in _map(dispatch.get("inputs")).items()}
        combinations = itertools.islice(itertools.product(*choices.values()), 256)
        for values in combinations:
            yield from walk(path, dict(zip(choices, values)), {}, ())


def infer_atlantis(tree: RepoTree) -> Iterator[EnvironmentHints]:
    for path in ("atlantis.yaml", "atlantis.yml"):
        doc = _yaml(tree, path)
        for raw_project in _items(doc.get("projects")):
            project = _map(raw_project)
            root = _path(".", str(project.get("dir", ".")))
            if root is None:
                continue
            workspace = str(project.get("workspace", "default"))
            fields = {
                "workspace": Hint(workspace if WORKSPACE.fullmatch(workspace) else None, path),
                "var_files": Hint([], path),
            }
            if "terraform_version" in project:
                fields["engine_version"] = _hint(str(project["terraform_version"]), path)
            workflow = _map(_map(doc.get("workflows")).get(str(project.get("workflow", "default"))))
            for command in ("init", "plan"):
                for step in _items(_map(workflow.get(command)).get("steps")):
                    args = [arg for arg in _items(_map(_map(step).get(command)).get("extra_args"))
                            if isinstance(arg, str)]
                    if command == "init":
                        fields.update(_backend_options(tree, root, args, path))
                    elif args:
                        fields["var_files"] = _var_files(tree, root, args, path)
            yield EnvironmentHints("terraform", root, fields)


def infer_root_metadata(tree: RepoTree, root: str, engine: str) -> dict[str, Hint]:
    """Read exact CLI pins and a single conventional backend input file."""
    pins = (".opentofu-version",) if engine == "opentofu" else (".terraform-version",)
    tool = "opentofu" if engine == "opentofu" else "terraform"
    directory = PurePosixPath(root)
    version: dict[str, Hint] = {}
    for parent in (directory, *directory.parents):
        for name in (*pins, ".tool-versions"):
            path = str(parent / name)
            raw = _read(tree, path).strip()
            if name == ".tool-versions":
                raw = next((words[1] for line in raw.splitlines() if len(words := line.split()) > 1 and words[0] == tool), "")
            if VERSION.fullmatch(raw):
                version["engine_version"] = Hint(raw, path)
                break
        if version:
            break

    files = [
        path for path in tree.files
        if str(PurePosixPath(path).parent) == root
        and (path.endswith(".tfbackend") or PurePosixPath(path).name == "backend.hcl")
    ]
    if len(files) == 1:
        return version | (_backend_file(tree, files[0]) or {})
    return version

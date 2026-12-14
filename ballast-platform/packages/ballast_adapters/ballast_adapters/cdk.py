"""AWS CDK app synthesis in isolated install and offline execution stages."""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from pathlib import PurePosixPath
from urllib.parse import urlsplit
from uuid import uuid4

from ._cfn_inputs import IGNORED, git_tree, match, read_file, safe_path
from .base import BoundUnit, ConsumerResolution, DetectedUnit, OpaqueDependency, StaticCheckResult, UnregisteredConsumer
from .cloudformation import CloudFormationAdapter, digest


def _project_path(root, file):
    return str(PurePosixPath(root, file))


#: Reason carried by OpaqueDependency when only a synthesized base/head comparison can scope a change.
CDK_ASSEMBLY_COMPARE_REASON = "CDK code can read the entire tracked tree. Compare synthesized base and head assemblies."


def _object(raw):
    try:
        result = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError("Invalid CDK JSON input") from exc
    if not isinstance(result, dict):
        raise ValueError("Expected a CDK JSON object")
    return result


def _lock_entries(lock):
    entries = lock.get("packages")
    if lock.get("lockfileVersion") not in {2, 3} or not isinstance(entries, dict) or "" not in entries:
        raise ValueError("CDK requires a committed npm v2 or v3 package-lock.json")
    for path, entry in entries.items():
        if not path:
            continue
        if not isinstance(entry, dict) or entry.get("link") or entry.get("hasInstallScript"):
            raise ValueError("CDK dependencies cannot use links, bundle dependencies, or require install scripts")
        if entry.get("inBundle"):
            if "/node_modules/" not in path or path.rsplit("/node_modules/", 1)[0] not in entries:
                raise ValueError("CDK dependencies cannot use links, bundle dependencies, or require install scripts")
            continue
        raw = entry.get("resolved")
        parsed = urlsplit(raw if isinstance(raw, str) else "")
        if (parsed.scheme != "https" or parsed.netloc != "registry.npmjs.org" or parsed.query or parsed.fragment or
            not re.fullmatch(r"/[A-Za-z0-9@_.%/-]+\.tgz", parsed.path) or
            any(p in {".", ".."} for p in parsed.path.split("/"))):
            raise ValueError("CDK lockfile contains a dependency outside the approved npm registry")
        if not re.fullmatch(r"sha512-[A-Za-z0-9+/]+={0,2}", str(entry.get("integrity", ""))):
            raise ValueError("CDK npm dependencies require SHA-512 integrity pins")
        yield entry, parsed.path


def _read_project(reader, files, root, cfg):
    def read(name):
        return _object(reader(_project_path(root, name)))

    if cfg.get("runtime", "node20") != "node20":
        raise ValueError("The CDK sandbox currently supports npm projects on Node.js 20")
    app = read("cdk.json")
    if not isinstance(app.get("app"), str) or not app["app"].strip():
        raise ValueError("CDK requires an app command in cdk.json")
    package = read("package.json")
    if "workspaces" in package or any(k in package.get("scripts", {}) for k in
                                     ("preinstall", "install", "postinstall", "prepare")):
        raise ValueError("CDK workspaces and lifecycle install scripts are unsupported")
    lock = read("package-lock.json")
    list(_lock_entries(lock))
    expected = cfg.get("cdk_version")
    declared = lock["packages"].get("node_modules/aws-cdk", {}).get("version")
    if not isinstance(declared, str) or not re.fullmatch(r"2\.[0-9]+\.[0-9]+", declared) or (expected and declared != expected):
        raise ValueError("Pin the aws-cdk v2 CLI to the bound version in package-lock.json")
    context_path = _project_path(root, "cdk.context.json")
    context = read("cdk.context.json") if context_path in files else {}
    overrides = cfg.get("context_overrides", {})
    if any(key not in context or context[key] != value for key, value in overrides.items()):
        raise ValueError("CDK lookup overrides must already be pinned in cdk.context.json")
    return lock


def _sandbox(image, source, cwd, network, args, *, output=None, timeout):
    # The image is trusted, but neither its default entry point nor its environment
    # should influence the command. Only these isolated paths are mounted.
    name = f"ballast-cdk-{uuid4().hex}"
    command = [
        "docker", "run", "--rm", "--pull=never", "--name", name, "--cap-drop=ALL", "--security-opt=no-new-privileges",
        "--read-only", "--tmpfs", "/tmp:rw,nosuid,nodev,size=512m", "--cpus=2", "--memory=2g", "--pids-limit=128",
        f"--network={network}", "--entrypoint=/usr/bin/env", "--workdir", cwd,
        "--mount", f"type=bind,src={source.resolve()},dst=/source" + (",readonly" if output else ""),
    ]
    if hasattr(os, "getuid"):
        command.extend(["--user", f"{os.getuid()}:{os.getgid()}"])
    if output:
        command.extend(["--mount", f"type=bind,src={output.resolve()},dst=/assembly"])
    command.extend([
        image, "-i", "HOME=/tmp", "PATH=/usr/local/bin:/usr/bin:/bin",
        "CI=true", "CDK_DISABLE_CLI_TELEMETRY=1", *args,
    ])
    try:
        result = subprocess.run(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True, timeout=15, check=False)
        raise TimeoutError("CDK sandbox operation timed out") from exc
    if result.returncode:
        raise ValueError("CDK sandbox failed. Check the lockfile, cached context, asset bundling, and runtime.")


def _install_config():
    offline = os.environ.get("BALLAST_SANDBOX_OFFLINE_ONLY", "").lower() == "true"
    if offline:
        return "none", "https://registry.npmjs.org", ["/opt/ballast/npm-cache", "--offline"]
    network = match(os.environ.get("BALLAST_CDK_REGISTRY_NETWORK"), r"[A-Za-z0-9_.-]+", "registry network")
    proxy = os.environ.get("BALLAST_CDK_REGISTRY_PROXY", "").rstrip("/")
    if not re.fullmatch(r"https?://[A-Za-z0-9.-]+(?::[0-9]+)?(?:/[A-Za-z0-9_-]+)*", proxy):
        raise ValueError("Configure an allow-listed CDK npm registry proxy")
    inspect = subprocess.check_output(
        ["docker", "network", "inspect", "--format", "{{.Internal}}", network], text=True, timeout=15,
    )
    if inspect.strip() != "true":
        raise ValueError("CDK npm installs require an internal Docker network connected only to the registry proxy")
    return network, proxy, ["/tmp/npm-cache"]


def _assembly(output, *, warnings=None):
    manifest = _object(read_file(output, "manifest.json"))
    if manifest.get("missing"):
        raise ValueError("CDK synth reported lookups missing from cdk.context.json")
    stacks = {}
    for key, artifact in manifest.get("artifacts", {}).items():
        kind = artifact.get("type")
        if kind == "cdk:cloud-assembly":
            directory = safe_path(artifact["properties"]["directoryName"], directory=True)
            if directory == ".":
                raise ValueError("A nested CDK assembly must be in a child directory")
            nested = output
            for part in PurePosixPath(directory).parts:
                nested /= part
                if nested.is_symlink() or nested.is_junction():
                    raise ValueError("Nested CDK assemblies must stay inside the output directory")
            if warnings is not None:
                warnings.append("CDK synthesized a nested cloud assembly. Review affected stack coverage.")
            for identity, template in _assembly(nested, warnings=warnings).items():
                if identity in stacks:
                    raise ValueError("Duplicate CDK stack binding in the cloud assembly")
                stacks[identity] = template
            continue
        if kind != "aws:cloudformation:stack":
            continue
        props = artifact["properties"]
        name = props.get("stackName", key)
        environment = artifact.get("environment")
        identity = f"{environment}/{name}"
        if identity in stacks:
            raise ValueError("Duplicate CDK stack binding in the cloud assembly")
        stacks[identity] = _object(read_file(output, props["templateFile"]))
    return stacks


class CdkAdapter(CloudFormationAdapter):
    engine = "cdk"
    _extra_fields = {"cdk_app_dir", "runtime", "cdk_version", "context_overrides", "bootstrap_qualifier"}

    def detect(self, repo_tree):
        results = []
        for path in sorted(repo_tree.files):
            file = PurePosixPath(path)
            if file.name != "cdk.json" or IGNORED.intersection(file.parts):
                continue
            root = str(file.parent)
            evidence = tuple(p for p in (path, _project_path(root, "cdk.context.json"),
                                          _project_path(root, "package-lock.json")) if p in repo_tree.files)
            results.append(DetectedUnit(self.engine, root, file.parent.name or "default", evidence, {"cdk_app_dir": root}))
        return results

    def _validate_config(self, cfg, path):
        if safe_path(cfg.get("cdk_app_dir"), directory=True) != path:
            raise ValueError("CDK application directory must equal the bound path")
        if cfg.get("runtime") not in {"node20", "python312", "go122", "java21"}:
            raise ValueError("Invalid CDK runtime")
        match(cfg.get("cdk_version"), r"2\.[0-9]+\.[0-9]+", "cdk_version")
        match(cfg.get("bootstrap_qualifier", "hnb659fds"), r"[A-Za-z0-9]{1,10}", "bootstrap_qualifier")
        overrides = cfg.get("context_overrides", {})
        if not isinstance(overrides, dict) or any(not isinstance(key, str) for key in overrides):
            raise ValueError("CDK context overrides must be an object")

    def _compatibility_issues(self, unit, tree):
        cfg = unit.engine_config if isinstance(unit, BoundUnit) else unit.prefill
        _read_project(tree.read_text, tree.files, cfg["cdk_app_dir"], cfg)
        return [], set(cfg.get("resource_types", ()))

    def consumers(self, repo_tree, base_rev, head_rev, changed_paths, registered_units):
        """Scope changes by assembly, since Node code can read files anywhere in the checkout."""
        units = tuple(unit for unit in registered_units if unit.identity.engine == self.engine)
        changed = [p for p in changed_paths if p and not IGNORED.intersection(PurePosixPath(p).parts)]
        if not changed:
            return ConsumerResolution((), (), (), {}, (), frozenset())
        registered_apps = {unit.engine_config["cdk_app_dir"] for unit in units}
        detected_apps = {u.path for u in self.detect(repo_tree)}
        # A deleted cdk.json can only be identified from the changed paths in a head tree.
        detected_apps.update(str(PurePosixPath(p).parent) for p in changed if PurePosixPath(p).name == "cdk.json")
        unregistered = tuple(
            UnregisteredConsumer(self.engine, app, "CDK app is not onboarded and its assembly cannot be compared",
                                 tuple(changed))
            for app in sorted(detected_apps - registered_apps)
        )
        opaque = tuple(OpaqueDependency(app, changed[0], CDK_ASSEMBLY_COMPARE_REASON)
                       for app in sorted(registered_apps))
        return ConsumerResolution(units, unregistered, opaque, {p: tuple(sorted(registered_apps)) for p in changed},
                                  (), frozenset(changed))

    def static_security_check(self, unit, repo_dir, base_rev, head_rev, changed_paths, *, mode, protect_adoption):
        tree, entries = git_tree(repo_dir, head_rev)
        blocked_names = {"package.json", "package-lock.json", "cdk.json", "cdk.context.json", ".npmrc"}
        errors = [f"CDK PR cannot change executable modes, entrypoints, or dependency/context configuration: {path}"
                  for path in changed_paths if entries.get(path) not in {None, "100644"} or
                  PurePosixPath(path).name in blocked_names]
        if protect_adoption:
            errors.append("CDK attribute adoption is unsupported")
        errors.extend(rule.message for rule in self.compatibility(unit, tree).rules if rule.status == "fail")
        return StaticCheckResult((), tuple(errors), tuple(changed_paths))

    def _prepare_template(self, unit, ctx, projection):
        cfg = unit.engine_config
        if cfg["runtime"] != "node20":
            raise ValueError("The CDK sandbox currently supports npm projects on Node.js 20")
        image = match(os.environ.get("BALLAST_CDK_NODE20_IMAGE"),
                      r"[A-Za-z0-9./:_-]+@sha256:[0-9a-f]{64}", "CDK sandbox image digest")
        rows = subprocess.check_output(["git", "-C", str(ctx.repo_dir), "ls-files", "--stage", "-z"]).decode("utf-8")
        files = {}
        for row in filter(None, rows.split("\0")):
            metadata, path = row.split("\t", 1)
            mode, _, stage = metadata.split()
            parts = PurePosixPath(path)
            if IGNORED.intersection(parts.parts):
                continue
            safe_path(path)
            if mode not in {"100644", "100755"} or stage != "0" or parts.name in {".npmrc", ".netrc", ".gitmodules"}:
                raise ValueError("CDK sandbox input contains a prohibited git mode or configuration")
            if parts.name == ".env" or parts.name.startswith(".env."):
                raise ValueError("CDK sandbox input cannot contain environment files")
            files[path] = ctx.repo_dir / path
        root = cfg["cdk_app_dir"]
        lock = _read_project(lambda p: read_file(ctx.repo_dir, p), files, root, cfg)
        source = projection / "source"
        output = projection / "assembly"
        output.mkdir()
        for relative, original in files.items():
            if any(p.is_symlink() for p in (original, *original.parents) if p != ctx.repo_dir):
                raise ValueError("CDK sandbox does not accept symlinks")
            destination = source / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(original, destination)
        network, proxy, cache = _install_config()
        if network != "none":
            for entry, tarball in _lock_entries(lock):
                entry["resolved"] = proxy + tarball
            # npm v2 also has a legacy dependency section. npm consumes the
            # canonical packages section for v3.
            lock.pop("dependencies", None)
            lock["lockfileVersion"] = 3
            (source / _project_path(root, "package-lock.json")).write_text(json.dumps(lock), encoding="utf-8")
        cwd = "/source" if root == "." else f"/source/{root}"
        _sandbox(image, source, cwd, network, [
            "npm", "ci", "--ignore-scripts", "--no-audit", "--no-fund",
            f"--registry={proxy}", "--cache", *cache,
        ], timeout=min(180, ctx.timeout_seconds))
        _sandbox(image, source, cwd, "none", [
            "./node_modules/.bin/cdk", "synth", "--no-lookups", "--output", "/assembly", "--quiet",
        ], output=output, timeout=min(180, ctx.timeout_seconds))
        warnings = []
        stacks = _assembly(output, warnings=warnings)
        identity = unit.identity
        key = f"aws://{identity.account_id}/{identity.region}/{identity.workspace}"
        if key not in stacks:
            raise ValueError("CDK did not synthesize the bound stack name, account, and region")
        return stacks[key], {"assembly": {name: digest(template) for name, template in stacks.items()},
                             "assembly_stack": key, "assembly_warnings": warnings}

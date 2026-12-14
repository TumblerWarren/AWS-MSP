"""Prepare digest-pinned Docker images, plugins, and internal allow-listed proxies for CDK/Pulumi CI jobs.

Runs on GitHub-hosted runners (ubuntu-latest) when pre-built self-hosted runner variables
are not configured. Never runs user repo code; only pulls digest-pinned images, installs
exact locked Pulumi provider plugins, and starts strict allow-list proxies on internal
Docker networks.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path
from uuid import uuid4

_SCRIPTS_DIR = Path(__file__).resolve().parent
_CANDIDATE_PACKAGE_DIRS = (
    _SCRIPTS_DIR.parent / "packages" / "ballast_policy",
    _SCRIPTS_DIR.parent / "packages" / "ballast_adapters",
)
for _p in (str(_SCRIPTS_DIR), *(str(d) for d in _CANDIDATE_PACKAGE_DIRS if d.is_dir())):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from ballast_adapters import get_adapter  # noqa: E402

_IMAGE_RE = re.compile(r"^[A-Za-z0-9./:_-]+@sha256:[0-9a-f]{64}$")

_REGISTRY_PROXY_JS = r"""
const http = require('http');
const https = require('https');
const allowedPath = /^\/[A-Za-z0-9@_.%/-]+\.tgz$/;
const server = http.createServer((req, res) => {
  if ((req.method !== 'GET' && req.method !== 'HEAD') || !req.url || !allowedPath.test(req.url)
      || req.url.split('/').some((p) => p === '.' || p === '..')) {
    res.writeHead(403);
    return res.end('Forbidden');
  }
  const upstream = https.request('https://registry.npmjs.org' + req.url, { method: req.method }, (upRes) => {
    res.writeHead(upRes.statusCode || 502, upRes.headers);
    upRes.pipe(res);
  });
  upstream.on('error', () => {
    if (!res.headersSent) res.writeHead(502);
    res.end('Bad Gateway');
  });
  upstream.end();
});
server.listen(8080, '0.0.0.0', () => console.log('READY'));
""".strip()

_EGRESS_PROXY_JS = r"""
const http = require('http');
const net = require('net');
const allow = JSON.parse(process.env.BALLAST_EGRESS_ALLOWLIST || '[]');
function allowedHost(host) {
  return allow.some((pat) => (
    pat.startsWith('*.')
      ? host.endsWith(pat.slice(1)) && host.length > pat.length - 1
      : host === pat
  ));
}
const server = http.createServer((req, res) => {
  res.writeHead(405);
  res.end('Method Not Allowed');
});
server.on('connect', (req, clientSocket, head) => {
  const target = String(req.url || '');
  const idx = target.lastIndexOf(':');
  const host = idx > 0 ? target.slice(0, idx).toLowerCase() : '';
  const port = idx > 0 ? Number(target.slice(idx + 1)) : 0;
  if (port !== 443 || !host || !allowedHost(host)) {
    clientSocket.write('HTTP/1.1 403 Forbidden\r\n\r\n');
    return clientSocket.destroy();
  }
  const srvSocket = net.connect(443, host, () => {
    clientSocket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
    if (head && head.length) srvSocket.write(head);
    srvSocket.pipe(clientSocket);
    clientSocket.pipe(srvSocket);
  });
  srvSocket.on('error', () => clientSocket.destroy());
  clientSocket.on('error', () => srvSocket.destroy());
});
server.listen(8443, '0.0.0.0', () => console.log('READY'));
""".strip()


def _state_path() -> Path:
    return Path(os.environ.get("RUNNER_TEMP", "/tmp")) / "ballast-sandbox-resources.json"


def _load_state() -> dict[str, list[str]]:
    path = _state_path()
    if path.is_file():
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return {"containers": list(data.get("containers") or []), "networks": list(data.get("networks") or [])}
        except (OSError, ValueError):
            pass
    return {"containers": [], "networks": []}


def _save_state(state: dict[str, list[str]]) -> None:
    path = _state_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(state), encoding="utf-8")


def _write_outputs(pairs: dict[str, str]) -> None:
    out_path = os.environ.get("GITHUB_OUTPUT")
    if not out_path:
        return
    with Path(out_path).open("a", encoding="utf-8") as stream:
        for k, v in pairs.items():
            stream.write(f"{k}={v}\n")


def _ensure_image(image: str, label: str) -> None:
    if not image or not _IMAGE_RE.fullmatch(image):
        raise ValueError(f"Invalid or missing {label}: expected <repo>@sha256:<64 hex>")
    inspect = subprocess.run(["docker", "image", "inspect", image], capture_output=True, check=False)
    if inspect.returncode != 0:
        subprocess.run(["docker", "pull", image], check=True)


def _start_proxy(image: str, net_name: str, script: str, port: int, *, env: dict[str, str] | None = None) -> str:
    state = _load_state()
    suffix = uuid4().hex[:10]
    cname = f"ballast-proxy-{suffix}"
    subprocess.run(["docker", "network", "create", "--internal", net_name], check=True, capture_output=True)
    state["networks"].append(net_name)
    _save_state(state)

    cmd = [
        "docker", "run", "-d", "--name", cname,
        "--cap-drop=ALL", "--security-opt=no-new-privileges",
        "--read-only", "--tmpfs", "/tmp:rw,nosuid,nodev,size=64m",
        "--cpus=1", "--memory=256m", "--pids-limit=64",
        "--network=bridge", "--entrypoint=/usr/bin/env",
        image, "-i", "PATH=/usr/local/bin:/usr/bin:/bin",
        *(f"{k}={v}" for k, v in (env or {}).items()),
        "node", "-e", script,
    ]
    subprocess.run(cmd, check=True, capture_output=True)
    state["containers"].append(cname)
    _save_state(state)

    subprocess.run(["docker", "network", "connect", net_name, cname], check=True, capture_output=True)
    deadline = time.monotonic() + 15.0
    while time.monotonic() < deadline:
        logs = subprocess.run(["docker", "logs", cname], capture_output=True, text=True, check=False)
        if "READY" in (logs.stdout or ""):
            break
        time.sleep(0.25)
    else:
        raise RuntimeError(f"Proxy container {cname} failed to become ready")

    ip = subprocess.check_output(
        ["docker", "inspect", "--format", f"{{{{(index .NetworkSettings.Networks \"{net_name}\").IPAddress}}}}", cname],
        text=True,
    ).strip()
    if not ip:
        raise RuntimeError(f"Proxy container {cname} has no IP on {net_name}")
    return f"http://{ip}:{port}"


def _install_pulumi_aws_plugin(image: str, project_path: str) -> str:
    candidate = Path("candidate").resolve()
    root = candidate if project_path in ("", ".") else candidate / project_path
    lock_file = root / "package-lock.json"
    if not lock_file.is_file():
        raise ValueError(f"Missing package-lock.json in {root}")
    lock = json.loads(lock_file.read_text(encoding="utf-8"))
    ver = ((lock.get("packages") or {}).get("node_modules/@pulumi/aws") or {}).get("version")
    if not isinstance(ver, str) or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", ver):
        raise ValueError("Could not determine pinned @pulumi/aws version from package-lock.json")

    plugin_dir = Path(os.environ.get("RUNNER_TEMP", "/tmp")) / "pulumi-plugins"
    plugin_dir.mkdir(parents=True, exist_ok=True)
    cmd = ["docker", "run", "--rm"]
    if hasattr(os, "getuid") and hasattr(os, "getgid"):
        cmd.extend(["--user", f"{os.getuid()}:{os.getgid()}"])
    cmd.extend([
        "--cap-drop=ALL", "--security-opt=no-new-privileges", "--read-only",
        "--tmpfs", "/tmp:rw,nosuid,nodev,size=512m",
        "-e", "HOME=/tmp",
        "-e", "PULUMI_HOME=/tmp/pulumi-home",
        "-e", "PULUMI_SKIP_UPDATE_CHECK=true",
        "-v", f"{plugin_dir.resolve()}:/tmp/pulumi-home/plugins",
        "--entrypoint=pulumi",
        image, "plugin", "install", "resource", "aws", f"v{ver}",
    ])
    subprocess.run(cmd, check=True)
    return str(plugin_dir.resolve())


def _find_pulumi_target() -> dict:
    raw_target = json.loads(os.environ.get("BALLAST_TARGET") or "{}")
    if str(raw_target.get("engine") or "").strip().lower() == "pulumi":
        return raw_target
    raw_consumers = os.environ.get("BALLAST_CONSUMER_TARGETS", "").strip()
    if raw_consumers:
        for item in json.loads(raw_consumers):
            if isinstance(item, dict) and str(item.get("engine") or "").strip().lower() == "pulumi":
                return item
    return raw_target
def _active_engines() -> set[str]:
    engines = set()
    main = os.environ.get("BALLAST_ENGINE", "").strip().lower()
    if main:
        engines.add(main)
    raw = os.environ.get("BALLAST_CONSUMER_TARGETS", "").strip()
    if raw:
        try:
            for item in json.loads(raw):
                if isinstance(item, dict) and item.get("engine"):
                    engines.add(str(item["engine"]).strip().lower())
        except ValueError:
            pass
    return engines


def cmd_setup(args: argparse.Namespace) -> None:
    engines = _active_engines()
    offline = os.environ.get("BALLAST_SANDBOX_OFFLINE_ONLY", "").lower() == "true"
    outputs: dict[str, str] = {}
    suffix = uuid4().hex[:8]

    if "cdk" in engines:
        image = os.environ.get("BALLAST_CDK_NODE20_IMAGE", "").strip()
        if image:
            _ensure_image(image, "BALLAST_CDK_NODE20_IMAGE")
            if args.needs_registry and not offline and not os.environ.get("BALLAST_CDK_REGISTRY_NETWORK", "").strip():
                net = f"ballast-cdk-reg-{suffix}"
                proxy = _start_proxy(image, net, _REGISTRY_PROXY_JS, 8080)
                outputs["cdk_registry_network"] = net
                outputs["cdk_registry_proxy"] = proxy

    if "pulumi" in engines:
        image = os.environ.get("BALLAST_PULUMI_IMAGE", "").strip()
        if image:
            _ensure_image(image, "BALLAST_PULUMI_IMAGE")
            raw_target = _find_pulumi_target()
            unit = get_adapter("pulumi").validate_binding({k: v for k, v in raw_target.items() if k not in ("terraform_version", "reviewed_identity")})
            if args.needs_plugins and not os.environ.get("BALLAST_PULUMI_PLUGIN_DIR", "").strip():
                outputs["pulumi_plugin_dir"] = _install_pulumi_aws_plugin(image, unit.engine_config["project_path"])
            if args.needs_registry and not offline and not os.environ.get("BALLAST_PULUMI_REGISTRY_NETWORK", "").strip():
                net = f"ballast-pul-reg-{suffix}"
                proxy = _start_proxy(image, net, _REGISTRY_PROXY_JS, 8080)
                outputs["pulumi_registry_network"] = net
                outputs["pulumi_registry_proxy"] = proxy
            if args.needs_egress and not offline and not os.environ.get("BALLAST_PULUMI_EGRESS_NETWORK", "").strip():
                net = f"ballast-pul-egr-{suffix}"
                allowlist = sorted(set(get_adapter("pulumi").egress_allowlist(unit)) | {"sts.amazonaws.com"})
                proxy = _start_proxy(image, net, _EGRESS_PROXY_JS, 8443,
                                     env={"BALLAST_EGRESS_ALLOWLIST": json.dumps(allowlist)})
                outputs["pulumi_egress_network"] = net
                outputs["pulumi_egress_proxy"] = proxy

    _write_outputs(outputs)


def cmd_cleanup(_args: argparse.Namespace) -> None:
    path = _state_path()
    state = _load_state()
    for cname in state["containers"]:
        subprocess.run(["docker", "rm", "-f", cname], capture_output=True, check=False)
    for net in state["networks"]:
        subprocess.run(["docker", "network", "rm", net], capture_output=True, check=False)
    path.unlink(missing_ok=True)


def main() -> None:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="cmd", required=True)
    setup_p = sub.add_parser("setup")
    setup_p.add_argument("--no-registry", dest="needs_registry", action="store_false", default=True)
    setup_p.add_argument("--no-egress", dest="needs_egress", action="store_false", default=True)
    setup_p.add_argument("--no-plugins", dest="needs_plugins", action="store_false", default=True)
    sub.add_parser("cleanup")
    args = parser.parse_args()
    if args.cmd == "setup":
        cmd_setup(args)
    else:
        cmd_cleanup(args)


if __name__ == "__main__":
    main()

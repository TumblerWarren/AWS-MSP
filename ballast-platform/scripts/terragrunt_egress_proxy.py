#!/usr/bin/env python3
"""Start or stop an ephemeral internal-network HTTPS CONNECT proxy for credentialed Terragrunt renders."""

from __future__ import annotations

import os
import subprocess
import sys
import time
from uuid import uuid4

PROXY_IMAGE = "python:3.12-alpine3.24@sha256:c5ba3deef00c7758561a0f03c26f44f10589263d40e732b8748e0d1f38f6dd89"
PROXY_ALIAS = "tg-egress-proxy"
PROXY_PORT = 3128

_PROXY_SERVER = r"""
import re, select, socket, threading
ALLOWED = re.compile(
    r"^(?:[a-z0-9-]+\.)?s3(?:[.-][a-z0-9-]+)*\.amazonaws\.com$|^sts(?:\.[a-z0-9-]+)?\.amazonaws\.com$"
)

def relay(a, b):
    try:
        while True:
            r, _, _ = select.select([a, b], [], [], 60)
            if not r:
                break
            for s in r:
                d = s.recv(65536)
                if not d:
                    return
                (b if s is a else a).sendall(d)
    except OSError:
        pass
    finally:
        for s in (a, b):
            try:
                s.close()
            except OSError:
                pass

def handle(c):
    try:
        buf = b""
        while b"\r\n\r\n" not in buf and len(buf) < 8192:
            chunk = c.recv(1024)
            if not chunk:
                break
            buf += chunk
        line = buf.split(b"\r\n", 1)[0].decode("ascii", "replace").split()
        if len(line) < 2 or line[0] != "CONNECT":
            c.sendall(b"HTTP/1.1 405 Method Not Allowed\r\n\r\n")
            return
        host, _, port_s = line[1].rpartition(":")
        host = host.strip("[]").lower().rstrip(".")
        port = int(port_s) if port_s.isdigit() else 0
        if port != 443 or not ALLOWED.fullmatch(host):
            c.sendall(b"HTTP/1.1 403 Forbidden\r\n\r\n")
            return
        up = socket.create_connection((host, port), timeout=15)
        c.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        relay(c, up)
    except Exception:
        try:
            c.sendall(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
        except OSError:
            pass
        try:
            c.close()
        except OSError:
            pass

srv = socket.socket()
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("0.0.0.0", 3128))
srv.listen(64)
while True:
    c, _ = srv.accept()
    threading.Thread(target=handle, args=(c,), daemon=True).start()
"""


def _write_kv(env_path: str | None, pairs: dict[str, str]) -> None:
    if not env_path:
        return
    with open(env_path, "a", encoding="utf-8") as fh:
        for key, value in pairs.items():
            fh.write(f"{key}={value}\n")


def _cleanup(network: str, container: str) -> None:
    if container:
        subprocess.run(["docker", "rm", "-f", container], capture_output=True)
    if network:
        subprocess.run(["docker", "network", "rm", network], capture_output=True)


def start() -> int:
    gh_env = os.environ.get("GITHUB_ENV")
    gh_out = os.environ.get("GITHUB_OUTPUT")
    existing_net = os.environ.get("CONFIGURED_TG_EGRESS_NETWORK", "").strip()
    existing_proxy = os.environ.get("CONFIGURED_TG_EGRESS_PROXY", "").strip()
    if existing_net or existing_proxy:
        _write_kv(gh_env, {
            "BALLAST_TERRAGRUNT_EGRESS_NETWORK": existing_net,
            "BALLAST_TERRAGRUNT_EGRESS_PROXY": existing_proxy,
        })
        _write_kv(gh_out, {"started": "false"})
        return 0
    if os.environ.get("BALLAST_ENGINE") != "terragrunt" or os.environ.get("BALLAST_SANDBOX_OFFLINE_ONLY", "").lower() == "true":
        _write_kv(gh_out, {"started": "false"})
        return 0

    suffix = uuid4().hex[:12]
    network = f"ballast-tg-egress-{suffix}"
    container = f"ballast-tg-proxy-{suffix}"
    proxy_url = f"http://{PROXY_ALIAS}:{PROXY_PORT}"
    try:
        subprocess.run(["docker", "network", "create", "--internal", network], check=True)
        subprocess.run(
            [
                "docker", "run", "-d", "--name", container,
                "--cap-drop=ALL", "--security-opt=no-new-privileges",
                "--read-only", "--memory=128m", "--cpus=0.5",
                PROXY_IMAGE, "python", "-u", "-c", _PROXY_SERVER,
            ],
            check=True,
        )
        subprocess.run(["docker", "network", "connect", "--alias", PROXY_ALIAS, network, container], check=True)
        internal = subprocess.check_output(
            ["docker", "network", "inspect", "-f", "{{.Internal}}", network],
            text=True,
        ).strip()
        if internal.lower() != "true":
            raise RuntimeError(f"Expected internal network for {network}, got {internal!r}")
        for _ in range(20):
            probe = subprocess.run(
                [
                    "docker", "run", "--rm", "--network", network,
                    "--cap-drop=ALL", "--security-opt=no-new-privileges",
                    PROXY_IMAGE, "python", "-c",
                    f"import socket; socket.create_connection(({PROXY_ALIAS!r}, {PROXY_PORT}), timeout=2).close()",
                ],
                capture_output=True,
            )
            if probe.returncode == 0:
                break
            time.sleep(0.5)
        else:
            raise RuntimeError("Terragrunt egress proxy did not become ready in time")
    except Exception:
        _cleanup(network, container)
        raise

    _write_kv(gh_env, {
        "BALLAST_TERRAGRUNT_EGRESS_NETWORK": network,
        "BALLAST_TERRAGRUNT_EGRESS_PROXY": proxy_url,
        "BALLAST_TG_EGRESS_PROXY_CID": container,
    })
    _write_kv(gh_out, {"started": "true", "network": network, "container": container})
    return 0


def stop() -> int:
    _cleanup(
        os.environ.get("BALLAST_TERRAGRUNT_EGRESS_NETWORK", "").strip(),
        os.environ.get("BALLAST_TG_EGRESS_PROXY_CID", "").strip(),
    )
    return 0


def main(argv: list[str]) -> int:
    if len(argv) != 2 or argv[1] not in ("start", "stop"):
        print("Usage: terragrunt_egress_proxy.py <start|stop>", file=sys.stderr)
        return 2
    return start() if argv[1] == "start" else stop()


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))

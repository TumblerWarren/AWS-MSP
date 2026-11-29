"""Disposable Docker sessions for the Terraform SandboxAgent."""

from __future__ import annotations

import asyncio
import os
from contextlib import asynccontextmanager
from pathlib import Path

import docker
from agents.sandbox import Manifest
from agents.sandbox.manifest import Environment
from agents.sandbox.sandboxes.docker import DockerSandboxClient, DockerSandboxClientOptions
from docker.models.containers import ContainerCollection

from ..config import Settings

SANDBOX_USER = "patcher"
SANDBOX_REPO = "/workspace/repo"
IMAGE_LABEL = "com.msp.terraform-sandbox"


class _SandboxContainers(ContainerCollection):
    def create(self, **kwargs):
        # The SDK handles workspace bootstrapping and exec. Set the Docker controls
        # missing from DockerSandboxClientOptions on this dedicated connection.
        if kwargs.get("network_mode") != "none" or kwargs.get("mounts") or kwargs.get("ports"):
            raise RuntimeError("Terraform sandbox requires an isolated Docker container.")
        return super().create(
            **kwargs,
            use_config_proxy=False,
            read_only=True,
            tmpfs={
                "/workspace": "size=2g,mode=0755,nosuid,nodev,exec",
                "/tmp": "size=256m,mode=1777,nosuid,nodev,exec",
            },
            cap_drop=["ALL"],
            cap_add=["CHOWN", "DAC_OVERRIDE", "FOWNER", "KILL"],
            security_opt=["no-new-privileges:true"],
            mem_limit="3g",
            memswap_limit="3g",
            nano_cpus=2_000_000_000,
            pids_limit=128,
            init=True,
        )


class _SandboxDockerConnection(docker.DockerClient):
    @property
    def containers(self):
        return _SandboxContainers(client=self)


def _connect():
    host = os.environ.get("DOCKER_HOST", "")
    if host.startswith("tcp://"):
        cert_path = os.environ.get("DOCKER_CERT_PATH", "")
        if (
            os.environ.get("DOCKER_TLS_VERIFY") != "1"
            or not cert_path
            or not all((Path(cert_path) / name).is_file() for name in ("ca.pem", "cert.pem", "key.pem"))
        ):
            raise RuntimeError("A remote Terraform Docker worker requires verified client TLS.")
    elif host and not host.startswith(("unix://", "npipe://")):
        raise RuntimeError("Use a local Docker socket or a verified TLS Docker worker.")
    return _SandboxDockerConnection.from_env(timeout=30)


@asynccontextmanager
async def patcher_sandbox(settings: Settings):
    if settings.patcher_sandbox_backend != "docker":
        raise RuntimeError("Terraform patching requires MSP_PATCHER_SANDBOX_BACKEND=docker and a configured worker.")

    try:
        connection = await asyncio.to_thread(_connect)
    except docker.errors.DockerException:
        raise RuntimeError("Could not connect to the Terraform Docker worker.") from None
    try:
        try:
            image = await asyncio.to_thread(connection.images.get, settings.patcher_sandbox_image)
        except docker.errors.ImageNotFound:
            raise RuntimeError("Build the Terraform sandbox image on the configured Docker worker first.") from None
        config = image.attrs.get("Config") or {}
        if (config.get("Labels") or {}).get(IMAGE_LABEL) != "1" or config.get("Volumes"):
            raise RuntimeError("The Terraform Docker worker must use the MSP sandbox image without image volumes.")

        client = DockerSandboxClient(connection)
        session = await client.create(
            manifest=Manifest(environment=Environment(value={"GIT_PAGER": "cat", "PAGER": "cat"})),
            options=DockerSandboxClientOptions(
                image=image.id, network_mode="none", labels={IMAGE_LABEL: "1"}
            ),
        )
        try:
            async with session:
                yield session
        finally:
            await client.delete(session)
    finally:
        await asyncio.to_thread(connection.close)

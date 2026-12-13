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
_worker_slot = asyncio.Semaphore(1)


class _SandboxContainers(ContainerCollection):
    def create(self, **kwargs):
        # The SDK handles workspace bootstrapping and exec. Set the Docker controls
        # missing from DockerSandboxClientOptions on this dedicated connection.
        if kwargs.get("network_mode") != "none" or kwargs.get("mounts") or kwargs.get("ports"):
            raise RuntimeError("Terraform sandbox requires an isolated Docker container.")
        if os.environ.get("MSP_PATCHER_SINGLE_WORKER_SLOT") == "true":
            # Docker reserves the name atomically across ECS tasks during rollout.
            kwargs["name"] = "msp-terraform-sandbox-active"
        return super().create(
            **kwargs,
            use_config_proxy=False,
            read_only=True,
            tmpfs={
                "/workspace": "size=1g,mode=0755,nosuid,nodev,exec",
                "/tmp": "size=256m,mode=1777,nosuid,nodev,exec",
            },
            cap_drop=["ALL"],
            cap_add=["CHOWN", "DAC_OVERRIDE", "FOWNER", "KILL"],
            security_opt=["no-new-privileges:true"],
            # Reserve 512 MiB for the OS and Docker on the 2 GiB worker.
            mem_limit="1536m",
            memswap_limit="1536m",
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

    if _worker_slot.locked():
        raise RuntimeError("A Terraform coding sandbox is already running. Try again after it completes.")
    async with _worker_slot:
        try:
            connection = await asyncio.to_thread(_connect)
        except docker.errors.DockerException:
            raise RuntimeError("Could not connect to the Terraform Docker worker.") from None
        try:
            try:
                image = await asyncio.to_thread(connection.images.get, settings.patcher_sandbox_image)
            except docker.errors.ImageNotFound:
                raise RuntimeError("The configured Terraform sandbox image is missing from the Docker worker.") from None
            config = image.attrs.get("Config") or {}
            if (config.get("Labels") or {}).get(IMAGE_LABEL) != "1" or config.get("Volumes"):
                raise RuntimeError("The Terraform Docker worker must use the MSP sandbox image without image volumes.")

            client = DockerSandboxClient(connection)
            try:
                session = await client.create(
                    manifest=Manifest(environment=Environment(value={"GIT_PAGER": "cat", "PAGER": "cat"})),
                    options=DockerSandboxClientOptions(
                        image=image.id, network_mode="none", labels={IMAGE_LABEL: "1"}
                    ),
                )
            except docker.errors.APIError as exc:
                if exc.status_code == 409 and os.environ.get("MSP_PATCHER_SINGLE_WORKER_SLOT") == "true":
                    raise RuntimeError("A Terraform coding sandbox is already running. Try again after it completes.") from None
                raise
            try:
                async with session:
                    yield session
            finally:
                await client.delete(session)
        finally:
            await asyncio.to_thread(connection.close)

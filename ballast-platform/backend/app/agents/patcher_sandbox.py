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
IMAGE_LABEL = "com.ballast.terraform-sandbox"
_worker_slot = asyncio.Semaphore(1)


class _SandboxContainers(ContainerCollection):
    def create(self, **kwargs):
        # The SDK handles workspace bootstrapping and exec. Set the Docker controls
        # missing from DockerSandboxClientOptions on this dedicated connection.
        if kwargs.get("network_mode") != "none" or kwargs.get("mounts") or kwargs.get("ports"):
            raise RuntimeError("Terraform sandbox requires an isolated Docker container.")
        if os.environ.get("BALLAST_PATCHER_SINGLE_WORKER_SLOT") == "true":
            # Docker reserves the name atomically across ECS tasks during rollout.
            kwargs["name"] = SLOT_CONTAINER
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


SLOT_CONTAINER = "ballast-terraform-sandbox-active"


def _remove_orphan_slot(connection) -> bool:
    """Remove the single-slot sandbox container left by a stopped platform task. Only ever
    removes a container with the slot name AND the Ballast sandbox label; returns False otherwise."""
    try:
        container = connection.containers.get(SLOT_CONTAINER)
    except docker.errors.NotFound:
        return True
    if (container.labels or {}).get(IMAGE_LABEL) != "1":
        return False
    container.remove(force=True)
    return True


@asynccontextmanager
async def patcher_sandbox(settings: Settings):
    if settings.patcher_sandbox_backend != "docker":
        raise RuntimeError("Terraform patching requires BALLAST_PATCHER_SANDBOX_BACKEND=docker and a configured worker.")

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
                raise RuntimeError("The Terraform Docker worker must use the Ballast sandbox image without image volumes.")

            client = DockerSandboxClient(connection)
            options = DockerSandboxClientOptions(image=image.id, network_mode="none", labels={IMAGE_LABEL: "1"})
            manifest = Manifest(environment=Environment(value={"GIT_PAGER": "cat", "PAGER": "cat"}))
            try:
                session = await client.create(manifest=manifest, options=options)
            except docker.errors.APIError as exc:
                if exc.status_code != 409 or os.environ.get("BALLAST_PATCHER_SINGLE_WORKER_SLOT") != "true":
                    raise
                # This process holds the only slot and the platform runs one task at a time
                # (ECS stops the old task before starting the new one), so an existing slot
                # container was left behind by a stopped task. Remove it once and retry.
                if not await asyncio.to_thread(_remove_orphan_slot, connection):
                    raise RuntimeError("A Terraform coding sandbox is already running. Try again after it completes.") from None
                try:
                    session = await client.create(manifest=manifest, options=options)
                except docker.errors.APIError as retry_exc:
                    if retry_exc.status_code == 409:
                        raise RuntimeError("A Terraform coding sandbox is already running. Try again after it completes.") from None
                    raise
            try:
                async with session:
                    yield session
            finally:
                await client.delete(session)
        finally:
            await asyncio.to_thread(connection.close)

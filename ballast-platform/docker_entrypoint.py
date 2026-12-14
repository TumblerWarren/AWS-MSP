"""Load the ECS-injected Docker client TLS material before starting the platform."""

import json
import os
import sys
import tempfile
from pathlib import Path


def configure_docker_tls() -> None:
    raw = os.environ.pop("BALLAST_PATCHER_DOCKER_TLS_JSON", "")
    if not raw:
        return
    names = ("ca.pem", "cert.pem", "key.pem")
    try:
        material = json.loads(raw)
        if not isinstance(material, dict) or any(
            not isinstance(material.get(name), str) or not material[name].strip() for name in names
        ):
            raise ValueError("missing PEM data")
    except ValueError:
        raise SystemExit("Sandbox Docker TLS secret must contain ca.pem, cert.pem, and key.pem.") from None

    directory = Path(tempfile.mkdtemp(prefix="ballast-docker-tls-"))
    for name in names:
        descriptor = os.open(directory / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            stream.write(material[name])
    os.environ["DOCKER_CERT_PATH"] = str(directory)
    os.environ["DOCKER_TLS_VERIFY"] = "1"


if __name__ == "__main__":
    configure_docker_tls()
    os.execlp(sys.argv[1], *sys.argv[1:])

"""Verify the deployed application can run and clean up a coding sandbox."""

import asyncio
import logging

from ..config import get_settings
from .patcher_sandbox import SANDBOX_USER, patcher_sandbox


async def main() -> None:
    deadline = asyncio.get_running_loop().time() + 360
    while True:
        try:
            async with patcher_sandbox(get_settings()) as session:
                result = await session.exec("terraform", "version", shell=False, user=SANDBOX_USER)
                if result.exit_code or b"Terraform v" not in result.stdout:
                    raise RuntimeError("Terraform did not run successfully inside the sandbox.")
            print("Coding worker TLS, sandbox execution, and cleanup passed.")
            return
        except Exception as exc:
            logging.warning("Coding worker readiness: %s", exc)
            if asyncio.get_running_loop().time() >= deadline:
                raise SystemExit("The coding worker did not become ready.") from None
            await asyncio.sleep(15)


if __name__ == "__main__":
    asyncio.run(main())

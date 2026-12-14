"""Print the commit that IaC repository callers should pin the Ballast reusable workflows to.

The pin is the last commit that changed anything a reusable workflow runs or checks out. It is not the commit
being deployed. Callers in IaC repositories therefore change only when the workflows actually change, and an
ordinary platform deploy needs no workflow install PR in any repository.

Run from a full checkout (``fetch-depth: 0``). Prints one 40-character SHA.
"""
from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

#: Everything the ballast-*.yml workflows execute: the workflows, the runner scripts, the adapter and policy packages
#: they import from the trusted checkout, and the contracts that define the caller files.
PIN_PATHS = (
    ".github/workflows/ballast-*.yml",
    "ballast-platform/scripts",
    "ballast-platform/packages",
    "ballast-platform/backend/app/services/workflow_contracts.json",
)


def resolve(repo: Path | str = ".") -> str:
    result = subprocess.run(
        ["git", "-C", str(repo), "log", "-1", "--format=%H", "--", *PIN_PATHS],
        capture_output=True, text=True, check=False,
    )
    sha = result.stdout.strip()
    if result.returncode != 0 or not re.fullmatch(r"[0-9a-f]{40}", sha):
        raise SystemExit("No commit changed the Ballast reusable workflows. Check out the full history (fetch-depth: 0).")
    shallow = subprocess.run(["git", "-C", str(repo), "rev-parse", "--is-shallow-repository"],
                             capture_output=True, text=True, check=False).stdout.strip()
    if shallow == "true":
        raise SystemExit("The checkout is shallow, so the last workflow change cannot be found. Use fetch-depth: 0.")
    return sha


if __name__ == "__main__":
    print(resolve(sys.argv[1] if len(sys.argv) > 1 else "."))

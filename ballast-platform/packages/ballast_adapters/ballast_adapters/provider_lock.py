"""Pure helpers for Ballast-managed provider lockfiles.

A repository that uses provider version ranges but commits no ``.terraform.lock.hcl`` is pinned by Ballast at
Verify access. The pin is stored on the target binding and written into every runner projection. These helpers
hold the parts that need no Terraform, Docker or HCL parser: version-constraint evaluation and the exact shape of
the stored record.
"""

from __future__ import annotations

import re
from typing import Any, Iterable, Mapping

MANAGED_LOCK_KEYS = frozenset({"content", "sha256", "providers", "created_at"})
MAX_LOCK_BYTES = 64 * 1024
LOCK_PLATFORM = "linux_amd64"
STALE_PIN_MESSAGE = "Pinned providers no longer satisfy the repository constraints. Re-pin providers in Ballast."
MISSING_LOCK_MESSAGE = "No committed lockfile. Ballast pins providers at Verify access."

_VERSION_RE = re.compile(r"(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:-([0-9A-Za-z.-]+))?")
_CLAUSE_RE = re.compile(r"(=|!=|>=|<=|>|<|~>)?\s*(\d+(?:\.\d+){0,2}(?:-[0-9A-Za-z.-]+)?)")


def _parse(text: str) -> tuple[tuple[int, int, int], int, str | None]:
    match = _VERSION_RE.fullmatch(text.strip())
    if match is None:
        raise ValueError(f"Invalid version {text!r}")
    numbers = [int(part) for part in match.groups()[:3] if part is not None]
    padded = (*numbers, *([0] * (3 - len(numbers))))
    return (padded[0], padded[1], padded[2]), len(numbers), match.group(4)


def _key(numbers: tuple[int, int, int], pre: str | None) -> tuple[tuple[int, int, int], int, str]:
    # A release sorts after its own prerelease.
    return numbers, 1 if pre is None else 0, pre or ""


def version_satisfies(version: str, constraint: str) -> bool:
    """Whether ``version`` meets a Terraform constraint such as ``~> 5.80, != 5.83.0``.

    Prerelease versions only satisfy an exact ``=`` constraint, as in Terraform.
    """
    try:
        numbers, _, pre = _parse(version)
        clauses = [part.strip() for part in constraint.split(",")]
        for clause in clauses:
            match = _CLAUSE_RE.fullmatch(clause)
            if match is None:
                return False
            op = match.group(1) or "="
            want, length, want_pre = _parse(match.group(2))
            have, target = _key(numbers, pre), _key(want, want_pre)
            if pre is not None and not (op == "=" and have == target):
                return False
            if op == "~>":
                upper = (want[0] + 1, 0, 0) if length < 3 else (want[0], want[1] + 1, 0)
                ok = have >= target and numbers < upper
            else:
                ok = {"=": have == target, "!=": have != target, ">=": have >= target,
                      "<=": have <= target, ">": have > target, "<": have < target}[op]
            if not ok:
                return False
        return bool(clauses)
    except ValueError:
        return False


def pins_satisfy(
    providers: Mapping[str, str], constraints: Mapping[str, Iterable[str]], required: Iterable[str] = (),
) -> bool:
    """Whether a pin covers every required provider and meets each declared constraint."""
    if any(name not in providers for name in (*constraints, *required)):
        return False
    return all(version_satisfies(providers[name], clause) for name, clauses in constraints.items() for clause in clauses)


def lock_providers(lock_doc: Mapping[str, Any]) -> dict[str, str]:
    """``{provider name: version}`` from a parsed ``.terraform.lock.hcl`` document."""
    found: dict[str, str] = {}
    for block in lock_doc.get("provider", []):
        for fqdn, pin in block.items():
            found[str(fqdn).rsplit("/", 1)[-1]] = str(pin.get("version"))
    return found


def describe_pins(providers: Mapping[str, str]) -> str:
    return ", ".join(f"{name} {providers[name]}" for name in sorted(providers))


def pinned_message(providers: Mapping[str, str]) -> str:
    return f"No committed lockfile. Ballast pinned {describe_pins(providers)}."

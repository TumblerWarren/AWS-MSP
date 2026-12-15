"""Ballast caller rendering, drift guidance, and idempotent installation PRs."""
import json
import re
from pathlib import Path
from .github_client import GitHubClient

CONTRACTS = json.loads(Path(__file__).with_name("workflow_contracts.json").read_text())

def render_callers(repo: str, sha: str) -> dict[str, str]:
    if not re.fullmatch(r"[\w.-]+/[\w.-]+", repo) or not re.fullmatch(r"[0-9a-f]{40}", sha):
        raise ValueError("Configure BALLAST_WORKFLOWS_REF with a full 40-character commit SHA and a Ballast repository.")
    files = {}
    for name, contract in CONTRACTS.items():
        inputs = re.findall(r"^      ([a-z_][a-z_0-9]*):", contract["inputs"], re.M)
        permissions = "  contents: read\n  id-token: write\n"
        if name == "ballast-pr-check.yml":
            permissions += "  checks: write\n  pull-requests: write\n  statuses: write\n"
        files[f".github/workflows/{name}"] = (f"name: {name}\n{contract['run_name']}\n\non:\n  workflow_dispatch:\n    inputs:\n"
            + contract["inputs"] + "\n\npermissions:\n" + permissions + "\njobs:\n  ballast:\n"
            + f"    uses: {repo}/.github/workflows/{name}@{sha}\n    secrets: inherit\n    with:\n"
            + "".join(f"      {key}: ${{{{ inputs.{key} }}}}\n" for key in inputs))
    return files

def validate_caller(content: str | bytes | None, expected: str) -> bool:
    if isinstance(content, bytes):
        try:
            content = content.decode("utf-8")
        except UnicodeDecodeError:
            return False
    return content is not None and content.replace("\r\n", "\n") == expected.replace("\r\n", "\n")

_PINNED = re.compile(r"/\.github/workflows/ballast-[a-z-]+\.yml@([0-9a-f]{40})")


def _installed_pin(content: str) -> str | None:
    found = _PINNED.search(content.replace("\r\n", "\n"))
    return found[1] if found else None


async def caller_status(settings, target: dict, gh: GitHubClient) -> dict:
    """Missing callers block. Changed callers warn, whether stale (an older pin) or edited by the repository.

    The pin only moves when the reusable workflows change (see scripts/workflows_pin.py), so a platform deploy
    that leaves them alone never makes an installed caller stale.
    """
    expected = render_callers(settings.resolved_central_runner_repo, settings.workflows_ref)
    missing, changed, stale = [], [], []
    installed_ref = ""
    for path, text in expected.items():
        content = await gh.read_file(path, target.get("branch") or gh.default_branch)
        if content is None:
            missing.append(path)
        elif not validate_caller(content, text):
            changed.append(path)
            pin = _installed_pin(content)
            if pin and pin != settings.workflows_ref:
                installed_ref = installed_ref or pin
                # Unchanged apart from the pin: the workflows moved on, the repository did not edit the caller.
                if validate_caller(content, render_callers(settings.resolved_central_runner_repo, pin)[path]):
                    stale.append(path)
    url = target.get("workflow_install_url") or f"https://github.com/{target['repo']}/pulls"
    if missing:
        message = f"Install Ballast workflows: merge PR {url}"
    elif changed and len(stale) == len(changed):
        message = (f"The Ballast reusable workflows changed since these callers were installed ({installed_ref[:12]} to "
                   f"{settings.workflows_ref[:12]}); update from PR {url}")
    elif changed:
        message = f"Ballast workflow files differ from the expected version; update from PR {url}"
    else:
        message = "Ballast workflows installed."
    return {"status": "missing" if missing else "changed" if changed else "installed", "missing": missing,
            "changed": changed, "stale": stale, "installed_ref": installed_ref,
            "workflow_install_url": target.get("workflow_install_url", ""), "message": message}

async def install_callers(settings, target: dict) -> dict:
    gh = GitHubClient(target["repo"], settings.github_token, target.get("branch") or "main")
    files = render_callers(settings.resolved_central_runner_repo, settings.workflows_ref)
    status = await caller_status(settings, target, gh)
    if status["status"] == "installed":
        return {"workflow_install_status": "installed", "workflows_ref": settings.workflows_ref}
    branch = f"ballast/install-workflows-{settings.workflows_ref[:12]}"
    existing = await gh.find_branch_pull_request(branch)
    if existing and existing.get("state") == "closed":
        # A merged or rejected installation is no longer a PR the engineer can merge.
        head = await gh.get_branch_head(gh.default_branch)
        branch += f"-{head[:12]}"
        existing = await gh.find_branch_pull_request(branch)
        if existing and existing.get("state") == "closed":
            raise ValueError("The workflow installation PR was closed; reopen it or move the target branch before retrying.")
    if existing:
        # Refresh an installer-owned branch as well: an earlier version may have
        # opened this PR without removing the pre-rename callers.
        await gh.commit_workflow_files(branch, files)
        return {"workflow_install_status": status["status"], "workflow_install_url": existing["html_url"], "workflows_ref": settings.workflows_ref}
    await gh.commit_workflow_files(branch, files)
    pr = await gh.open_pull_request(title="Install Ballast repository workflows", body="Install or update Ballast callers pinned to " + settings.workflows_ref + ", the last commit that changed the Ballast reusable workflows. A platform deploy that changes none of them does not need another PR. Review and merge before Verify. Ballast sets the repository Actions variables itself after you approve the binding.", head=branch)
    return {"workflow_install_status": status["status"], "workflow_install_url": pr["html_url"], "workflows_ref": settings.workflows_ref}

"""MSP caller rendering, drift guidance, and idempotent installation PRs."""
import json
import re
from pathlib import Path
from .github_client import GitHubClient

CONTRACTS = json.loads(Path(__file__).with_name("workflow_contracts.json").read_text())

def render_callers(repo: str, sha: str) -> dict[str, str]:
    if not re.fullmatch(r"[\w.-]+/[\w.-]+", repo) or not re.fullmatch(r"[0-9a-f]{40}", sha):
        raise ValueError("Configure MSP_WORKFLOWS_REF with a full 40-character commit SHA and an MSP repository.")
    files = {}
    for name, contract in CONTRACTS.items():
        inputs = re.findall(r"^      ([a-z_][a-z_0-9]*):", contract["inputs"], re.M)
        permissions = "  contents: read\n  id-token: write\n"
        if name == "msp-pr-check.yml":
            permissions += "  checks: write\n  pull-requests: write\n  statuses: write\n"
        files[f".github/workflows/{name}"] = (f"name: {name}\n{contract['run_name']}\n\non:\n  workflow_dispatch:\n    inputs:\n"
            + contract["inputs"] + "\n\npermissions:\n" + permissions + "\njobs:\n  msp:\n"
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

async def caller_status(settings, target: dict, gh: GitHubClient) -> dict:
    expected = render_callers(settings.resolved_central_runner_repo, settings.workflows_ref)
    missing, changed = [], []
    for path, text in expected.items():
        content = await gh.read_file(path, target.get("branch") or gh.default_branch)
        if content is None:
            missing.append(path)
        elif not validate_caller(content, text):
            changed.append(path)
    url = target.get("workflow_install_url") or f"https://github.com/{target['repo']}/pulls"
    return {"status": "missing" if missing else "changed" if changed else "installed", "missing": missing,
            "changed": changed, "workflow_install_url": target.get("workflow_install_url", ""), "message": f"Install MSP workflows: merge PR {url}" if missing else
            f"MSP workflow files differ from the expected version; update from PR {url}" if changed else "MSP workflows installed."}

async def install_callers(settings, target: dict) -> dict:
    gh = GitHubClient(target["repo"], settings.github_token, target.get("branch") or "main")
    files = render_callers(settings.resolved_central_runner_repo, settings.workflows_ref)
    status = await caller_status(settings, target, gh)
    if status["status"] == "installed":
        return {"workflow_install_status": "installed", "workflows_ref": settings.workflows_ref}
    branch = f"msp/install-workflows-{settings.workflows_ref[:12]}"
    existing = await gh.find_branch_pull_request(branch)
    if existing and existing.get("state") == "closed":
        # A merged or rejected installation is no longer a PR the engineer can merge.
        head = await gh.get_branch_head(gh.default_branch)
        branch += f"-{head[:12]}"
        existing = await gh.find_branch_pull_request(branch)
        if existing and existing.get("state") == "closed":
            raise ValueError("The workflow installation PR was closed; reopen it or move the target branch before retrying.")
    if existing:
        return {"workflow_install_status": status["status"], "workflow_install_url": existing["html_url"], "workflows_ref": settings.workflows_ref}
    await gh.commit_workflow_files(branch, files)
    pr = await gh.open_pull_request(title="Install MSP repository workflows", body="Install or update MSP callers pinned to " + settings.workflows_ref + ". Review and merge before Verify. Configure the environments and variables described in MSP setup documentation.", head=branch)
    return {"workflow_install_status": status["status"], "workflow_install_url": pr["html_url"], "workflows_ref": settings.workflows_ref}

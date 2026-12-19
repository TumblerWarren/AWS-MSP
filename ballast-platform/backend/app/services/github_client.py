"""Async GitHub REST API client for workflows, redacted plan artifacts, and PRs."""

from __future__ import annotations

import base64
import io
import json
import zipfile
from typing import Any

import httpx


class GitHubError(RuntimeError):
    def __init__(self, message: str, *, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code


class GitHubClient:
    def __init__(self, repo: str, token: str, default_branch: str = "master") -> None:
        self.repo = repo.strip()
        self.token = token.strip()
        self.default_branch = default_branch
        self.base_url = f"https://api.github.com/repos/{self.repo}"

    async def read_file(self, path: str, ref: str) -> str | None:
        async with httpx.AsyncClient(timeout=30.0) as client:
            response = await client.get(f"{self.base_url}/contents/{path}", headers=self._headers(), params={"ref": ref})
            if response.status_code == 404:
                return None
            if response.status_code != 200:
                raise GitHubError("Could not read workflow file.", status_code=response.status_code)
            return base64.b64decode(response.json()["content"]).decode("utf-8", errors="replace")

    async def list_directory(self, path: str, ref: str) -> list[dict[str, Any]]:
        """The entries (``name``, ``path``, ``type``) directly inside a repository directory at a revision."""
        clean = path.strip("/")
        route = f"{self.base_url}/contents" if clean in ("", ".") else f"{self.base_url}/contents/{clean}"
        async with httpx.AsyncClient(timeout=30.0) as client:
            response = await client.get(route, headers=self._headers(), params={"ref": ref})
            if response.status_code != 200:
                raise GitHubError("Could not list the repository directory.", status_code=response.status_code)
            entries = response.json()
            return [entry for entry in entries if isinstance(entry, dict)] if isinstance(entries, list) else []

    async def get_actions_variable(self, name: str) -> str | None:
        """The repository Actions variable's value, or None when it does not exist. Secrets are never read."""
        async with httpx.AsyncClient(timeout=30.0) as client:
            response = await client.get(f"{self.base_url}/actions/variables/{name}", headers=self._headers())
            if response.status_code == 404:
                return None
            if response.status_code != 200:
                raise GitHubError("Could not read the repository variable.", status_code=response.status_code)
            value = response.json().get("value")
            return value if isinstance(value, str) else ""

    async def write_actions_variable(self, name: str, value: str, *, exists: bool) -> None:
        """Create (exists=False) or update a repository Actions variable. Variables only, never secrets."""
        async with httpx.AsyncClient(timeout=30.0) as client:
            if exists:
                response = await client.patch(f"{self.base_url}/actions/variables/{name}", headers=self._headers(),
                                              json={"name": name, "value": value})
            else:
                response = await client.post(f"{self.base_url}/actions/variables", headers=self._headers(),
                                             json={"name": name, "value": value})
            if response.status_code not in (200, 201, 204):
                raise GitHubError("Could not write the repository variable.", status_code=response.status_code)

    async def list_actions_variables(self) -> dict[str, str]:
        variables = {}
        async with httpx.AsyncClient(timeout=30.0) as client:
            page = 1
            while True:
                response = await client.get(f"{self.base_url}/actions/variables", headers=self._headers(),
                                            params={"per_page": 100, "page": page})
                if response.status_code != 200:
                    raise GitHubError("Could not list repository variables.", status_code=response.status_code)
                items = response.json().get("variables", [])
                variables.update({item["name"]: item["value"] for item in items})
                if len(items) < 100:
                    return variables
                page += 1

    async def delete_actions_variable(self, name: str) -> None:
        async with httpx.AsyncClient(timeout=30.0) as client:
            response = await client.delete(f"{self.base_url}/actions/variables/{name}", headers=self._headers())
            if response.status_code not in (204, 404):
                raise GitHubError("Could not remove the legacy repository variable.", status_code=response.status_code)

    async def repository_permissions(self) -> dict[str, Any] | None:
        """The token's permissions on the repository, or None when the repository is not reachable."""
        async with httpx.AsyncClient(timeout=30.0) as client:
            response = await client.get(self.base_url, headers=self._headers())
            if response.status_code in (403, 404):
                return None
            if response.status_code != 200:
                raise GitHubError("Could not read the repository.", status_code=response.status_code)
            permissions = response.json().get("permissions")
            return permissions if isinstance(permissions, dict) else {}

    async def commit_workflow_files(self, branch: str, files: dict[str, str]) -> None:
        async with httpx.AsyncClient(timeout=30.0) as client:
            async def request(method, route, payload=None):
                response = await client.request(method, self.base_url + route, headers=self._headers(), json=payload)
                if response.status_code not in (200, 201):
                    raise GitHubError("Could not install workflow files.", status_code=response.status_code)
                return response.json()
            head = await self.get_branch_head(self.default_branch)
            commit = await request("GET", f"/git/commits/{head}")
            base_tree = commit["tree"]["sha"]
            inventory = await request("GET", f"/git/trees/{base_tree}?recursive=1")
            if inventory.get("truncated"):
                raise GitHubError("Could not inspect all legacy workflow files; installation was not changed.")
            existing_paths = {entry["path"] for entry in inventory["tree"]}
            changes = [{"path": path, "mode": "100644", "type": "blob", "content": content}
                       for path, content in files.items()]
            # These four names belonged to the pre-rename installer. Remove them in the same
            # reviewable commit as their replacements; never remove the repository's own CI.
            for path in files:
                if path in {f".github/workflows/ballast-{name}.yml"
                            for name in ("verify", "drift", "pr-check", "restore")}:
                    legacy = path.replace("/ballast-", "/msp-")
                    if legacy in existing_paths:
                        changes.append({"path": legacy, "mode": "100644", "type": "blob", "sha": None})
            tree = await request("POST", "/git/trees", {"base_tree": base_tree, "tree": changes})
            new = await request("POST", "/git/commits", {"message": "Install Ballast workflows", "tree": tree["sha"], "parents": [head]})
            if await self.get_branch_head(branch):
                # A previous attempt may have committed the branch before PR creation failed.
                await request("PATCH", "/git/refs/heads/" + branch, {"sha": new["sha"], "force": True})
            else:
                await request("POST", "/git/refs", {"ref": "refs/heads/" + branch, "sha": new["sha"]})

    def _headers(self) -> dict[str, str]:
        return {
            "Authorization": f"Bearer {self.token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }

    async def dispatch_workflow(
        self,
        workflow_file: str,
        inputs: dict[str, str],
        ref: str | None = None,
    ) -> dict[str, Any] | None:
        url = f"{self.base_url}/actions/workflows/{workflow_file}/dispatches"
        async with httpx.AsyncClient(timeout=30.0) as client:
            resp = await client.post(
                url,
                headers=self._headers(),
                json={
                    "ref": ref or self.default_branch,
                    "inputs": inputs,
                    "return_run_details": True,
                },
            )
            if resp.status_code not in (200, 201, 204):
                raise GitHubError(
                    f"dispatch {workflow_file} failed (HTTP {resp.status_code})",
                    status_code=resp.status_code,
                )
            if resp.status_code == 200 and resp.content:
                return resp.json()
            return None

    async def list_workflow_runs(
        self,
        workflow_file: str,
        per_page: int = 10,
        page: int = 1,
    ) -> list[dict[str, Any]]:
        url = f"{self.base_url}/actions/workflows/{workflow_file}/runs"
        params = {"per_page": per_page} if page <= 1 else {"per_page": per_page, "page": page}
        async with httpx.AsyncClient(timeout=30.0) as client:
            resp = await client.get(url, headers=self._headers(), params=params)
            if resp.status_code != 200:
                raise GitHubError(f"list runs failed (HTTP {resp.status_code})", status_code=resp.status_code)
            return resp.json().get("workflow_runs", [])

    async def list_repository_runs(
        self,
        *,
        created: str | None = None,
        per_page: int = 100,
        page: int = 1,
    ) -> dict[str, Any]:
        """Workflow runs of every workflow and branch in the repository, optionally filtered by creation time.

        ``created`` uses GitHub's search syntax, for example ``2025-01-01T00:00:00Z..2025-01-02T00:00:00Z``.
        Returns the response body: ``total_count`` and ``workflow_runs``.
        """
        params: dict[str, Any] = {"per_page": per_page}
        if page > 1:
            params["page"] = page
        if created:
            params["created"] = created
        async with httpx.AsyncClient(timeout=30.0) as client:
            resp = await client.get(f"{self.base_url}/actions/runs", headers=self._headers(), params=params)
            if resp.status_code != 200:
                raise GitHubError(f"list repository runs failed (HTTP {resp.status_code})", status_code=resp.status_code)
            return resp.json()

    async def get_workflow_run(self, run_id: int) -> dict[str, Any]:
        url = f"{self.base_url}/actions/runs/{run_id}"
        async with httpx.AsyncClient(timeout=30.0) as client:
            resp = await client.get(url, headers=self._headers())
            if resp.status_code != 200:
                raise GitHubError(f"get run {run_id} failed (HTTP {resp.status_code})", status_code=resp.status_code)
            return resp.json()

    async def list_run_jobs(self, run_id: int) -> list[dict[str, Any]]:
        async with httpx.AsyncClient(timeout=30.0) as client:
            resp = await client.get(f"{self.base_url}/actions/runs/{run_id}/jobs", headers=self._headers())
            if resp.status_code != 200:
                raise GitHubError("GitHub did not return the restore job status.", status_code=resp.status_code)
            return resp.json().get("jobs", [])

    async def list_run_artifacts(self, run_id: int) -> list[dict[str, Any]]:
        url = f"{self.base_url}/actions/runs/{run_id}/artifacts"
        async with httpx.AsyncClient(timeout=30.0) as client:
            resp = await client.get(url, headers=self._headers())
            if resp.status_code != 200:
                raise GitHubError(f"list artifacts failed (HTTP {resp.status_code})", status_code=resp.status_code)
            return resp.json().get("artifacts", [])

    async def download_artifact_files(self, artifact_id: int) -> dict[str, Any]:
        """Download a GitHub Actions artifact zip and parse any JSON files inside."""
        url = f"{self.base_url}/actions/artifacts/{artifact_id}/zip"
        async with httpx.AsyncClient(timeout=60.0, follow_redirects=True) as client:
            resp = await client.get(url, headers=self._headers())
            if resp.status_code != 200:
                raise GitHubError(f"download artifact {artifact_id} failed (HTTP {resp.status_code})", status_code=resp.status_code)
            out: dict[str, Any] = {}
            with zipfile.ZipFile(io.BytesIO(resp.content)) as zf:
                for name in zf.namelist():
                    if name.endswith(".json"):
                        out[name.split("/")[-1]] = json.loads(zf.read(name).decode("utf-8"))
            return out

    async def open_pull_request(
        self,
        *,
        title: str,
        body: str,
        head: str,
        base: str | None = None,
    ) -> dict[str, Any]:
        url = f"{self.base_url}/pulls"
        async with httpx.AsyncClient(timeout=30.0) as client:
            resp = await client.post(
                url,
                headers=self._headers(),
                json={
                    "title": title,
                    "body": body,
                    "head": head,
                    "base": base or self.default_branch,
                },
            )
            if resp.status_code not in (200, 201):
                raise GitHubError(f"create PR failed (HTTP {resp.status_code})", status_code=resp.status_code)
            return resp.json()

    async def get_pull_request(self, pr_number: int) -> dict[str, Any]:
        url = f"{self.base_url}/pulls/{pr_number}"
        async with httpx.AsyncClient(timeout=30.0) as client:
            resp = await client.get(url, headers=self._headers())
            if resp.status_code != 200:
                raise GitHubError(f"get PR #{pr_number} failed (HTTP {resp.status_code})", status_code=resp.status_code)
            return resp.json()

    async def find_branch_pull_request(self, branch: str) -> dict[str, Any] | None:
        async with httpx.AsyncClient(timeout=30.0) as client:
            response = await client.get(f"{self.base_url}/pulls", headers=self._headers(),
                params={"state": "all", "head": f"{self.repo.split('/')[0]}:{branch}", "per_page": 100})
            if response.status_code != 200:
                raise GitHubError("Could not reconcile publication status.", status_code=response.status_code)
            matches = response.json()
            if len(matches) > 1:
                raise GitHubError("Multiple pull requests exist for the operation branch; review them manually.")
            return matches[0] if matches else None

    async def get_branch_head(self, branch: str) -> str | None:
        from urllib.parse import quote
        async with httpx.AsyncClient(timeout=30.0) as client:
            response = await client.get(f"{self.base_url}/git/ref/heads/{quote(branch, safe='')}", headers=self._headers())
            if response.status_code == 404:
                return None
            if response.status_code != 200:
                raise GitHubError("Could not reconcile publication branch.", status_code=response.status_code)
            return response.json()["object"]["sha"]

    async def find_open_resource_proposals(self, address: str) -> list[dict]:
        matches = []
        async with httpx.AsyncClient(timeout=30.0) as client:
            for page in range(1, 101):
                response = await client.get(f"{self.base_url}/pulls", headers=self._headers(),
                    params={"state": "open", "per_page": 100, "page": page})
                if response.status_code != 200:
                    raise GitHubError("Could not check for existing resource proposals.")
                rows = response.json()
                matches.extend(pr for pr in rows if (pr.get("head") or {}).get("ref", "").startswith("ballast/drift-fix-")
                               and pr.get("title", "").startswith(f"Reconcile drift on {address} ("))
                if len(rows) < 100:
                    return matches
        raise GitHubError("Too many open proposals to safely check resource ownership.")

    async def get_pull_request_files(self, pr_number: int) -> list[dict[str, Any]]:
        url = f"{self.base_url}/pulls/{pr_number}/files"
        async with httpx.AsyncClient(timeout=30.0) as client:
            resp = await client.get(url, headers=self._headers(), params={"per_page": 100})
            if resp.status_code != 200:
                raise GitHubError(f"list PR #{pr_number} files failed (HTTP {resp.status_code})", status_code=resp.status_code)
            return resp.json()



    async def read_tf_files(
        self,
        root_dir: str,
        ref: str | None = None,
        max_total_chars: int = 80_000,
    ) -> str:
        """Fetch .tf files under root_dir via GitHub Contents API for cloud/ECS deployments."""
        clean_root = root_dir.strip("/")
        contents_path = f"{self.base_url}/contents" if clean_root in ("", ".") else f"{self.base_url}/contents/{clean_root}"
        params = {"ref": ref or self.default_branch}
        async with httpx.AsyncClient(timeout=30.0) as client:
            resp = await client.get(
                contents_path,
                headers=self._headers(),
                params=params,
            )
            if resp.status_code != 200:
                raise GitHubError(
                    f"list {clean_root} contents failed (HTTP {resp.status_code})",
                    status_code=resp.status_code,
                )
            entries = resp.json()
            if not isinstance(entries, list):
                return ""
            tf_entries = sorted(
                (e for e in entries if isinstance(e, dict) and e.get("type") == "file" and str(e.get("name", "")).endswith(".tf")),
                key=lambda e: str(e.get("name", "")),
            )
            chunks: list[str] = []
            total = 0
            for entry in tf_entries:
                file_path = str(entry.get("path") or (entry["name"] if clean_root in ("", ".") else f"{clean_root}/{entry['name']}"))
                f_resp = await client.get(
                    f"{self.base_url}/contents/{file_path}",
                    headers=self._headers(),
                    params=params,
                )
                if f_resp.status_code != 200:
                    continue
                payload = f_resp.json()
                raw_b64 = payload.get("content")
                if not isinstance(raw_b64, str):
                    continue
                try:
                    content = base64.b64decode(raw_b64.encode("ascii"), validate=False).decode("utf-8", errors="replace")
                except Exception:
                    continue
                block = f"### File: {file_path}\n```hcl\n{content}\n```"
                if total + len(block) > max_total_chars:
                    remaining = max(0, max_total_chars - total)
                    if remaining > 100:
                        chunks.append(block[:remaining] + "\n... (truncated)")
                    break
                chunks.append(block)
                total += len(block)
            return "\n\n".join(chunks)

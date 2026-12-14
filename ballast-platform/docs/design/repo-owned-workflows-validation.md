# Repository-owned workflows: offline validation

Validated on 2026-12-11. Implementation branch: `t3/repo-owned-workflows-1` (the requested
`t3/repo-owned-workflows` name was already occupied by another worktree).
No live AWS or GitHub calls, pushes, or pull requests were made during implementation.

From the repository root, the backend commands were:

```powershell
cd ballast-platform/backend
uv sync
.\.venv\Scripts\python.exe -m pytest -q -p no:cacheprovider
```

Exact final pytest line:

```text
1252 passed, 2 skipped in 340.44s (0:05:40)
```

Frontend commands:

```powershell
cd ballast-platform/frontend
npm ci
npx tsc -b
npm run lint
npx vite build
git checkout -- tsconfig.tsbuildinfo
```

All exited successfully. TypeScript and the tracked build-info restore printed nothing.
The final build line was:

```text
✓ built in 7.85s
```

From the repository root:

```powershell
python -c "import yaml,glob; fs=glob.glob('.github/workflows/*.yml'); [yaml.safe_load(open(f,encoding='utf-8')) for f in fs]; print(len(fs),'ok')"
git diff --check master...HEAD
```

The YAML command printed `12 ok`; the diff check printed nothing.

The reusable checkout uses OIDC `job_workflow_sha`, with the Ballast repository derived from
`job_workflow_ref`. IAM uses ordinary onboarded-repository `sub` matches and the default-branch
subject for apply (no environment); member and state roles retain hub role chaining. Callers that differ
from the expected version warn; missing callers block Verify. Binding hashes are unchanged.

For current setup, including repository permissions/environments, bootstrap and caller installation, see [MVP](../MVP.md#setup-from-zero). This file records the historical offline run, not current live acceptance.

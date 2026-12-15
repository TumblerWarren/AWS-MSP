# Workflows run in each IaC repository

Ballast never changes AWS directly. It creates branches and PRs and dispatches workflows in the IaC repository. AWS changes run only inside GitHub Actions using the role the repository pipeline already uses. Ballast owns no customer write roles.

Ballast publishes four reusable workflows: `ballast-verify.yml`, `ballast-drift.yml`, `ballast-pr-check.yml`, `ballast-restore.yml`. Onboarding opens an installation PR with thin callers pinned to `BALLAST_WORKFLOWS_REF`, a published 40-character Ballast commit SHA. The pin is the last commit that changed the reusable workflows or what they check out (`scripts/workflows_pin.py`), not the deployed commit, so a deploy that leaves them alone needs no new install PR. Merge those callers on the target branch and default branch before Verify. Missing callers prevent Verify; edited callers produce guidance. Repository maintainers are trusted with their own CI.

Fargate hosting requires the `BALLAST_API_TOKEN`, distinct `BALLAST_AGENT_TOKEN`, and `BALLAST_GITHUB_PAT` repository secrets. The deploy workflow passes them through Secrets Manager to ECS.

Configure the `ballast-onboarding` GitHub environment for read-only jobs and the plan identity variables. Restore apply uses the default-branch OIDC subject without an environment, reusing the repository deploy role trust. For Restore AWS, enter the repository pipeline's existing apply role and set Actions variables `AWS_ROLE_ARN` (its apply role) and `AWS_CI_PLAN_ROLE_ARN` (hub plan role). The restore apply job assumes that role directly, with its usual backend access. With no apply binding, Restore AWS is unavailable; Update IaC and Defer are unaffected.

The engineer's repository-level decision and subsequent PR merge remain the two human checkpoints. The five hard blocks and saved-plan gate are unchanged: restore authorizations bind run, revision, target, reviewed state and drift; only the saved gated plan is applied. Agents never receive credentials or mutation tools.

The backend needs GitHub contents, pull requests, actions, workflows and checks write access to read code, prepare branches/PRs, install callers and dispatch/read runs. Reports are redacted and stored in Ballast's own report bucket; approvals and operations remain in Ballast storage.

Deploy `bootstrap/org` read-only roles in every resource and state account. Investigation always uses member-investigator in the finding's account. Configure `organization_id` on infra to constrain cross-account trust. The narrow state-reader handles cross-account state reads, restricted to *.tfstate, the configured bucket prefix and explicit customer KMS keys. No central execution mode or fallback investigator identity exists.

The reusable workflows still call `central_runner.py` and `verify_target.py`: those names identify the runner implementation. Existing `runner: central` bindings identify the runner protocol and retain their hashes; they do not route execution to Ballast's repository. OIDC `job_workflow_sha` and `job_workflow_ref` identify the called workflow's checkout revision.

Ballast's platform deploy/destroy workflows are separate from customer reconciliation. Artifact cleanup remains scheduled through `cleanup-operation-artifacts.yml`.

Read-only standard member-plan sessions first sign in with the configured hub `AWS_CI_PLAN_ROLE_ARN` Actions variable, then use STS role chaining into the member role with the existing scoped session policy. Custom repository plan identities continue to sign in directly. Apply always signs in directly with the repository apply role.

The administrator-owned StackSet creates the hub plan role in `bootstrap/org/roles.json`, trusting only repositories authorized by `PlanRoleRepositories` (empty trusts nobody) in both forms. Deploy sets `BALLAST_WORKFLOWS_REF` to the last commit that changed the reusable workflows (see `scripts/workflows_pin.py`) and `BALLAST_CENTRAL_RUNNER_REPO` to the Ballast repo. See [setup](../MVP.md#setup-from-zero).

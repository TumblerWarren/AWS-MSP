# Ballast master safety review, round 2

Reviewed `e53a7767f5a28dc12ebff0aefbc6e0e56db9fb26..e6a0dc605eee82e2e29086bbe820348d1fc3a68b` against the [roadmap invariants](../ROADMAP-universal-iac.md#invariants-apply-to-every-engine) and [accepted adapter decisions](../design/engine-adapters.md#accepted-decisions-product-owner-defaults-2026-12-09). Locations use the reviewed revision. The review used source tracing and one Windows backend suite run. From `ballast-platform/backend`, `uv sync` succeeded and `.venv\Scripts\python -m pytest -q` returned **740 passed, 1 skipped in 222.64 seconds**. Live AWS, GitHub Actions, and Docker network behavior were unverified. H3 and M4 from round 1 are assigned separately and excluded from this count.

| Critical | High | Medium | Low |
| ---: | ---: | ---: | ---: |
| 0 | 5 | 10 | 2 |

## High

### H1. The matrix can omit an environment already listed in the immutable approval

**Locations** `.github/workflows/ballast-pr-check.yml:36`, `ballast-platform/scripts/central_runner.py:377–391, 493–530, 765–795, 829–834`, `ballast-platform/packages/ballast_adapters/ballast_adapters/blast_radius.py:147–184`.

**Defect and scenario.** The workflow trusts an optional dispatch list as its inventory. The aggregate only expects rows from that list and never reconciles them with the immutable approval. For a shared module consumed by two workspaces of one Terraform root, the HCL resolver considers the root registered as soon as it sees the first workspace. A partial or stale dispatch can submit only that workspace, and an approval listing both workspaces still lets the single row pass. Engines with no supplied binding are also skipped entirely, even when that engine could discover an unregistered consumer. The normal backend dispatch sends its current central inventory. Other dispatch callers and deployed merge rules are **unverified**.

**Fix.** Fetch a trusted, revision-bound inventory in CI, track inventory changes that invalidate the gate, and require every affected approved unit in the matrix. Run supported engine detection for omitted engine families whenever changed paths can reach them. Block uncertainty about any discovered consumer.

### H2. CDK path ownership hides dependencies between apps

**Locations** `ballast-platform/packages/ballast_adapters/ballast_adapters/cdk.py:190–223, 242–261`, `ballast-platform/packages/ballast_adapters/ballast_adapters/blast_radius.py:193–216`, `ballast-platform/scripts/central_runner.py:394–423, 671–691`.

**Defect and scenario.** CDK projects are synthesized with the whole tracked tree available, but assembly comparison across apps is requested only when a changed file is outside every app directory. If app B consumes a checked-in construct under app A, editing that construct selects app A alone. Synthesizing A and checking its extra stacks cannot tell whether B's separate assembly also changes. The same ownership assumption leaves a detected unregistered app unreported when its own directory has no changed file.

**Fix.** Compare every potentially dependent CDK app on both sides, or prove each omitted app's dependency closure excludes the change. Block when an affected app or stack is unregistered or cannot be compared.

### H3. Pulumi apply runs the program with service-wide write permissions

**Locations** `ballast-platform/scripts/central_runner.py:1382–1398`, `ballast-platform/packages/ballast_adapters/ballast_adapters/_pulumi_inputs.py:321–327, 338–369`, `ballast-platform/packages/ballast_adapters/ballast_adapters/pulumi.py:572–592, 768–785`, `.github/workflows/ballast-restore.yml:359–376`.

**Defect and scenario.** The Pulumi apply policy comes from the binding's resource types and can grant entire AWS service namespaces on all resources. The fresh preview and saved-plan update both execute the project and its dependencies with those credentials. For example, reviewing an EC2 tag correction can leave the program with permission for unrelated EC2 operations if the target role grants them. Pulumi's plan comparison covers engine-managed operations and cannot account for direct provider API effects. The apply flag defaults off and M2 currently blocks normal apply before execution. The effective target role and network reach are **unverified**.

**Fix.** Derive capabilities from receipt-bound actions, resource identities, region, account, and exact backend objects. Enforce them outside the program process. Keep restore disabled for operation types that cannot be isolated from arbitrary program execution.

### H4. Pulumi commits refreshed state before the reviewed update succeeds

**Locations** `ballast-platform/packages/ballast_adapters/ballast_adapters/pulumi.py:90–95, 718–737, 765–788`, `ballast-platform/scripts/central_runner.py:1104–1105`.

**Defect and scenario.** Apply writes a raw checkpoint export to the job's output directory, then runs a mutating refresh before it checks the refreshed values and runs the saved plan. If the check or update fails, the refresh has already committed. An untargeted restore can also record unrelated live drift across the stack because refresh has no targets and post-refresh comparison only checks the artifact's `before_digests` entries. The raw checkpoint and copied plan have no cleanup on this path, which matters on persistent runners. This is an adapter defect behind the current apply wiring failure. Actual checkpoint retention and backend locking are **unverified**.

**Fix.** Bind any state mutation to the reviewed operation set. Require explicit approval for the complete checkpoint delta if a refresh write is indispensable, serialize it with the apply, and record a partial outcome if a write succeeds before failure. Confine sensitive files to a private per-attempt location with enforced cleanup.

### H5. Collateral approval digests omit writes to stack outputs

**Locations** `ballast-platform/packages/ballast_policy/ballast_policy/blast_radius.py:244–277, 304–336`, `ballast-platform/packages/ballast_policy/ballast_policy/gate.py:163–195, 619–659`.

**Defect and scenario.** The collateral digest and displayed summary are built only from effective managed resource operations. The approved collateral lane uses the resource-scoped update gate. An approved resource update can keep the same digest while a refreshed data value changes an output consumed by another deployment. The unchanged lane separately compares output evidence with the baseline. M5 currently prevents recording this approval through the HTTP endpoint. Downstream consumption of the output is deployment-dependent.

**Fix.** Include output transitions, sensitivity and unknown paths in collateral review and its digest. Require explicit scope for output changes and block unapproved output deltas in the scoped update gate.

## Medium

### M1. Backend dispatch and PR matrix use incompatible engine binding shapes

**Locations** `ballast-platform/backend/app/services/orchestrator.py:211–248, 1467–1478`, `ballast-platform/backend/app/services/onboarding_verification.py:46–57`, `ballast-platform/packages/ballast_adapters/ballast_adapters/blast_radius.py:95–104`, `ballast-platform/packages/ballast_adapters/ballast_adapters/hcl_base.py:187–216, 1240–1265`, `ballast-platform/scripts/central_runner.py:167–186, 1556–1564`.

**Defect and scenario.** Onboarding verification carries native Pulumi and Terragrunt configuration. Normal central scan, restore and PR dispatch serialize those targets through the Terraform shape, losing native fields such as Pulumi project/backend and Terragrunt engine versions. Even a correctly formed native dispatch reaches the matrix's HCL binding loader unless it is CloudFormation-family. In mixed-engine jobs the runner parses the primary raw target against the collateral `BALLAST_ENGINE`. That can fail at `pr-prepare` despite its primary-engine special case because `parse_target` checks the same environment. The operation check and gate also parse the primary target before loading the selected unit. These errors stop runs before a gate verdict. A verified native target in a Terraform repo can block preparation of an unrelated PR.

**Fix.** Share native binding serialization and validation between all central entry points, and select the unit before parsing it in matrix stages. Exercise dispatch and every runner command via their public entry points for mixed engines.

### M2. Pulumi apply reads an environment variable the workflow stopped setting

**Locations** `.github/workflows/ballast-restore.yml:338–350, 368–376`, `ballast-platform/scripts/central_runner.py:1139–1143, 1376–1378, 1429–1432`, `ballast-platform/backend/tests/test_pulumi_runner.py:110–119`.

**Defect and scenario.** The workflow downloads `reviewed.tfplan` at a fixed runner-temp path, and receipt authorization verifies those bytes. The Pulumi helper then looks up `REVIEWED_PLAN_PATH`, which the workflow no longer exports. A correctly approved run fails after apply credentials are configured. The round-trip unit test injects that missing variable.

**Fix.** Pass the already verified path directly to the adapter helper and test the environment contract at the workflow boundary.

### M3. Terragrunt restore authorizes against the outer path and omits OpenTofu encryption pins

**Locations** `ballast-platform/scripts/central_runner.py:1265–1277, 1392–1397, 1452–1455`, `ballast-platform/packages/ballast_adapters/ballast_adapters/_tg_exec.py:296–315`, `ballast-platform/packages/ballast_adapters/ballast_adapters/terragrunt.py:67–73, 114–138, 550–574, 702–719`, `ballast-platform/packages/ballast_adapters/ballast_adapters/hcl_base.py:673–676, 701–715`.

**Defect and scenario.** A Terragrunt unit can project its HCL into a downloaded module root or subdirectory. Authorization searches for the S3 backend in the outer unit directory, so a unit such as `live/prod` whose inner root is `.` cannot derive the apply policy. The wrapper also accepts no OpenTofu encryption pins and the pre-upload envelope check receives engine `terragrunt`, which skips the check. Thus the required-encryption configuration available to standalone OpenTofu cannot be expressed through the wrapper. Actual plan formats from a live Terragrunt/OpenTofu run were **unverified**.

**Fix.** Resolve the reviewed inner unit and backend identically for authorization, plan upload and apply. Include the rendered SHA in the signed manifest alongside the dependency and secret version digests, then keep the adapter's existing equality check before inner apply.

### M4. Aggregation accepts a failed matrix when result files claim success

**Locations** `.github/workflows/ballast-pr-check.yml:368–383, 430–452`, `ballast-platform/scripts/central_runner.py:951–988`, `ballast-platform/packages/ballast_policy/ballast_policy/blast_radius.py:375–399`.

**Defect and scenario.** Missing, mismatched and stale-SHA rows normally block. The aggregate accepts `failure` and `skipped` matrix outcomes, takes the last file claiming a unit ID, and relies on JSON fields for the verdict. It checks neither the artifact's expected name against its claimed ID nor a run-attempt binding. If a job wrote an allow row before failing, a complete set of allow files can still publish success. Using a prior attempt's same-SHA artifacts or substituting files through a compromised worker is **unverified**.

**Fix.** Require a successful matrix for an allow status. Accept exactly one expected artifact per unit from the current attempt, validate schema and tuple, and reject duplicates. Carry the same provenance into the backend's consumer review.

### M5. A valid collateral approval request fails before validation against CI

**Locations** `ballast-platform/backend/app/main.py:275–316, 666–682`, `ballast-platform/backend/app/services/orchestrator.py:2914–2950`, `ballast-platform/backend/tests/test_blast_radius_backend.py:108–132, 172–181`.

**Defect and scenario.** The POST handler calls the removed `_resolve_actor` helper. A valid approval body from a signed-in engineer reaches a `NameError`; malformed bodies stop at schema validation, and the successful backend test calls the orchestrator directly. A distinct configured agent token still fails the route's API authentication. The route currently accepts the engineer API bearer as well as a browser session, despite the orchestrator's engineer-session contract.

**Fix.** Use the intended engineer authorization dependency and pass its authenticated actor directly. Test valid session and invalid agent requests against the real route and verify the persisted actor.

### M6. Bootstrap's central plan role cannot download reviewed restore plans

**Locations** `.github/workflows/ballast-restore.yml:328–351`, `ballast-platform/bootstrap/main.tf:312–320, 335–356`, `ballast-platform/docs/restore-apply.md:9`.

**Defect and scenario.** The workflow scopes the central download session to reads of reviewed plans and engineer receipts. The role provisioned by the repository can write the reviewed-plan prefix and read approvals, but lacks an identity allow to read the reviewed-plan prefix. An installation using the supplied role can produce a review and receipt but fails during plan download. Independently provisioned grants are **unverified**.

**Fix.** Grant the dedicated reader `s3:GetObject` on that bucket's reviewed-plan prefix in bootstrap, and test the combined identity and session policy for plan and receipt reads.

### M7. Central restore verification still ignores effective state operations

**Locations** `ballast-platform/scripts/central_runner.py:1504–1525`, `ballast-platform/packages/ballast_policy/ballast_policy/gate.py:363–379, 992`, `ballast-platform/backend/app/services/orchestrator.py:1605–1615`.

**Defect and scenario.** Round 1's policy helper covers outputs, imports, and both endpoints of moves. The workflow runner still filters by `not entry.is_noop` and only intersects resource addresses with the selection. A raw HCL verification plan containing a pending import with a no-op action, or an output-only change, can be reported as restored. The backend treats successful apply and verify jobs as successful remediation.

**Fix.** Apply the shared verification helper to both normalized paths, preserve the CloudFormation whole-stack rule, and test the workflow command with an import, a move and an output-only change.

### M8. HCL restore drops the trusted targeted flag before evaluating the raw plan

**Locations** `ballast-platform/scripts/central_runner.py:1186, 1204–1209, 1240–1249, 1252–1263`, `ballast-platform/packages/ballast_policy/ballast_policy/gate.py:428–460, 549–558`, `ballast-platform/packages/ballast_adapters/ballast_adapters/hcl_base.py:2128–2134`.

**Defect and scenario.** The adapter marks the ChangeSet as targeted, but the runner prefers the raw HCL dictionary and calls the gate without the targeted flag. Terraform, OpenTofu and Terragrunt targeted restore plans marked incomplete can therefore be rejected even when they meet the targeted evidence rule. The review renderer reads `TARGETED_RESTORE` separately, so the renderer can accept the evidence that the gate rejects. This fails closed.

**Fix.** Pass the trusted targeted metadata through policy and review rendering. Exercise complete, eligible targeted-incomplete, and ineligible targeted-incomplete plans through the command.

### M9. Publication recovery bypasses unexpected-merge classification

**Locations** `ballast-platform/backend/app/services/orchestrator.py:2415–2432`, `ballast-platform/backend/app/services/pr_sync.py:57–81`.

**Defect and scenario.** Normal PR sync compares the recorded revisions. Recovery after a partial publication goes straight to `pr_merged` on a closed PR with a merge timestamp, before calling the recovered PR validation used for open PRs. If publication was interrupted and the branch was edited and merged before retry, the recovery path can persist a successful merge projection for a different revision.

**Fix.** Use one merged-revision and gate-evidence classifier for sync and recovery. Preserve the operation and audit evidence for manual reconciliation when it returns `unexpected_merge`.

### M10. Credentialed render and program egress depend on external controls

**Locations** `ballast-platform/packages/ballast_adapters/ballast_adapters/terragrunt.py:608–644`, `ballast-platform/packages/ballast_adapters/ballast_adapters/_tg_exec.py:60–75`, `ballast-platform/packages/ballast_adapters/ballast_adapters/_pulumi_sandbox.py:41–43, 65–72, 129–142`, `ballast-platform/docs/pulumi-operations.md:72–75`.

**Defect and scenario.** Terragrunt's dependency render uses the ordinary plan session, which includes more than the exact dependency objects, and runs on the default network. Pulumi checks whether its network is internal, passes a proxy as environment, and records allowed destinations as a label. The label does not enforce proxy policy or prove network membership. An incorrectly provisioned runner can therefore give credentialed execution a larger reachable surface than the adapter describes. Live proxy enforcement, container attachment and network isolation are **unverified**.

**Fix.** Issue a separate Terragrunt render-only session for the approved dependency objects. Require verified network and proxy policy with flow tests for forbidden destinations, unexpected peers and access to other state objects.

## Low

### L1. Consumer approval storage errors return raw SDK diagnostics

**Locations** `ballast-platform/backend/app/services/orchestrator.py:2890–2912`, `ballast-platform/backend/app/services/restore_approval.py:21–23`.

**Defect and scenario.** The new collateral writer interpolates `BotoCoreError` into an HTTP 502. Once M5 is repaired, a transport failure can return endpoint or SDK configuration details to an API caller. Credential exposure is **unverified**.

**Fix.** Reuse the bounded approval storage error response and keep sanitized diagnostics in operator logs.

### L2. Prerequisites can report a legacy setup as restore-ready

**Locations** `ballast-platform/backend/app/main.py:324–330`, `ballast-platform/backend/app/services/onboarding_prerequisites.py:13–14, 50–74, 97–135`, `.github/workflows/ballast-restore.yml:208–216, 328–356`.

**Defect and scenario.** The prerequisites route intentionally works before API authentication is configured. Its restore readiness flag only describes the reviewer check, and the role checks accept the legacy central role secret. A setup with reviewers and the legacy secret can appear ready even though restore needs the dedicated role, receipt signer, opt-in, and artifact grants. The unauthenticated response contains configuration diagnostics and no credential values.

**Fix.** Keep the initial setup response minimal. Once authenticated, report reviewer protection and each required restore capability separately, and reserve restore readiness for the combination.

## Workflow and control trace

| Path | Observed controls and gaps |
| --- | --- |
| Central drift check | All seven workflow branches validate the binding and prepare before target STS. The target plan session is scoped. Drift uploads the redacted projection, then separately configures central storage credentials. Normal Pulumi and Terragrunt dispatch have the binding defect in M1. |
| Verify target | All seven branches validate and prepare before target STS, and pass the adapter's verify policy. CloudFormation-family onboarding uses native bindings. Pulumi uses a provider refresh preview and Terragrunt uses its projected inner HCL plan. Live verification across the seven engines was unverified. |
| Central PR plan | All unit preparation precedes the central approval lookup and target STS. HCL checks widened roots and their closure for path and trust-boundary rules. The shared static HCL check operates on the whole diff, so disjoint mixed-engine changes can fail the HCL extension checks. Phase 7 and Phase 6 per-unit prepare also re-resolve consumers with only the current Terragrunt or Pulumi binding, so a second affected registered root or stack can be reclassified as unregistered. Collateral content addressing and head/base matching were present. H1, H2, H5, M1, M4 and M5 describe the gaps. |
| Central restore | Apply requires `apply_enabled == 'true'`, and Pulumi additionally requires its own opt-in. Plan and apply preparation precede target STS. CFN, SAM and CDK synthesize or prepare only at plan time and use a reviewed change-set identifier during apply. All seven apply lanes verify the engineer receipt and plan hash before obtaining the target apply session, and verify again before adapter entry. Verify uses the read-only adapter policy or preview policy fallback. Plan-only runs map to `plan_ready` after a successful gated plan and skipped apply. |

## Round 1 follow-through

| Round 1 | Round 2 result |
| --- | --- |
| C1 | The apply job defaults off. The engineer session signs approval for the matched dispatch inputs, run ID, attempt, commit and artifact hash, with an expiration and conditional S3 write. The runner checks those fields before assuming the apply role. A receipt from another attempt cannot satisfy the equality check. The signing key is step-scoped and removed from the Python environment before adapter entry. Child-container inheritance of that key was not observed in the traced command builders. Actual runner isolation and reviewer settings were unverified. |
| H1, H8 | List-shaped masks are reconstructed from the actual values, set deltas are regenerated after masking, and both legacy and typed ingest store normalized evidence. Direct ingest ignores caller-supplied redaction assertions for digest trust. The trusted-runner path preserves bounded digest fields. Coverage is source-level and backed by the existing regressions. Arbitrary secrets outside the typed masks and scrubbed fields were unverified. |
| H2 | Distinct agent authentication grants investigation only. Agent approval and production invocation ingestion are rejected. Restore approval requires a browser session, and the API approval paths attribute actions to an authenticated principal. The collateral actor regression is M5. |
| H4, H5, H9 | Risk classification reaches replacement branches and nested changed fields. Mixed import/update requires typed approval and exact known transitions. Terraform, AWSCC and canonical CloudFormation Cognito user-pool types have protection entries. |
| H6 | Workspace restore decodes typed evidence before hashing, requires whole-stack CloudFormation-family selection, and dispatches the corresponding native binding. The baseline includes mocked ingest-to-dispatch regressions. M6 describes an independent apply-provisioning failure. |
| H7 | HCL apply now intersects the target role with mapped operations and exact workspace state and locks. Chained provider apply receives its own reduced policy. AWS action effectiveness was unverified. The action mapping still grants resource wildcards under region/account conditions, so the role boundary matters for unrelated resources. H3 and M3 cover the engine-specific regressions. |
| M1, M2, M3 | Shared policy verification uses effective operations and outputs, while central restore verification still has M7. Complete baseline checks are present and central targeted propagation has M8. Bound OpenTofu requires enforced state and plan encryption plus envelope validation, with the Terragrunt wrapper gap in M3. |
| M5, M6 | The API explicitly blocks CloudFormation-family Update IaC pending native approvals. Output-change serialization and signatures preserve individual unknown and sensitivity paths. |
| M7, L1 | Normal PR sync records `unexpected_merge` for a revision mismatch, but publication recovery has M9. The original approval writer returns bounded errors, while the new collateral writer has L1. |

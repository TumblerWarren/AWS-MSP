# Ballast master safety review

Reviewed `4189482..e53a7767f5a28dc12ebff0aefbc6e0e56db9fb26` against the [roadmap invariants](../ROADMAP-universal-iac.md#invariants-apply-to-every-engine) and [accepted adapter decisions](../design/engine-adapters.md#accepted-decisions-product-owner-defaults-2026-12-09). References are relative to the repository root and use line numbers from the reviewed master revision. The review covers policy and evidence conversion, central execution and role scoping, the four central workflows, and the backend authorization and lifecycle paths.

Baseline on Windows with `uv sync` and `.venv\Scripts\python -m pytest -q` from `ballast-platform/backend` completed with **428 passed and 1 skipped in 188.84 seconds**. Findings are based on source tracing. Live AWS and repository deployment settings were unverified.

| Critical | High | Medium | Low |
| ---: | ---: | ---: | ---: |
| 1 | 9 | 7 | 1 |

## Critical

### C1. Restore defaults to enabled without evidence of enforceable deployment approval

**Locations** `.github/workflows/ballast-restore.yml:4`, `:203`, `:209`, `:295` and `ballast-platform/bootstrap/main.tf:60`, `:391`.

**Defect and scenario.** The mutation job runs unless `BALLAST_ENABLE_RESTORE` is explicitly `false`. Its only apply-time human control is a reference to the `sandbox` Environment. The repository's apply-role trust accepts that environment subject. The workflow neither verifies reviewer protection nor consumes a separate human approval receipt bound to the reviewed plan. With absent or removed reviewer protection and an otherwise configured apply role, a normal restore dispatch proceeds from a passing plan to mutation without an apply reviewer. GitHub can create the referenced environment without protection rules. The actual environment configuration is **unverified**. [GitHub environment management](https://docs.github.com/en/actions/how-tos/deploy/configure-and-manage-deployments/manage-environments)

**Fix.** Default to plan-only and enable apply explicitly. Validate mandatory deployment protection during provisioning and before enabling mutation. Enforce an independently issued human approval bound to the exact run, target, revision and artifact digest before releasing apply credentials.

## High

### H1. Redacted ChangeSets publish Terraform values marked sensitive inside lists

**Locations** `ballast-platform/packages/ballast_policy/ballast_policy/changeset.py:67`, `:967` and `ballast-platform/packages/ballast_policy/ballast_policy/redact.py:37`, `:196`, `:223`, `:253`. Publication at `ballast-platform/scripts/central_runner.py:279`, `:513`, `:676` and `.github/workflows/ballast-pr-check.yml:245`, `.github/workflows/ballast-drift.yml:123`, `.github/workflows/ballast-restore.yml:167`.

**Defect and scenario.** Conversion turns list-mask indices into string path segments. Redaction rebuilds every branch as a dictionary, while the masking helper applies list masks only when the mask is a list. A provider-marked sensitive field in a repeated block survives in the full before and after objects whenever its key misses the heuristic scrubber. The gate jobs publish that ChangeSet under a filename labeled redacted, including on blocked plans. Masking the derived attribute diff leaves the duplicate in the full objects.

**Fix.** Apply sensitive paths against the shape of the original value, or preserve typed container masks through conversion. Cover nested lists and sets, numeric map keys, sensitive and non-sensitive siblings, and serialized artifacts.

### H2. Agent authentication also grants engineer approval and settings privileges

**Locations** `ballast-platform/backend/app/main.py:260`, `:286`, `:319`, `:355`, `:381`, `:443`, `:563`, `:618`, `:640` and `ballast-platform/backend/app/services/orchestrator.py:1881`, `:2290`.

**Defect and scenario.** A remote agent client calling the authenticated invocation API uses the same bearer secret that authorizes engineer routes and acts as the UI login password. The field guard in `/invocations` applies only to that handler. Within the handler, the request can supply `decided_by` and choose adoption paths, and the normal update path writes an approval record attributed to that identity. An automation client holding the invocation secret therefore has operator privileges and can record an adoption decision without a distinct engineer principal. GitHub merge and deployment protections still apply where configured.

**Fix.** Give automation its own scoped identity and preparation-only endpoint. Bind audit actors to authenticated principals. Require a distinct human permission and explicit review event before publishing approval records or allowing restore, onboarding approval, or credential changes.

### H3. A successful PR status survives a change to the reviewed base

**Locations** `.github/workflows/ballast-pr-check.yml:112`, `:117`, `:213`, `:236` and `ballast-platform/scripts/central_runner.py:304`, `:453`.

**Defect and scenario.** The worker validates and plans the merge against a specific base SHA but publishes success as a commit status keyed by the head SHA. If the base advances while planning or after success, the same head can retain that success when its actual merge tree changes. On a target that requires only this head status and permits merging behind the base, another PR's intervening dependency or configuration edit can make the plan that passed irrelevant to the tree that merges. Target branch protection settings are **unverified**.

**Fix.** Validate the actual merge-queue entry or require an up-to-date branch with a fresh gate for each head/base pair. Recheck the live tuple at publication and invalidate approvals when the tuple changes.

### H4. Replacement and nested IAM changes escape the high-risk check

**Locations** `ballast-platform/packages/ballast_policy/ballast_policy/gate.py:652`, `:666`, `:676`, `ballast-platform/packages/ballast_policy/ballast_policy/risk.py:76` and `ballast-platform/packages/ballast_policy/ballast_policy/changeset.py:269`.

**Defect and scenario.** Replacement exits before risk classification. An approved non-protected replacement or in-scope immutable revision can introduce a public ingress rule without a high-risk acknowledgement. Separately, list changes are represented as one diff at the parent. A change to an IAM role's inline policy documents can appear at `inline_policy`, which is outside the IAM path matcher. Scope approval can then stand in for reviewing the permissions change.

**Fix.** Classify the risk of every introduced effect before action-specific exits. Inspect normalized descendant changes, including IAM documents inside lists, and block unresolved changes on security-sensitive paths unless the approval explicitly covers them.

### H5. An exact import approval also permits unapproved live updates

**Locations** `ballast-platform/packages/ballast_policy/ballast_policy/gate.py:621`, `:632`, `:731`.

**Defect and scenario.** Once an import matches its approved address, type and ID, the branch records any simultaneous update as a warning and skips normal update scope validation. An operator approving adoption of an existing instance into state can therefore get an import plus a live change to its tags or another attribute outside the approval, provided the change fails to match a separate risk heuristic.

**Fix.** Require an import-only plan by default. Bind approved mixed imports to explicit before and after values and paths and run the update through the same scoped comparison as other mutations.

### H6. The normal restore endpoint rejects valid CloudFormation-family evidence

**Locations** `ballast-platform/backend/app/services/orchestrator.py:288`, `:324`, `:1417`, `:1424` and `ballast-platform/packages/ballast_policy/ballast_policy/drift.py:105`, `:121`.

**Defect and scenario.** Ingestion recognizes a serialized ChangeSet and computes the stored finding hash from that typed object. Workspace restore loads the same JSON as a dictionary and sends it straight to helpers that treat dictionaries as raw Terraform plans. Native drift fields are lost and a valid selection for CloudFormation, SAM, or CDK fails the freshness comparison before dispatch. The targeted preflight also expects Terraform-shaped resource entries. This is a fail-closed availability defect in the normal restore route.

**Fix.** Decode persisted evidence once into the appropriate ChangeSet and use that type for hashing and policy evaluation. Implement whole-stack selection for this family and verify an ingest-to-dispatch round trip per engine.

### H7. HCL apply sessions are exempt from the runner's resource scoping

**Locations** `.github/workflows/ballast-restore.yml:295`, `ballast-platform/scripts/central_runner.py:562`, `ballast-platform/packages/ballast_adapters/ballast_adapters/hcl_base.py:1846`, `:1863`, `ballast-platform/packages/ballast_adapters/ballast_adapters/docker_exec.py:61` and `ballast-platform/packages/ballast_adapters/ballast_adapters/session_policy.py:580`.

**Defect and scenario.** Only the CloudFormation family emits an apply session policy. HCL gets the target apply role's full permissions in its container, and an HCL provider chaining into another role receives an all-action policy with only further role assumption denied. The state and region restrictions of the preview session are absent. A shared apply or chained role that can modify other workspace state or infrastructure exposes that authority to the apply process even when the reviewed operation belongs to a single workspace. The actual reach depends on the deployment roles and is **unverified**.

**Fix.** Issue an HCL apply policy bound to the effective state key, lock resource, selected accounts and allowed write surfaces. Intersect chained apply sessions with their own scoped policy and restrict ordinary apply containers to only the credentials needed for the reviewed unit.

### H8. Ingestion persists unredacted typed input and trusts caller redaction flags

**Locations** `ballast-platform/backend/app/main.py:174`, `:369`, `:545` and `ballast-platform/backend/app/services/orchestrator.py:288`, `:364`, `:401`.

**Defect and scenario.** A typed report with its redaction flag false is redacted for the derived ChangeSet field, but the original request is also persisted as `redacted_plan_json` and returned by the full finding serializer. Both typed and legacy inputs can also assert that they were redacted, bypassing the corresponding sanitization branch. An integration sending raw typed evidence can place a sensitive property or configuration provenance in the database and authenticated finding or invocation responses without a caller intentionally bypassing masking.

**Fix.** Remove the original input from the stored and returned projection. Admit production evidence through an authenticated runner channel, validate it against an allow-listed schema and normalize and redact independently of caller-supplied flags.

### H9. Cognito user pools are missing from the protected deletion/replacement registry

**Locations** `ballast-platform/packages/ballast_policy/ballast_policy/gate.py:37`, `:116`, `:640`, `:666` and `ballast-platform/packages/ballast_policy/ballast_policy/resource_types.py:162`. Expected coverage at `ballast-platform/docs/design/engine-adapters.md:505`.

**Defect and scenario.** The documented protected families include Cognito. The protection sets and prefixes omit both Terraform user pools and the CloudFormation equivalent. A user pool replacement in a dedicated approved-replacement lane passes the protected-resource check. Removing a pool through an apply gate can also pass that check and receive only the generic destructive-operation warning.

**Fix.** Register Cognito user pools across Terraform, AWSCC, and CloudFormation and test that an explicit replacement approval cannot override the protected classification.

## Medium

### M1. Verify can declare success with pending state operations or output changes

**Locations** `ballast-platform/packages/ballast_policy/ballast_policy/gate.py:391`, `:905`, `ballast-platform/packages/ballast_policy/ballast_policy/changeset.py:381`, `:401` and `ballast-platform/scripts/central_runner.py:850`.

**Defect and scenario.** The gate computes effective operations but uses a narrower non-no-op list for verification. A pending import or address move encoded as a no-op action is omitted, as are output-only changes. Central HCL restore verification similarly selects non-no-op resource actions and redacted drift only. Verification can say clean while an import or move for a selected resource is still pending.

**Fix.** Use effective operations during verification. Define which outputs belong to the verification scope and fail on pending operations within it. Share the same verification policy with the central runner.

### M2. The gate accepts incomplete restore evidence and incomplete dedicated-update baselines

**Locations** `ballast-platform/packages/ballast_policy/ballast_policy/gate.py:395`, `:469`, `:547` and `ballast-platform/scripts/central_runner.py:680`, `:696`.

**Defect and scenario.** Restore ignores the completeness flag even for a non-targeted ChangeSet, and dedicated update rejects a baseline only when `errored` is true. A partial but non-errored baseline can omit comparison entries and the scoped gate can still publish an allow verdict. The central Terraform review renderer separately rejects incomplete non-targeted restore plans, which limits the reachable effect in that workflow.

**Fix.** Make completeness mandatory on both sides of update comparison. Define narrowly which targeted plans can be incomplete, propagate trusted targeted metadata, and require explicit coverage of the selected resources and dependencies.

### M3. OpenTofu encryption options do not guarantee encryption of the saved plan

**Locations** `ballast-platform/packages/ballast_adapters/ballast_adapters/hcl_base.py:667`, `:685`, `:693` and `.github/workflows/ballast-restore.yml:195`.

**Defect and scenario.** The validator accepts a supported key provider and method with no plan encryption block. It also accepts `enforced = false`. An OpenTofu binding can pin KMS or a passphrase while its configuration encrypts only state. The resulting saved restore plan follows the normal S3 upload path without a requirement for OpenTofu client-side plan encryption. Bucket-side encryption is a separate control.

**Fix.** For a binding that requires encryption, require explicit state and plan methods and enforcement. Check the actual saved plan format before upload and expose distinct state and plan encryption status during onboarding.

### M4. Dedicated PR approvals do not pin the full target and state identity

**Locations** `ballast-platform/backend/app/services/orchestrator.py:2290`, `:2316`, `ballast-platform/scripts/central_runner.py:453`, `:466`, `:489`, `ballast-platform/packages/ballast_adapters/ballast_adapters/hcl_base.py:1945`.

**Defect and scenario.** The record only adds workspace, lineage and serial for attribute adoption. The worker binds other actions such as typed creates and replacements to repo, head, base, region, account and root, then compares the candidate and baseline against the supplied target's current state. A fresh dispatch after a workspace rebind or an intervening state write can reuse a dedicated approval without proving it still refers to the approved state. The selected drift hash may remain unchanged, for example when the other state changes are unrelated.

**Fix.** Serialize and require the reviewed binding ID and version, engine, workspace, state locator, lineage, and serial or engine state digest for every approval lane. Require explicit reapproval when any required identity changes.

### M5. CloudFormation-family Update IaC has no usable approval path

**Locations** `ballast-platform/backend/app/services/orchestrator.py:80`, `:1813`, `:1888`, `:2316` and `ballast-platform/scripts/central_runner.py:463`, `:518`.

**Defect and scenario.** The generic update endpoint delegates to the Terraform adoption path, which expects Terraform-shaped drift evidence. The CFN runner rejects approvals containing `approved_adoptions` and requires a stack workspace that the backend adds only when that field is present. An operator can complete onboarding and scan a supported declarative CFN or SAM unit but receives no usable central approval for the normal update flow.

**Fix.** Add a native, stack-bound approval format and validate it symmetrically in backend and runner. Keep the update action unavailable for these bindings until that format is supported.

### M6. ChangeSet comparison loses output unknown-path information

**Locations** `ballast-platform/packages/ballast_policy/ballast_policy/changeset.py:731`, `:1075`, `ballast-platform/packages/ballast_policy/ballast_policy/adoption.py:796`, `ballast-platform/packages/ballast_policy/ballast_policy/workspace.py:167` and `ballast-platform/packages/ballast_adapters/ballast_adapters/hcl_base.py:2070`.

**Defect and scenario.** The legacy comparator preserves the output `after_unknown` structure. Conversion collapses it to one boolean. For a structured output with equal serialized known values, moving the unknown marker between paths produces equal converted output signatures. Adoption and pre-apply freshness can therefore accept different output evidence even though the binary that eventually executes still has its original checksum.

**Fix.** Preserve per-path unknown and sensitivity information for outputs, and compare it in both adoption and apply signatures. Include examples containing a mixture of known-null, unknown, and known output fields.

### M7. PR sync marks a merged revision without checking it matches the approval

**Locations** `ballast-platform/backend/app/services/pr_sync.py:48`, `:56`, `:64`, `:78`.

**Defect and scenario.** Sync checks the PR number and branch name but does not compare the merged PR's head and base to the approved revisions. If a maintainer merges a newer revision outside the expected gate, sync labels the remediation merged and closes the corresponding operation. A separate verification scan may still detect drift, but the remediation history and operation lifecycle have already recorded a merge without that binding.

**Fix.** Compare the merged revision and its gate evidence with the immutable approval record. Surface a distinct unexpected-merge state and follow the configured manual reconciliation path.

## Low

### L1. Approval storage errors expose raw SDK diagnostics

**Locations** `ballast-platform/backend/app/services/orchestrator.py:1751`, `:1791` and `ballast-platform/backend/app/main.py:208`.

**Defect and scenario.** The approval writer formats a BotoCore exception into the HTTP detail. A transport or SDK configuration failure can expose endpoint or configuration detail to an API caller. The generic GitHub and HTTP request exception handlers do not sanitize this explicit HTTP exception. Credential leakage through this path is **unverified**.

**Fix.** Return a stable error code and bounded operator message. Keep sanitized provider diagnostics in an access-controlled log.

## Unverified integration points

- **CloudFormation service behavior.** The adapter checks whole-stack selection, inventory coverage, ignored drift, change-set description digest, and a fresh drift signature before execution. AWS behavior for IAM resource conditions, ignored properties, drift timestamps, and service-role evaluation was unverified. The inspected code blocks incomplete CloudFormation-family restore in the adapter.
- **External trust and retention.** GitHub reviewer and branch protections, STS role boundaries, private module registry transport and redirects, CDK runner network membership, and live artifact access controls were unverified. The CDK code clears the synth environment and disables synth networking. The workflow files inspected pass dispatch inputs through environment variables and set job timeouts.
- **Cross-unit scope.** Phase 4 is outside the reviewed merge range. There was no cross-unit live test. Central per-target gating in the reviewed revision is insufficient evidence of a repo-wide shared-module approval.

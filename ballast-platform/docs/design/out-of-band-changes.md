# Design: out-of-band changes, state written outside the pipeline, and unmanaged resources

Status: implemented on branch `feature/out-of-band-discovery` ([PR #12](https://github.com/TumblerWarren/AWS-MSP/pull/12)), verified live on a Terraform root in the sandbox hub account on 18 to 20 December 2026. Results, defects found and what was not covered: [out-of-band-live-test.md](../validation/out-of-band-live-test.md). Operator guide: [unmanaged-and-out-of-band.md](../guides/unmanaged-and-out-of-band.md).
Supersedes the proposal in [auto-discovery.md](auto-discovery.md) where they differ. See
[Implementation notes](#implementation-notes) for where the code differs from this design.

## Problem

Ballast detects drift by running a read-only plan per onboarded target. Three cases are weak or invisible today:

1. **Who changed it.** The investigator asks the AI to find the actor in CloudTrail. Nothing deterministic separates the
   repository pipeline, the console, a local Terraform run under a human role, a local SDK or CLI script, and AWS itself.
2. **Local `terraform apply` with personal credentials.** It writes the shared state. A resource added from an unmerged
   branch plans as a delete from the default branch (`action_reason = delete_because_no_resource_config`). Drift mode
   ignores `resource_changes` deletes, so no finding appears, and the change of state serial goes unnoticed.
3. **Resources created outside IaC.** A resource that no state claims never appears in any plan.

## Principles (unchanged)

- Ballast owns no write role and never changes AWS. Every AWS change is a PR or a dispatch of the repository's own
  pipeline.
- Agents get no credentials and no state. The backend reads AWS only through `<prefix>member-investigator`
  (`ReadOnlyAccess` + `AWSCloudTrail_ReadOnlyAccess`, denies on secrets, KMS decrypt and `s3:GetObject*`). No new IAM
  is needed for any feature below.
- Facts are computed deterministically. The AI explains them and may not override them.
- Two human checkpoints: the engineer's decision and the PR review.

## Feature 1: change-source attribution

### Classifier

New module `backend/app/services/change_source.py`, pure functions plus one AWS call helper.

`classify_event(event: dict, pipeline_roles: set[str], role_prefix: str) -> dict` takes one parsed CloudTrail event
(the `CloudTrailEvent` JSON from `LookupEvents`) and returns:

| Field | Meaning |
|---|---|
| `category` | `repo_pipeline`, `ballast`, `console`, `local_iac`, `sdk_cli`, `aws_service`, `unknown` |
| `tool` | Parsed tool name and version from `userAgent` when known (`terraform/1.10.5`, `aws-cli/2.17`, `boto3/1.36`) |
| `principal_arn`, `principal_type`, `role_arn`, `session_name` | From `userIdentity`; `role_arn` is the issuer role for assumed-role sessions |
| `user_agent`, `source_ip`, `event_name`, `event_time`, `event_id`, `event_source`, `region`, `read_only` | Copied from the event |
| `reason` | One sentence naming the rule that matched |

Rules, first match wins:

1. `userIdentity.type == "AWSService"` or `userIdentity.invokedBy` is an AWS service principal, or `sourceIPAddress`
   ends with `.amazonaws.com`: `aws_service`.
2. Issuer role ARN is in `pipeline_roles` (the union of `apply_role_arn`, `plan_role_arn` and every
   `provider_roles[*].apply_role_arn/plan_role_arn` over the repository's active targets, via
   `repo_variables.apply_roles` / `plan_roles`): `repo_pipeline`.
3. Role name or session name starts with the role prefix (default `ballast-`): `ballast`.
4. `sessionContext.sessionCredentialFromConsole == "true"`, or the user agent contains `console.amazonaws.com`,
   `signin.amazonaws.com` or starts with `AWS Internal`: `console`.
5. User agent contains `Terraform/`, `terraform-provider-aws`, `HashiCorp`, `OpenTofu`, `pulumi`, `aws-cdk` or
   `CloudFormation` client strings: `local_iac`.
6. User agent contains `aws-cli/`, `Boto3/`, `botocore/`, `aws-sdk-`, `AWSPowerShell`, `aws-sdk-java`,
   `aws-sdk-go`: `sdk_cli`.
7. Otherwise `unknown`.

`out_of_band` is true for `console`, `local_iac`, `sdk_cli` and `unknown`.

### Lookup

`lookup_write_events(session, identifiers: list[str], start, end, max_events=50) -> list[dict]` calls
`cloudtrail.lookup_events` with `LookupAttributes=[{"AttributeKey": "ResourceName", "AttributeValue": id}]` for each
identifier (resource id, then ARN), keeps `readOnly == false`, dedupes by `eventID`, newest first. LookupEvents is
limited to management events, 90 days, one region, about 2 calls per second: retry with backoff on throttling and stop
at `max_events`.

`readonly_session(account_id, region, settings) -> boto3.Session` in `services/aws_session.py` assumes
`member-investigator` (same role and checks as `build_readonly_mcp_env`, session name `ballast-attribution`).

`attribute_finding(finding, targets, settings, now) -> dict` returns:

```json
{"status": "found|none|unavailable", "window_start": "...", "window_end": "...",
 "events": [<classified event>, ...], "latest": <classified event or null>,
 "out_of_band": true, "summary": "Changed by arn:... using terraform/1.10.5 from a workstation, not the repository pipeline",
 "error": null, "computed_at": "..."}
```

Window: from `finding.created_at - settings.change_source_lookback_hours` (default 168) to now.
`status = "unavailable"` when the account is not 12 digits, credentials fail or CloudTrail errors; never raise.

### Wiring

- New `Finding.change_attribution_json` column (add to `expected_cols` in `store.py`).
- `run_investigation` computes attribution before calling the agent, stores it, and adds it to the prompt as a fact
  block. The prompt says the agent must not contradict the category.
- `POST /api/findings/{id}/attribution` recomputes it. Finding detail returns it as `change_attribution`.
- Audit event `change_attributed` with category and principal.

## Feature 2: state written outside the pipeline, and state ahead of code

### State observations

New table `StateObservation`: `id, target_id, repo, root_dir, workspace, lineage, serial, state_digest, commit_sha,
run_id, observed_at, classification, evidence_json`.

`_ingest_workflow_report` records one row per trusted report after the binding and state review passes (next to
`store.transition_target(... reviewed_scan_identity ...)`). Classification against the previous row of the same target:

| Condition | Classification |
|---|---|
| No previous row | `baseline` |
| Same lineage and serial | `unchanged` |
| Lineage changed | `state_replaced` |
| Serial increased and at least one GitHub Actions run in the repository that can write state completed in the window | `pipeline` (evidence lists run ids, names, actors) |
| Serial increased and no such run | `outside_pipeline` |
| GitHub lookup failed | `unknown` |

A run "can write state" when its workflow is not a Ballast read-only caller (drift, verify, PR check) and it ran on any
branch of the repository; Ballast restore runs count as writers. Window: previous `observed_at` minus 5 minutes to the
current report's run start.

Signals are notices, not findings: they do not join repository decision batches. They appear as
`state_history` on `GET /api/targets/{target_id}/state-history`, as `state_notice` on findings of that target, and as
audit events `state_written_outside_pipeline` / `state_replaced`.

CloudTrail `LookupEvents` does not return S3 data events, so the state object's writer cannot be named through it. A
later release can query CloudTrail Lake or a trail's S3 data events when the customer enables them.

### State ahead of code

A drift-mode `resource_changes` row whose actions are exactly `["delete"]`, whose `action_reason` is
`delete_because_no_resource_config`, and whose address has no `resource_drift` row. Other delete reasons
(`delete_because_wrong_repetition`, `delete_because_count_index`, `delete_because_each_key`) are code shape changes and
stay excluded. Such a row becomes a finding with `drift_kind = "state_ahead_of_code"`, severity `high`.

Decision options: **Update IaC** (`terraform_pr` lane: the agent writes the missing resource block, the gate requires a
`no-op` plan for the address) and **Defer**. Restore AWS is never offered, because it would delete a live resource. The
finding resolves when a later plan no longer shows the delete.

## Feature 3: unmanaged resource discovery

### Managed inventory from the runner

The runner already holds the full state in `hcl_base.drift()` (`state_after`). It emits identifiers only:

`meta.json.managed_inventory = {"complete": true, "truncated": false, "resources": [{"address", "type", "id", "arn"}]}`

- Managed mode resources only; `id` and `arn` attributes only, skipped when listed in `sensitive_attributes`; strings
  only, max 512 characters each; at most 20000 entries (`truncated: true` beyond).
- HCL engines (Terraform, OpenTofu, Terragrunt) only. Other engines omit the field; their resources are excluded by the
  `aws:cloudformation:stack-id` tag rule instead.

Ballast stores it in a new table `ManagedResource` (`target_id, account_id, region, address, resource_type,
resource_id, arn, scan_run_id, observed_at`), replaced per target on every trusted ingest.

Implementation notes: the rows are written only when the scan passed the trust, binding and state review and is newer than the target's last reviewed run (same guard as `reviewed_scan_identity`). A small table `ManagedInventorySnapshot` (`target_id` primary key, `scan_run_id, observed_at, complete, truncated, resource_count`) holds the per-target snapshot metadata that the coverage rule reads, written in the same transaction as the rows; it is a table of its own so the rule does not have to parse the target's JSON record. `observed_at` is the scan's `generated_at` (clamped to now). `account_id` and `region` of a row come from its ARN when the ARN has them, else from the target. The runner sets `complete: false` when the state was unreadable or an `id`/`arn` was withheld (sensitive or over 512 characters), and the backend also clears it for any entry that fails re-validation. Store helpers: `list_managed_resources(account_id=None, target_id=None)`, `get_managed_inventory_snapshot(target_id)`, `list_managed_inventory_snapshots()`.

### Live inventory

New module `backend/app/services/discovery.py`. Accounts and regions come from active targets
(`account_id/region`, `provider_roles[*]`), the same derivation as `account_setup.account_checks`.

Per account and region, through `readonly_session`:

1. Cloud Control `list_resources` for the supported type list (below), plus `tag:get_resources` for tags. This is the default (`discovery_source = cloud-control`).
2. Resource Explorer `search(QueryString="*")` when `discovery_source` is `resource-explorer` or `auto` and `list_indexes` shows a local index in that region; Cloud Control otherwise.

Supported types (MVP): `AWS::EC2::Instance`, `AWS::EC2::SecurityGroup`, `AWS::EC2::VPC`, `AWS::EC2::Subnet`,
`AWS::EC2::Volume`, `AWS::S3::Bucket`, `AWS::SQS::Queue`, `AWS::SNS::Topic`, `AWS::Lambda::Function`,
`AWS::DynamoDB::Table`, `AWS::RDS::DBInstance`, `AWS::Logs::LogGroup`, `AWS::IAM::Role` (global, home region only).
Each has a Terraform type and an id rule in a table in `discovery.py` (for example `AWS::EC2::SecurityGroup` ->
`aws_security_group`, id `sg-...`; `AWS::S3::Bucket` -> `aws_s3_bucket`, id = bucket name).

### Matching and exclusions

A live resource is managed when its ARN or its identifier matches any `ManagedResource` row in the same account
(region-agnostic for global types). Excluded, never a finding:

- default VPC and its default security group, subnets, route tables, network ACLs and internet gateway;
- the five CDK bootstrap roles (`cdk-<qualifier>-{cfn-exec,deploy,file-publishing,image-publishing,lookup}-role-<account>-<region>`, or the `aws-cdk:bootstrap-role` tag; reason `cdk_bootstrap_role`). Cloud Control lists IAM roles, which Resource Explorer never did, so these would otherwise be high-severity findings in every CDK account;
- service-linked and AWS-reserved roles (`/aws-service-role/`, `AWSReservedSSO_`, `OrganizationAccountAccessRole`,
  `stacksets-exec-*`, `AWSCloudFormationStackSetExecutionRole`);
- names or role names starting with the Ballast role prefix, or tagged `ballast:managed`;
- resources tagged `aws:cloudformation:stack-id` (CloudFormation, SAM, CDK and StackSet resources);
- resources tagged `ballast:ignore`;
- `DiscoveryIgnore` matches (see below) and `settings.discovery_exclude_patterns` (fnmatch on ARN).

### Coverage rule

An account is scanned only when every active target that deploys into it has a `ManagedResource` snapshot from a
trusted scan no older than `settings.discovery_max_inventory_age_hours` (default 48), with `complete: true` and
`truncated: false`. Otherwise the run reports that account as `skipped: inventory incomplete` and lists the targets to
rescan. This prevents a missing or stale inventory from producing false "unmanaged" findings.

### Findings

`drift_kind = "unmanaged_resource"`, `address = "unmanaged:<cfn type>:<identifier>"`, `resource_type` = Terraform
type, `resource_id` = identifier, `aws_identity_key = account:region:identifier`, `severity`: `high` for security
groups, IAM roles and S3 buckets, otherwise `medium`. `changes_json` holds
`{"arn", "cfn_type", "tags", "name", "candidates": [ranked targets], "source": "resource-explorer|cloud-control"}`.
`repo`, `root_dir`, `workspace` and `target_id` are set from the top candidate when one scores, else empty.

Candidate ranking (score, highest first): same account and region as the target (required); tag `Project`,
`Environment`, `Stack` or a tag value equal to the repo or root name (+3); name prefix shared with a managed resource
of that target (+2); referenced by a managed resource of that target, such as a security group on a managed instance
(+2).

Change attribution (Feature 1) runs for the creating event (`Create*`, `Run*`, `Put*`) on the newest 25 new findings per
run.

Unmanaged findings are **not** part of repository decision batches (`RepositoryDecisions.submit` excludes them from the
"every open finding must be decided" rule and the summary counts). They have their own endpoint.

Resolution on the next discovery run: the resource now matches a managed row (`resolved`, audit `adopted`), or it no
longer exists (`resolved`, audit `resource_gone`).

### Ignore

Table `DiscoveryIgnore`: `id, account_id, region, arn, identifier, resource_type, reason, actor, created_at,
expires_at`. Ignoring resolves the finding with audit `unmanaged_ignored`; discovery skips the resource until expiry.

### API

- `POST /api/discovery/run` `{account_id?, region?}` starts a background run; returns `{run_id}`.
- `GET /api/discovery/runs`, `GET /api/discovery/runs/{run_id}`: status, per account/region counts, skipped accounts
  with reasons, errors.
- `POST /api/findings/{id}/unmanaged-decision` `{decision: "adopt"|"ignore", target_id?, address?, reason?,
  expires_at?, request_id}`.
- `GET /api/discovery/ignores`, `DELETE /api/discovery/ignores/{id}`.

Runs are stored in a `DiscoveryRun` table (`id, status, started_at, finished_at, summary_json, error`). One active run
at a time (409 otherwise).

## Feature 4: Adopt into IaC

Only Terraform and OpenTofu targets. Other engines return 409 with the same refusal pattern as Update IaC for
CloudFormation.

1. The engineer confirms the target and the Terraform address (default `<tf type>.<sanitized name or id>`; address must
   be a valid root-module resource address not already in the target's managed inventory).
2. The backend reads the live configuration through `readonly_session` (Cloud Control `get_resource`), drops keys that
   look secret (`password`, `secret`, `token`, `key_material`, `private_key`) and passes it to the patcher as a snapshot.
   The sandbox still gets no credentials or state.
3. The patch uses the existing Update IaC path with a dedicated approval:
   `allowed_imports = [{import_id, resource_type, address}]` and `task_kind = "adopt"`. `build_patch_prompt` gets an
   adopt branch: write one `resource` block and one `import { to = <address>, id = "<import_id>" }` block that match the
   snapshot, follow the repository's file layout, naming, variables and tagging, and write no secret values (use
   `lifecycle { ignore_changes = [...] }` for them).
4. Static check after the patch (`_validate_and_scan_patch_files`): exactly one added `import` block whose `to` and `id`
   equal the approval, exactly one added `resource` block at that address, no other added `resource`, `module` or `data`
   block. Failure stops the batch before a PR is opened.
5. Gate: `task_kind == "adopt"` in the approval record sets `exclusive_import=True` in `ballast_policy.gate.evaluate`.
   With it, the PR plan must contain exactly one change introduced by the PR, an import (`("import",)` or `no-op`
   with `importing`) at the approved address and type, optionally with an in-place update that only adds allow-listed
   attributes (see the implementation notes). Any other introduced change, including any other `import+update`, output
   changes, moves and collateral environments, is a fail (`ADOPT_EXCLUSIVE`).
6. After merge, the repository's own deploy workflow applies the import. The next scan's managed inventory contains the
   resource and the next discovery run resolves the finding.

## UI

- Findings list: kind badge (`Unmanaged`, `State ahead of code`), filter by kind, and a **Run discovery** action with
  the latest run summary.
- Finding detail: **Change source** card (category, principal, tool, time, event, reason) with a refresh action;
  **Unmanaged resource** panel with Adopt (target select, address) and Ignore (reason, expiry).
- Repository page: state history with `outside_pipeline` and `state_replaced` notices.

## Tests (no live AWS)

- Classifier table tests over captured event shapes for every category, including a pipeline role running Terraform
  (pipeline wins) and a human role running Terraform (local_iac).
- Attribution with a stubbed CloudTrail client: pagination, throttling retry, unavailable account.
- State observations: each classification, GitHub failure, notice on findings, no impact on decision batches.
- State ahead of code: finding created only for `delete_because_no_resource_config`, no Restore option, resolves.
- Runner managed inventory: sensitive attributes skipped, truncation, non-HCL engines omit it.
- Discovery: Resource Explorer and Cloud Control paths with stubbed clients, every exclusion, coverage rule skipping an
  account, candidate ranking, resolution, ignore with expiry, one active run.
- Adopt: prompt branch, static check accept and reject cases, gate `exclusive_import` accept and each reject case,
  engine refusal.
- Adopt cleanup: block removal accept and refuse cases (position, CRLF, comments, duplicates, missing resource block),
  idempotence, the discovery hook, and the gate rules `ADOPT_CLEANUP_NOOP` and `ADOPT_CLEANUP_EXCLUSIVE`.

## Delivery order

1. Feature 1, Feature 2 and the runner part of Feature 3 in parallel.
2. Discovery service, ignore and API.
3. Adopt and gate.
4. UI.
5. Full backend suite, frontend type check, lint and build.

## Implementation notes

Where the code differs from or goes beyond the sections above.

Feature 1:
- Attribution reaches the investigator prompt through `finding.change_attribution_json`. CloudTrail fields are reduced
  to one line, stripped of backticks and capped at 200 characters before they enter the prompt, because any principal
  can set its own user agent.
- `change_source_enabled` (default true) turns attribution off. The ARN is looked up only when the drift includes an
  `arn` attribute; otherwise the resource id alone.

Feature 2:
- A run counts as a possible state writer when its lifetime overlaps the window, including in-progress runs.
  Runs are fetched with a 24 hour look-behind; a listing truncated at 500 runs with no writer gives `unknown`.
- A serial that goes down in the same lineage is `outside_pipeline` with `serial_decreased: true`.
- Target-level audit events use `target:<target_id>` as their finding id.
- The notice follows the latest observation only, so the next `unchanged` scan clears it. History stays available.

Feature 3:
- CloudFormation, SAM and CDK targets need no inventory snapshot (the stack tag excludes their resources). Any other
  engine without one (Pulumi) makes discovery skip the account.
- `DiscoveryRun.active_key` (unique) enforces one active run across processes. A run still running after 2 hours is
  marked failed.
- A finding also resolves when its resource becomes excluded (`unmanaged_excluded`, `unmanaged_ignored`). Nothing
  resolves as `resource_gone` for a type whose listing failed or was truncated.
- Index lag. `settings.discovery_source` (`cloud-control` by default, `resource-explorer`, `auto`) chooses where live
  resources come from. `cloud-control` lists the supported types live (paged, retried on throttling; a failed
  type goes to `failed_types` and nothing is concluded about it) and reads tags from the Resource Groups Tagging API.
  `resource-explorer` and `auto` search the local index when the region has one and fall back to Cloud Control. The
  region row reports the source actually used. Resource Explorer indexes in the background, so every resource it lists
  that would become or stay a finding is first checked with one Cloud Control `get_resource` (at most 200 per region
  run; a note records the cap and the unverified findings stay as they are). `ResourceNotFoundException` or `NotFound`
  skips the resource, counts it as `excluded.not_found` and resolves its open finding as `resource_gone`. Any other
  error (throttling after the retries, access denied) creates nothing, resolves nothing and is listed in the region
  errors. Resources that Cloud Control listed are not checked again.
- Attribution retry. CloudTrail delivers `LookupEvents` results 5 to 15 minutes late, so the attribution computed
  when a finding appears often has status `none`. Each discovery run attributes again the open unmanaged findings
  younger than `settings.attribution_retry_hours` (24) whose stored status is `none` or `unavailable`, least recently
  attempted first, from the same 25-lookup budget as new findings (new findings go first). The result is stored every
  time; `change_attributed` is audited only once the status is `found`, and a `found` attribution is final.
  `POST /api/scans/sync` does the same for open drift findings with status `none`, at most 10 per call. Failures are
  logged and never stop a run or a sync.
- Unmanaged evidence is returned as `unmanaged` on findings; `changes` is always a list.

Feature 4 and state ahead of code:
- Gate rules `ADOPT_EXCLUSIVE`, `CODIFY_STATE_NOOP` and `CODIFY_STATE_EXCLUSIVE` block in update mode, unlike other
  update-mode checks that become review items.
- Adopt requires the target to cover the resource's account and region. `approved_addresses` is exactly the approved
  address. The static check also rejects added `output`, `moved` and `removed` blocks and any change to an existing
  block.
- Update IaC for state ahead of code (`task_kind = "codify_state"`) gets its own PR group and supports root-module
  addresses without an index on Terraform and OpenTofu. Module-nested or indexed addresses and Terragrunt return 409.
- A revised Adopt or codify PR skips the static check (the blocks already exist); the blocking gate rules still apply.
- Adopt tolerates the in-place update Terraform plans next to a real import (found in live testing: `force_destroy`,
  `tags` that the provider leaves empty after import when it has `default_tags`, and `tags_all.ManagedBy`). The approved
  address may plan `import`, `no-op`, `update` or `import+update` when every changed leaf path is additive: its top-level
  attribute is in `ADOPT_ADDITIVE_ATTRIBUTES` (`tags`, `tags_all`, `force_destroy`, `force_detach_policies`,
  `skip_destroy`, `apply_immediately`, `skip_final_snapshot`, `delete_automated_backups`,
  `user_data_replace_on_change`, `timeouts`), the `before` value is null or absent (per key for `tags` and `tags_all`)
  and the `after` value is non-null. Any other path, a changed or removed value, or any change on another address stays
  a fail. The rule fails closed when before/after are missing or empty, masked by redaction (`(sensitive)` anywhere in
  the change, which also covers an imported resource with a secret attribute such as `user_data`), unknown after apply,
  or when the update shows no visible difference. When the additions are accepted, `IMPORT_WITH_UPDATE` and
  `STALE_EVIDENCE` are not emitted for the approved address, and `ADOPT_ADDITIVE_ONLY` (`warn`) lists the paths the
  first apply writes in AWS, for example `tags_all.ManagedBy`.
- Adopt cleanup (`task_kind = "adopt_cleanup"`): when a discovery run resolves an unmanaged finding as `adopted` and the finding has an Adopt PR of ours (approval record with `task_kind = "adopt"`, whose approved address is in the target's managed inventory), `Orchestrator.cleanup_adopted_import` opens one PR that deletes exactly that `import` block. It is deterministic code, not the patcher. It reads the root module on the default branch through the GitHub client and requires the approved import (`to` and `id`) once and the resource block at the address once. A line-based parser then cuts the block out of its `.tf` or `.tofu` file, and only a plain `to`/`id` block qualifies. The PR uses the Update IaC publication path on `ballast/drift-fix-adopt-cleanup-<finding id>`. Its approval record carries `task_kind`, `removed_imports` and `approved_addresses`, and no `operation_*` keys, because the PR has no operation journal entry. The gate blocks unless the address plans as a no-op (`ADOPT_CLEANUP_NOOP`) and nothing else changes, apart from the no-op import of that address leaving the baseline plan (`ADOPT_CLEANUP_EXCLUSIVE`; collateral environments may change nothing). The outcome is audited on the finding as `adopt_cleanup_opened` (with `pr_number`), `adopt_cleanup_not_needed` (the default branch no longer declares the import) or `adopt_cleanup_skipped` (with the reason, for example a duplicate or oddly shaped block, a missing resource block, a default branch ahead of the last reviewed scan, or a GitHub error). Opened and not-needed are final, so a finding never gets a second cleanup. Discovery calls it after its regions are processed and never fails because of it; a skipped cleanup is not retried. The PR has no `Remediation` row and no Re-run policy gate action.

Not covered by live testing (see the live-test report):
- The Resource Explorer path and its existence check, the coverage rule, Ignore, the member account and non-Terraform engines ran against stub clients only.
- The UI screens were not opened in a browser, and Restore AWS was not completed through a signed-in session.
- No scheduled discovery; runs start from the UI or `POST /api/discovery/run`.
- The writer of a state object cannot be named (`LookupEvents` has no S3 data events).

Findings from the live test (18-19 December 2026):
- Platform destroy failed on `ec2:DetachNetworkInterface`. The action was granted, but only under a `Project` resource-tag condition on `arn:aws:ec2:<region>:<account>:*`, and AWS authorizes this call against an untyped resource, so the condition never matched. Terraform sends the request with an untyped `*/*` resource, which carries no tags, so neither a tag condition nor a typed ARN can match it. Template 2026-12-19.2 grants `DetachNetworkInterface` on this account and region without a tag condition. Detaching only unattaches an interface; `DeleteNetworkInterface` still requires the Project tag. Update the StackSet to this template before the next deploy.
- Adopt leaves the `import` block in the repository, which later fails every scan with "Cannot import non-existent remote object" once the state is emptied and the object is gone. Discovery now opens a cleanup PR that removes it when the finding resolves as adopted (see the Feature 4 implementation notes).
- A scan started during or just after an apply can fail once with "Terraform state changed during drift scan". That is the platform's consistency check. A rescan succeeds.
- Restore AWS runs its plan from an API-token session but stops at `plan_ready`. Only a signed-in engineer session writes the apply authorization, by design.
- Discovery lists live resources through Cloud Control by default, verifies anything Resource Explorer reports with `get_resource` before it becomes a finding, and attributes again the findings whose CloudTrail lookup came back empty (see the Feature 3 implementation notes). A deleted resource no longer raises a finding, and a new resource appears on the next run.

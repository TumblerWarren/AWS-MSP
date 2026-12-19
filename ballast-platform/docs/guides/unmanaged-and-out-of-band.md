# Unmanaged Resources and Out-of-Band Changes

Ballast's plan-based scans only see resources that your IaC already declares. This guide covers the features that close the other gaps: who made a change, state written outside the pipeline, and resources that exist in AWS but in no IaC. The full design is in [out-of-band-changes.md](../design/out-of-band-changes.md). The live test results are in [out-of-band-live-test.md](../validation/out-of-band-live-test.md).

None of these features adds a write role or any new IAM for agents. Ballast still changes nothing in AWS. All AWS reads use the existing read-only `member-investigator` role, and every change is a pull request that runs through the repository's own pipeline.

## 1. Change source: who made the change

Every drift finding and every unmanaged-resource finding can show a **Change source** card. Ballast reads the CloudTrail write events for the resource and classifies each one deterministically. The AI investigator is told the category and may not contradict it.

| Category | Meaning |
|---|---|
| `repo_pipeline` | An approved apply or plan role of the repository (or a Ballast session) |
| `ballast` | A Ballast session (role or session name with your `RolePrefix`) |
| `console` | Signed in through the AWS console |
| `local_iac` | Terraform, OpenTofu, Pulumi, CDK or CloudFormation client, run outside the pipeline |
| `sdk_cli` | AWS CLI, SDK or PowerShell |
| `aws_service` | An AWS service acting on its own |
| `unknown` | None of the above matched |

`out_of_band` is true for `console`, `local_iac`, `sdk_cli` and `unknown`.

- **Refresh:** use **Refresh** on the card, or `POST /api/findings/{id}/attribution`.
- **CloudTrail delay:** `LookupEvents` returns management events only, for 90 days, and can lag 5 to 15 minutes. A finding raised straight after a change may show "none" first. Discovery and **Sync GitHub** retry automatically for `attribution_retry_hours` (default 24), so you rarely need to refresh by hand.
- **Settings:** `BALLAST_CHANGE_SOURCE_ENABLED` (default `true`), `BALLAST_CHANGE_SOURCE_LOOKBACK_HOURS` (default 168), `BALLAST_ATTRIBUTION_RETRY_HOURS` (default 24).

## 2. State written outside the pipeline

Each trusted scan records the Terraform state **serial** and **lineage** for its target. Ballast compares them with the previous scan and with the repository's GitHub Actions runs.

| Classification | Meaning |
|---|---|
| `baseline` | First observation of this target |
| `unchanged` | Same lineage and serial |
| `pipeline` | The serial rose and a workflow run that can write state ran in that window |
| `outside_pipeline` | The serial rose (or fell) and no such run exists. Someone may have run Terraform from a workstation |
| `state_replaced` | The lineage changed |
| `unknown` | GitHub could not be queried |

`outside_pipeline` and `state_replaced` show as a **notice** on the repository page and on that target's findings, with a history at `GET /api/targets/{target_id}/state-history`. Notices are not findings and never block a decision batch. The notice follows the latest observation only: the next `unchanged` scan clears it, and the history stays.

A run counts as a possible state writer unless it is one of Ballast's read-only callers (`ballast-drift`, `ballast-verify`, `ballast-pr-check`). The GitHub token needs read access to Actions runs. Ballast cannot name who wrote a state file, because CloudTrail `LookupEvents` has no S3 data events.

### State ahead of code

A resource that is in state but not in code (typical after a local `terraform apply` from an unmerged branch) plans as a delete from the default branch. Ballast raises a **State ahead of code** finding for it. Only **Update IaC** and **Defer** are offered. **Restore AWS is never offered**, because it would delete a live resource.

Update IaC writes the missing resource block. The gate requires that address to plan as a no-op (`CODIFY_STATE_NOOP`) and that the PR introduces nothing else (`CODIFY_STATE_EXCLUSIVE`). It supports root-module addresses without an index on Terraform and OpenTofu. Module-nested or indexed addresses and Terragrunt return HTTP 409. The finding resolves on the next scan once the plan no longer shows the delete.

## 3. Unmanaged resources

An **unmanaged resource** is a live resource that no state file of any onboarded target claims.

### How discovery works

1. **Managed inventory.** Each Terraform and OpenTofu scan sends `meta.json.managed_inventory`: the `id` and `arn` of every managed-mode resource in state. Nothing else from state leaves the runner. Values listed as sensitive, longer than 512 characters, or beyond 20,000 entries are withheld and the inventory is marked incomplete. CloudFormation, SAM, CDK and Pulumi scans send none.
2. **Live inventory.** For each account and region of an active target, discovery lists the supported types (S3, EC2 instances, security groups, VPCs, subnets, volumes, SQS, SNS, Lambda, DynamoDB, RDS, log groups, IAM roles).
3. **Match and exclude.** A live resource is managed when its ARN or id is in that account's inventory. Excluded, never findings: default VPC resources, default security groups, EBS volumes attached to an instance, service-linked and reserved roles, CDK bootstrap roles, Ballast's own resources (`ballast-` names, `Project=ballast-platform`), the state bucket of an onboarded target, CloudFormation-owned resources, and anything tagged `ballast:ignore` or matched by an ignore or an exclude pattern.
4. **Coverage rule.** An account is scanned only when every target that deploys into it has a complete inventory from a trusted scan no older than `BALLAST_DISCOVERY_MAX_INVENTORY_AGE_HOURS` (default 48). Otherwise the run lists the account under `skipped_accounts` with the targets to rescan. Other engines without an inventory (Pulumi) block the account. CloudFormation, SAM and CDK targets need none, because their resources carry the CloudFormation stack tag.

### Where the live list comes from

`BALLAST_DISCOVERY_SOURCE` selects it:

| Value | Behaviour |
|---|---|
| `cloud-control` (default) | Lists live through the Cloud Control API plus the Tagging API. No index delay. Cloud Control has no additional charge. Also lists IAM roles |
| `auto` / `resource-explorer` | Uses the Resource Explorer index when the region has a local one, otherwise Cloud Control. Resource Explorer lags by minutes and can list a deleted resource for up to an hour, so each candidate is checked with one Cloud Control `GetResource` call before a finding is created (at most 200 per region run) |

### Running discovery and reading findings

- **Start:** **Run discovery** on the findings page, or `POST /api/discovery/run` (optional `account_id`, `region`). One run at a time. A run that stays `running` for over two hours is marked failed.
- **Result:** `GET /api/discovery/runs/{id}` returns per region: source used, resources listed, managed, excluded by reason, unmanaged, created, updated, resolved (`adopted`, `resource_gone`, `ignored`, `excluded`), errors and notes, plus `skipped_accounts` and `attribution_retries`.
- **A finding** shows the ARN, tags, who created it (Change source), and ranked candidate repo and root targets with the reasons (same account and region, a tag naming the target, a shared name prefix, a managed resource referencing it).
- **Resolution:** the next run resolves a finding when the resource becomes managed (`adopted`), is gone (`resource_gone`), becomes excluded, or is ignored.
- Unmanaged findings are not part of repository decision batches.

### Choosing what to do

**Adopt into IaC** (Terraform and OpenTofu only):

1. Choose the target and the Terraform address (default `<terraform type>.<sanitized name>`). The address must be a root-module address of the right type and not already managed by that target.
2. Ballast reads the live configuration through the read-only role (secret-looking keys dropped) and the coding agent writes one `resource` block and one `import` block.
3. Static checks refuse the patch unless it adds exactly one matching import, exactly one resource, and nothing else.
4. The gate (`ADOPT_EXCLUSIVE`) allows the PR only when the plan is that one import at that address, plus **additive-only** changes to a short allow-list of attributes (`tags`, `tags_all`, `force_destroy`, `force_detach_policies`, `skip_destroy`, `apply_immediately`, `skip_final_snapshot`, `delete_automated_backups`, `user_data_replace_on_change`, `timeouts`). A changed or removed existing value, any other attribute, a masked (sensitive) value or a missing before/after value fails closed. When the allow-listed additions exist, `ADOPT_ADDITIVE_ONLY` lists exactly what the first apply will add in AWS. For an S3 bucket that is typically `force_destroy` and the repository's provider default tags.
5. Merge the PR, let the repository's own deploy workflow apply it, then rescan. The next discovery run resolves the finding as `adopted`.
6. Discovery then opens one **cleanup PR** that removes only the leftover `import` block (`adopt_cleanup_opened` in the audit). It is deterministic code, not the AI. It fails closed with `adopt_cleanup_skipped` if the block is not found exactly once, and records `adopt_cleanup_not_needed` if it is already gone. The gate rules `ADOPT_CLEANUP_NOOP` and `ADOPT_CLEANUP_EXCLUSIVE` allow only that deletion. Merge it. Leaving the block is harmless until the resource is deleted, after which every scan of that root fails with `Cannot import non-existent remote object`.

**Ignore:** give a reason and an optional expiry. Discovery skips the resource until it expires, and the finding resolves as `unmanaged_ignored`. List and remove ignores under **Ignored resources**, or with `GET`/`DELETE /api/discovery/ignores`.

### Settings

| Setting | Default | Meaning |
|---|---|---|
| `BALLAST_DISCOVERY_SOURCE` | `cloud-control` | `cloud-control`, `resource-explorer` or `auto` |
| `BALLAST_DISCOVERY_MAX_INVENTORY_AGE_HOURS` | `48` | Oldest managed inventory that still counts |
| `BALLAST_DISCOVERY_EXCLUDE_PATTERNS` | none | JSON list of fnmatch patterns on a resource ARN |
| `BALLAST_ATTRIBUTION_RETRY_HOURS` | `24` | How long to keep retrying a "none" change source |
| `BALLAST_CHANGE_SOURCE_ENABLED` | `true` | Turn change-source lookups off |
| `BALLAST_CHANGE_SOURCE_LOOKBACK_HOURS` | `168` | CloudTrail window |

## 4. Permissions

No new IAM is needed for discovery or attribution. They use the existing `member-investigator` role (`ReadOnlyAccess` plus CloudTrail read, with the existing denies on secrets, KMS decrypt and S3 object reads). Cloud Control reads need the underlying services' read permissions, which `ReadOnlyAccess` already grants.

Template `2026-12-19.2` adds one grant for platform teardown only: `ec2:DetachNetworkInterface` on the hub account and region, with no tag condition. See [permissions.md](../permissions.md). Update the StackSet to that template before the next deploy.

## 5. Limits

- Terraform and OpenTofu only for Adopt and for the state-ahead-of-code Update IaC. Terragrunt, CloudFormation, SAM, CDK and Pulumi are refused with HTTP 409.
- Discovery needs a recent complete inventory from every target in an account. A new target gives no unmanaged findings until it has been scanned once.
- Live listing also returns IAM roles that no repo manages (for example a deploy role for a test repository). They appear as high-severity findings. Ignore them or add an exclude pattern.
- Restore AWS still needs a signed-in engineer session. The AI cannot authorize it.
- See [troubleshooting.md](troubleshooting.md#13-out-of-band-detection-and-discovery) for common errors.

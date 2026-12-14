# Live acceptance handoff: 13 December 2026

Completed checks 6, 7, and 8 on deployed platform commit `68e30378134d4953d6d49f85bed33ac569083a59`
(deploy run [49153324365](https://github.com/TumblerWarren/AWS-MSP/actions/runs/49153324365)).
Check 10 remains blocked due to lack of organization-admin / member-account deployment access.
Note: hub SSO profile in `C:\Users\sdsan\.msp-agent\credentials` expired at the final AWS readback after
`terraform-deploy.yml` run `49157591198` had already reverted `/msp/microservices/msp-ms-orders-prod` back to `30`.

## Results

- **Check 6 (Restore AWS): Pass.**
  - Monorepo `stacks/orders` billing queue (`fnd_01fdac4edc`, `VisibilityTimeout` 240 -> 90): run
    [49149188712](https://github.com/TumblerWarren/msp-iac-microservices-monorepo/actions/runs/49149188712) succeeded;
    rescan `scan-2a555ecd` (`49149665904`) clean of open drift (only deferred `fnd_955d9f4c13`).
  - Monorepo `stacks/payments` log group (`fnd_b3de041dc0`, retention 90 -> 30): run
    [49149192091](https://github.com/TumblerWarren/msp-iac-microservices-monorepo/actions/runs/49149192091) succeeded;
    rescan `scan-f45c51da` (`49149672061`) clean (0 findings).
  - Compute `envs/prod` log group (`fnd_573626c1c8`, retention 90 -> 14): run
    [49154100325](https://github.com/TumblerWarren/msp-iac-compute-security/actions/runs/49154100325) passed Plan, Apply,
    and Verify; rescan `scan-ac58509b` (`49154582580`) clean (0 findings).
- **Check 7 (Update IaC): Pass.**
  - Edge: [PR 4](https://github.com/TumblerWarren/msp-iac-edge-platform/pull/4) merged (`fb11a345`), clean rescans
    [49145459282](https://github.com/TumblerWarren/msp-iac-edge-platform/actions/runs/49145459282) and 49145462192.
  - Monorepo (`pr_group=root`, batch `b1ce05bc55f64a3dbe795cee8a7abf8e`):
    - `stacks/orders` (`fnd_b4c27c4b84`): [PR 8](https://github.com/TumblerWarren/msp-iac-microservices-monorepo/pull/8),
      gate [49156588305](https://github.com/TumblerWarren/msp-iac-microservices-monorepo/actions/runs/49156588305) passed,
      merged `d176e37a`, rescan `scan-3774d0fb` (`49157367428`) clean of open drift.
    - `stacks/payments` (`fnd_6df1633e5e`): [PR 9](https://github.com/TumblerWarren/msp-iac-microservices-monorepo/pull/9),
      gate [49156600894](https://github.com/TumblerWarren/msp-iac-microservices-monorepo/actions/runs/49156600894) passed,
      merged `6f91ec5e`, rescan `scan-c525eab1` (`49157374099`) clean (0 findings).
  - Compute (`fnd_5f3f3f363a`): [PR 9](https://github.com/TumblerWarren/msp-iac-compute-security/pull/9),
    gate [49156942185](https://github.com/TumblerWarren/msp-iac-compute-security/actions/runs/49156942185) passed,
    merged `ee6ff05c`, rescan `scan-30b2bbde` (`49157370977`) clean (0 findings).
  - Previous compute HTTP 500 confirmed in CloudWatch `/ecs/msp-platform` (`3dc0fb51ce73489da18f0397a398ab7b`) as
    concurrent sandbox contention (`A Terraform coding sandbox is already running`); serial execution resolved it.
    Monorepo hit Bedrock `429 Too many requests` on `in.moonshotai.kimi-k3.1`; switching patcher preference via
    `/api/config/models` to `minimax.minimax-m2.5` completed all three PRs cleanly.
- **Check 8 (Defer): Pass.**
  - Orders log finding `fnd_955d9f4c13` remained `deferred` across scans, restores (`49149188712`, `49149192091`),
    and Update IaC PRs (`#8`, `#9`), and blocked nothing.
- **Check 10 (Multi-account): Blocked.**
  - No org-admin or member-account (`334741109785`) deployment session supplied.

| Check | Result | Evidence |
|---|---|---|
| 4 Onboarding | Pass | All five targets verified. Compute 49139434262; edge prod 49139434177; edge staging 49140084087; orders 49139434272; payments 49139434907. |
| 5 No false drift | Pass | Zero findings: compute 49141131953; edge prod 49141126239; edge staging 49141129080; orders 49141123308; payments 49141134882. Workflow commit `84871c32d9ee766c33f0b0d144840971fb11dbe8`. |
| 6 Restore AWS | Pass | Monorepo orders `49149188712` (rescan `49149665904`), payments `49149192091` (rescan `49149672061`), compute `49154100325` (rescan `49154582580`). |
| 7 Update IaC | Pass | Edge PR 4 (`fb11a345`, rescans `49145459282`/49145462192); Monorepo PR 8 (`d176e37a`, `49157367428`) & PR 9 (`6f91ec5e`, `49157374099`) via `pr_group=root`; Compute PR 9 (`ee6ff05c`, `49157370977`). |
| 8 Defer | Pass | Orders log finding `fnd_955d9f4c13` stayed `deferred` and did not block restores or PR batches. |
| 9 Investigation | Pass | Orders `fnd_955d9f4c13`, investigation `inv_238a22a60a`, trace `trc_31126eef10`. CloudTrail AssumeRole event `33d344a8-f667-4e85-bcf6-9ce44b6ee161`, 17:36:31 UTC, confirms successful use of `arn:aws:iam::135443845882:role/msp-member-investigator` by the ECS task. |
| 10 Multi-account | Blocked | Hub PowerUser session cannot assume any of the three member roles in 334741109785. StackSet not found in this account in ap-south-1/us-east-1; this account is not a delegated StackSets administrator. |

## Fixes and configuration

| Change | Cause | Commit/evidence |
|---|---|---|
| Pass AWS CLI JSON via private 0600 temp file | `file:///dev/stdin` caused `ParamValidation` in `assume-role-with-web-identity` during restore apply revalidation plan | `e838ec751aa1afad8f5873aeb073ec42b4a5b23e`; `packages/msp_adapters/msp_adapters/runner_credentials.py` |
| Scope targeted restore verification & allow unrelated output resolution | Unrelated `data.aws_ami` replacement in `compute-security` caused `output.instance_id` to fail full-root verify and clear `clean` on rescan | `e37fb661bd6e642b9ed0140e1058e7e43ef3d6c5`; `scripts/central_runner.py`, `packages/msp_adapters/msp_adapters/hcl_base.py`, `backend/app/services/orchestrator.py` |
| Allow targeted verify plans with `complete=false` | `terraform plan -target=...` sets `complete=false` even when `unresolved == []` | `68e30378134d4953d6d49f85bed33ac569083a59`; `scripts/central_runner.py`, `packages/msp_adapters/msp_adapters/hcl_base.py` |

| Change | Cause | Commit/evidence |
|---|---|---|
| Retain variable files for extensionless saved plans | CI inference recognized only `.tfplan`/`.plan`, while the real repos use `tfplan`; discovery produced duplicate candidates. | `fd88439791c405c9834c4b1b4a49cbf31606ff99`; `packages/msp_adapters/msp_adapters/ci_inference.py` |
| Fetch full candidate history in drift and restore | Shallow checkout could not prove ancestry after the required installer PR merge. | `84871c32d9ee766c33f0b0d144840971fb11dbe8`; `.github/workflows/msp-drift.yml`, `msp-restore.yml` |
| Persist repository deferrals and omit them from later required decisions | Repository batches wrote a remediation/audit but left the finding open. | `faede9f`; `backend/app/services/repository_decisions.py` |
| Recognize reusable caller job names | GitHub names jobs `msp / ...`; status parsing expected bare names. | `ae79709`; `backend/app/services/orchestrator.py` |
| Refresh stale branch evidence before patching; recover restore-only batches | Installer merges advanced HEAD; patch preparation raised HTTP 500. Restore-only recovery assumed an `updates` key. | Local follow-up commit containing this report; `repository_decisions.py` and regression tests. Not deployed. |
| Update deployment GitHub secret | Deployed PAT differed from supplied PAT and returned HTTP 403 for Actions variables. | Updated `MSP_GITHUB_PAT`; deploy 49138699139 succeeded. No secret values logged. |
| Bind the existing repository apply role | Restore binding needs the pipeline's own role. | All bindings use `msp-ci-terraform`; each repo now has `AWS_CI_APPLY_ROLE_ARN` pointing to that existing role. No IAM policy changed. |

Last deployed master: `68e30378134d4953d6d49f85bed33ac569083a59`; successful deployment
[49153324365](https://github.com/TumblerWarren/AWS-MSP/actions/runs/49153324365).

Backend: **1303 passed, 2 skipped** on the final code (`68e30378134d4953d6d49f85bed33ac569083a59`), including
supply-chain action pin checks (`tests/test_supply_chain_pins.py`) and all 8 workflow YAML parses.
Frontend code was unchanged since its passing checks.
Existing changes in `output/`, `tmp/` and `tools/` were neither staged nor committed.

Latest installer PRs, all merged: [compute 8](https://github.com/TumblerWarren/msp-iac-compute-security/pull/8),
[edge 8](https://github.com/TumblerWarren/msp-iac-edge-platform/pull/8),
[monorepo 7](https://github.com/TumblerWarren/msp-iac-microservices-monorepo/pull/7).

## Remaining state and notes

1. All injected drift matches IaC across all three repositories:
   - `compute-security`: `prod.tfvars` `log_retention_days = 90` (PR #9 `ee6ff05c`), matching AWS `/msp/msp-sec-app/prod/app` (`90`).
     (Note: `data.aws_ami.al2023` with `most_recent = true` plans EC2 replacement on full-root plans, not injected drift.)
   - `edge-platform`: `prod.tfvars` `log_retention_days = 90` (PR #4 `fb11a345`), matching AWS `/msp/msp-edge/prod/ingest` (`90`); staging clean (`7`).
   - `microservices-monorepo`: `stacks/payments/prod.tfvars` `log_retention_days = 90` (PR #9 `6f91ec5e`),
     `stacks/orders/main.tf` billing queue `visibility_timeout_seconds = 240` (PR #8 `d176e37a`), and
     `stacks/orders` log group `/msp/microservices/msp-ms-orders-prod` reverted to `retention_in_days = 30` via
     `terraform-deploy.yml` apply run [49157591198](https://github.com/TumblerWarren/msp-iac-microservices-monorepo/actions/runs/49157591198).
2. For check 10, provide organization-admin visibility to verify/deploy the member StackSet and a member-account
   deployment session/role for a real root in `334741109785`. Account access remains insufficient to complete it.

Finding IDs:
- Check 6: orders queue `fnd_01fdac4edc`, payments log `fnd_b3de041dc0`, compute log `fnd_573626c1c8` (all `resolved`).
- Check 7: edge `fnd_948e352bb9`, orders queue `fnd_b4c27c4b84`, payments log `fnd_6df1633e5e`, compute log `fnd_5f3f3f363a` (all `resolved`).
- Check 8: orders log `fnd_955d9f4c13` (`deferred`).

Private helper scripts and request/response receipts are under `C:\Users\sdsan\.msp-agent`.

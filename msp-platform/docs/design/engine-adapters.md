# Engine adapters: implemented behavior

The protocol and registry live in `packages/msp_adapters/msp_adapters/base.py` and `registry.py`; execution is in `scripts/central_runner.py`. This reference replaces the earlier proposal with current code behavior.

| Engine | Behavior and limits |
|---|---|
| Terraform / OpenTofu | Read-only drift/verify, Update IaC and saved-plan restore. Provider role bindings require Terraform 1.10+ or OpenTofu 1.11+. Child-module providers must move to the root for binding. |
| Terragrunt | Static checks and hardened HCL rendering. Dependencies must resolve to approved `dependency_state_keys`. Dependency outputs with a separate state-reader role are unsupported (`terragrunt.py`). Restore refuses mock outputs. Unsafe hooks/commands and unresolved inputs fail checks. |
| CloudFormation / SAM / CDK | Drift and whole-stack restore via reviewed drift-aware change sets. Select all drifted resources; incomplete or unsupported evidence fails closed. Update IaC is rejected by backend `orchestrator.decide_update_terraform` until stack-bound approvals are supported, even though the adapter advertises preview capability. SAM/CDK prepare templates for the CloudFormation path. |
| Pulumi | S3 backend only, read-only drift and guarded PR previews. Restore defaults off; `MSP_ENABLE_PULUMI_RESTORE=true` enables tag-only updates on existing EC2 instances/security groups. General restore and Pulumi Cloud are unsupported (`pulumi.py`, `_pulumi_changes.py`). |

## Execution and trust

Installed SHA-pinned callers run the reusable `msp-*` workflows in the IaC repository. Agents never receive credentials or state. Preparation uses hardened containers; trusted runners obtain scoped credentials for AWS operations. Restore fetches the immutable engineer authorization and checks revision, target, drift and state identity before applying the saved gated artifact with the repo's apply role. Deletes and replacements are blocked.

PR gates compare head and base and plan all affected registered consumers. Risky allowed changes appear for merge review. Source edits remain guidance until trusted CI validates their effects. See [effective inputs](terraform-effective-inputs.md), [restore](../restore-apply.md) and [PR gate](../pr-policy-gate.md).

Platform deploy creates the hub plan role in `infra/ci_plan_role.tf`, trusting the MSP repo and registered repo map in both subject forms. Member-plan/state-reader provide cross-account read access; investigation uses member-investigator. MSP owns no customer write identity.

The engineer chooses every repository item's direction and reviews Update IaC PRs before merging. Updates share one PR unless approved root grouping splits independent deploy units; shared-file patches combine groups. Restores run per workspace. See [MVP](../MVP.md) for setup and [pins](../supply-chain-pins.md). Offline adapter tests do not establish live engine/account pipeline behavior.

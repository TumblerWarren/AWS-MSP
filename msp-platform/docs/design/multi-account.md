# Multi-account read-only access

MSP never changes AWS directly and owns no customer write role. It reads repository code, investigates with read-only AWS access, prepares code changes and dispatches GitHub Actions in the IaC repository. Every AWS change uses the repository pipeline's own role inside GitHub Actions. The five hard blocks and two human checkpoints are unchanged.

| Role | Account | Access |
|---|---|---|
| `<prefix>member-investigator` | Every resource and state account, including the hub | ReadOnlyAccess and CloudTrail read; explicit denies on secrets, parameters, KMS decrypt and S3 object reads. Trusts only the hub backend role. |
| `<prefix>member-plan` | Every member account | ReadOnlyAccess; trusts the hub read-only plan role. |
| `<prefix>state-reader` | State accounts only | Exact state buckets, KMS decrypt via S3 and lock-table reads; trusts read-only plan roles. |
| Repository pipeline apply role | Repository's deployment account | Existing repository-owned identity, entered by the engineer for Restore AWS. MSP never creates or assumes it. |

Deploy `bootstrap/org` once per organization or use its per-account setup links. State accounts require explicit bucket names. `readonly-role.json` is the investigator-only subset for manual installation. No template creates write roles.

Discovery can derive read-only plan and state-reader ARNs; engineers can override them. Apply ARNs are never derived. A missing apply role makes Restore AWS unavailable with: “Set the apply role your repository's pipeline uses to enable Restore AWS”. Update IaC and Defer remain available.

`state_account_id`, `state_region` and `state_role_arn` describe read-only state access. Restore apply uses the repository apply session for backend access, so that pipeline role must already have its normal state permissions. There is no state-writer binding or writer role hop.

`provider_roles` binds read-only plan roles and engineer-entered repository apply roles for individual provider configurations. Terraform >= 1.10 or OpenTofu >= 1.11 uses ephemeral provider role inputs to keep saved-plan bytes identical. Providers matching the runner session use that session directly. The binding hash of existing single-account targets is unchanged.

Findings carry their resource account. Investigation always uses that account's member-investigator, including the hub account. Offline demo findings without a real account ID receive no AWS tools. Plans, drift, PR checks and verification remain read-only across all accounts.

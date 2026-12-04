# msp-sandbox-infra

Terraform-managed sandbox monitored by msp-platform. Active workflows live in the repository's [`.github/workflows/`](../.github/workflows/), rather than in this folder.

## Stacks and setup

| Stack | Terraform root | State key |
|---|---|---|
| networking | `msp-sandbox-infra/stacks/networking` | `split-sandbox/networking/terraform.tfstate` |
| ec2 | `msp-sandbox-infra/stacks/ec2` | `split-sandbox/ec2/terraform.tfstate` |
| database | `msp-sandbox-infra/stacks/database` | `split-sandbox/database/terraform.tfstate` |
| legacy | `msp-sandbox-infra/infra` | See that root's backend configuration |

Networking provisions the VPC, subnets and security groups. EC2 and database look up networking by name. The legacy root contains the combined sandbox.

1. In `bootstrap/`, run `terraform init` and `terraform apply -var="github_repo=<owner>/<repo>"` with your bootstrap AWS credentials.
2. Set repository secret `AWS_CI_ROLE_ARN` from `ci_role_arn`, variable `TF_STATE_BUCKET` from `state_bucket_name`, and `AWS_REGION` for your deployment (workflow fallback: `ap-south-1`). Injection also supports `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` and optional `AWS_SESSION_TOKEN` secrets; these take precedence over OIDC in that workflow.
3. Configure the `sandbox` GitHub Environment with a required reviewer for restore approval.
4. Run **Deploy Sandbox Infrastructure** for `networking`, then `ec2` and/or `database`. Register those roots in the platform's `MSP_TERRAFORM_ROOTS`.

## Inject Sandbox Test Drift

Run [Inject Sandbox Test Drift](../.github/workflows/test-drift.yml) from GitHub Actions. It initializes the selected root using `TF_STATE_BUCKET` and locates the deployed resource through Terraform outputs/state. It changes AWS directly without changing Terraform configuration or applying a Terraform plan.

| Stack | Scenario | AWS change |
|---|---|---|
| networking / legacy | `tag` | Set app security group `Tier` to `msp-drift-test-<run-id>-<attempt>` |
| networking / legacy | `configuration` | Change the single IPv4 TCP/443 ingress rule description to that test value; preserve port and CIDR |
| ec2 | `tag` | Set instance `Owner` to that test value |
| ec2 | `configuration` | Enable instance termination protection |
| ec2 | `instance-resize` | Stop the instance, change `t3.micro` to `t3.small`, restart and wait for status checks |
| database | `tag` | Set RDS `Service` to that test value |

All other combinations are rejected, including database `configuration`. Resize requires a running, on-demand, EBS-backed instance whose live and recorded type are both `t3.micro`. It interrupts the instance and increases its running cost. On failure, the workflow attempts recovery to the original type when the instance is stopping or stopped; inspect AWS and the run logs if recovery fails. A successful resize remains `t3.small` until reconciled.

After injection:

1. Run **Drift Check** with the matching `root_dir`, or **Run Drift Scan** in the platform to dispatch configured roots.
2. Wait for completion, then **Sync GitHub** and investigate the finding.
3. Review **Restore AWS** to return to Terraform, or **Update Terraform** to adopt approved live values through a PR and trusted CI validation.
4. Refresh restore status / verify with a fresh scan. Restore termination protection before destroying EC2. Destroy EC2 and database before networking.

### Local injection CLI

The separate [simulate_drift.py](../msp-platform/scripts/simulate_drift.py) offers SSH ingress, EC2 tags and RDS backup retention changes. These differ from the workflow scenarios above. Run from the repository root using AWS credentials authorized for the target sandbox:

```powershell
uv --directory msp-platform/backend run python ../scripts/simulate_drift.py --region ap-south-1 ec2-tag --instance-id i-0123456789abcdef0 --key Owner --value payments-oncall
uv --directory msp-platform/backend run python ../scripts/simulate_drift.py --region ap-south-1 rds-retention --db-id <db-identifier> --days 7
uv --directory msp-platform/backend run python ../scripts/simulate_drift.py --region ap-south-1 sg-open-ssh --sg-id sg-0123456789abcdef0
```

Place `--region` before the scenario. `sg-open-ssh` opens TCP/22 to `0.0.0.0/0`; use only on the intended sandbox. RDS retention uses `ApplyImmediately=True`. The CLI defaults to Mumbai and does not automatically scan or undo changes.

## Detection and reconciliation workflows

- **Drift Check** creates a full saved Terraform plan with `-detailed-exitcode`, redacts evidence using the vendored policy package, and publishes reports for platform ingestion.
- **Restore AWS from Terraform** validates the reviewed workspace and drift, gates the saved plan, requires environment approval, applies it and independently verifies the result.
- **PR Terraform Plan & Policy Gate** validates exact same-repository PR revisions and changed roots. Adoption compares baseline and candidate plans against approved fields; it is not simply a zero-change-plan check.
- **Destroy Sandbox Infrastructure** tears down the selected stack; networking includes an ENI safety check.

See the [platform documentation](../msp-platform/README.md) for report storage, mixed decisions, coordinated patch operations and deployment order.

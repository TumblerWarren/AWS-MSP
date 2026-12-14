# Terraform and OpenTofu operations

The central runner trusts merged target configuration as the target's own CI does. Plan, drift and verify use the target's read-only IAM role. Set the worker repository's Actions variable `BALLAST_SCOPED_SESSIONS=1` to opt in to the service-derived STS policies. The IAM role remains the upper bound. Scoped policies have a 2,048-character STS limit.

## Configuration and dependency evidence

Ballast copies the root and its referenced checkout-local modules, including configuration, variable files and supporting assets. Git and engine caches stay outside the projection. Paths and symlinks that escape the checkout are rejected. JSON and override configuration, custom providers or provider settings, provisioners, external data sources, dynamic file reads and floating module sources are reported as compatibility and runner notices. Review these features against the repository's CI setup. Module installation runs without target AWS credentials.

Commit `.terraform.lock.hcl` to share provider versions and checksums with the repository's CI. If no lockfile is committed, **Verify access** generates a managed lockfile without target AWS credentials and stores the contents, exact versions and SHA-256 on the binding. Subsequent runs use the committed file when present or a compatible managed pin, validate managed pin integrity and install existing locks read-only. Missing locks, stale pins and repository lockfile validation issues are warnings. A stale managed pin is omitted so Terraform can resolve current dependencies; a new lock created by initialization is recorded in the dependency digest. Use **Re-pin providers** to save an updated managed pin. The agent token cannot re-pin. A restore also binds the dependency digest and any secret version digest.

## Target configuration

- `provider_variables` supplies explicit root variable values. `allowed_regions`, `allowed_assume_roles`, `allowed_assume_role_accounts` and `remote_state_keys` describe the permissions used when scoped sessions are enabled. Use exact IAM roles and remote state object keys.
- `secret_vars` uses exact SSM or Secrets Manager references. Declare the root input sensitive and ephemeral without a default. Use Terraform 1.10+ or OpenTofu 1.11+. The runner fetches secrets into memory and supplies them through ephemeral inputs. Set `BALLAST_APPROVED_SECRET_PREFIXES` for the approved namespaces.
- `encryption_kms_key_arn` or `encryption_passphrase_secret_ref` binds the OpenTofu encryption setup. Follow the state and plan encryption hints on the compatibility report. Set `BALLAST_OPENTOFU_IMAGE` to the digest-pinned image for the bound engine version.
- `BALLAST_APPROVED_MODULE_SOURCES` controls which host or organization receives the worker's configured registry and Git fetch tokens. Store credentials in `BALLAST_MODULE_REGISTRY_TOKENS` and `BALLAST_MODULE_GIT_TOKENS`. The source and namespace checks in the compatibility report are advisory. Git redirects and file transport are disabled for fetches.

Raw plans, Terraform state and runner credentials stay in trusted runner processes and artifacts. Findings and PR reports use redacted evidence.

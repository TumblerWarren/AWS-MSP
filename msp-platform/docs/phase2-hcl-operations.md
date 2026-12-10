# Terraform / OpenTofu Phase 2 operations

The central workflows enable `MSP_SCOPED_SESSIONS=1`. Keep this enabled for Phase 2: preparation runs before AWS authentication, then the runner obtains OIDC sessions with policies derived from config and state. The runner needs AWS CLI, Docker and GitHub OIDC permission. Existing IAM role permissions remain the upper bound. Oversized policies fail with the measured size and the STS 2048-character limit; no broad managed-policy fallback is used.

## Target binding

These optional fields work at the top level or inside `engine_config`. Conflicting duplicate values fail validation.

- `allowed_regions`: additional literal AWS regions; the target region is always included.
- `allowed_assume_roles`: exact IAM role ARNs. Each account must equal `account_id` or appear in `allowed_assume_role_accounts`.
- `allowed_assume_role_accounts`: additional explicit account IDs.
- `provider_variables`: literal region / role values for root provider variable references. Explicit CLI variables override tfvars. Web identity, profiles, endpoints and skip flags remain blocked.
- `remote_state_keys`: exact objects, preferably `[{"bucket":"network-state","key":"network.tfstate"}]`. Only literal S3 remote-state configurations using the default workspace are supported. Read permission includes these objects and denies all other S3 object reads.
- `secret_vars`: `[{"name":"token","source":"ssm","ref":"/app/token"}]` or a `secretsmanager` entry with the full secret ARN including its six-character suffix. Account and region must match the target. Declare each input `sensitive = true`, `ephemeral = true`, with no default. Variable files cannot override these names. Terraform >= 1.10 or OpenTofu >= 1.11 is required. Engine restrictions on ephemeral values apply; values cannot be persisted in managed-resource attributes.
- `encryption_kms_key_arn`: exact target-account/region key for OpenTofu aws_kms encryption. Only aes_gcm methods are accepted.
- `encryption_passphrase_secret_ref`: SSM path/ARN or full Secrets Manager ARN for an empty OpenTofu pbkdf2 key provider. The runner supplies TF_ENCRYPTION only in memory. Passphrases require at least 16 characters.

Provider assume-role sessions receive an injected ephemeral session policy. Root assume-role configurations require the same ephemeral-capable engine versions as secret inputs. Downloaded modules may not declare provider blocks.

## Operator configuration

Configure these variables in the backend environment for compatibility checks and GitHub Actions variables for execution:

- `MSP_APPROVED_MODULE_SOURCES`: comma-separated or JSON list of literal host/organization scopes, e.g. `github.com/acme,private.example/acme`. Optional repository patterns may follow a literal host and organization. Git sources require `git::https://host/org/repo.git?ref=<40-hex-commit>`; SSH, embedded credentials, branches and tags are blocked. Private registry modules require exact versions.
- `MSP_APPROVED_MODULE_NAMESPACES`: optional existing restriction on public registry namespaces. Public registry ranges are resolved during credential-free initialization.
- `MSP_APPROVED_SECRET_PREFIXES`: comma-separated or JSON prefixes, e.g. `ssm:/app/,secretsmanager:app/`. Full ARNs are also accepted. Prefix matching observes path boundaries; wildcard-all and bare-root prefixes are forbidden.
- `MSP_OPENTOFU_IMAGE`: `ghcr.io/opentofu/opentofu:<engine_version>-minimal@sha256:<64-hex-digest>`. Select and verify the digest operationally; no floating OpenTofu image is accepted.

Store fetch credentials only as Actions secrets `MSP_MODULE_REGISTRY_TOKENS` (JSON host-to-token mapping) and `MSP_MODULE_GIT_TOKENS` (JSON host/org-to-token mapping). Only approved scopes receive credentials. They are passed as environment values only to credential-free init, never to AWS-bearing containers. Git redirects and file transport are disabled.

Commit `.terraform.lock.hcl` with provider versions and checksums. Version ranges, assume-role and secret inputs require a lockfile; prepared execution verifies hashes and rejects lockfile changes. Dependency evidence records the image, lockfile hash, exact resolved module versions/sources and module content hashes. Restore approval binds the dependency digest and secret version digest; changes require a new review.

Literal file/filebase64/templatefile and supported hash-function reads must use `${path.module}/relative/path` or `${path.root}/relative/path`. Projection rejects dynamic reads, traversal, symlinks, generated plan/state paths, and nested template file reads. Referenced checkout files must be tracked regular non-executable files, preserving the existing executable-file restriction.

Secret values go only to runner/container environment variables. Ephemeral inputs prevent plan/state persistence. Credential-bearing failures omit engine diagnostics; Docker logging is disabled. Raw plans and state remain runner-only and existing artifact/redaction rules still apply.

Compatibility checks validate static bindings, file paths, dependency constraints, encryption, engine image configuration and policy size. Downloaded AST validation, registry resolution, secret retrieval and state-derived policy checks additionally run in the central runner. No AWS or registry access is performed by compatibility checks.

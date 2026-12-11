# Terraform Update IaC edit plans

The patch path prepares a source-only edit plan before invoking the sandbox agent.
The plan is persisted as `Remediation.edit_plan_json` and included in the PR body.
It contains no resolved input values. The existing approved adoption evidence supplies
the requested destination separately.

Each plan row has:

- `address`: full Terraform address, including resource and module instance keys.
- `path`: attribute path segments; a dotted tag key remains one segment.
- `resolution`: `literal`, `computed_or_unresolvable`, or `unresolved`.
- `strategy`: `edit_input`, `caller_override`, `module_input`, `instance_override`,
  `nested_blocks`, `consumer_override`, or `unresolved`, with a human-readable `reason`.
- `trace`: ordered resource/local/variable/caller/input source locations.
- `edits`: the source locations the agent should change. Their file union is the
  enforced file allow-list; source ranges guide the agent, rather than permitting
  arbitrary files in the same directories.
- `shared_effects`: reference locations, other module callers, default consumers,
  and sibling-instance cautions discovered from source.

A source location records `file`, `label`, `kind`, line/column and exclusive end
line/column, plus zero-based character `start_offset`/exclusive `end_offset` in
UTF-8-decoded text (without a BOM). CRLF character positions are preserved. JSON
tfvars use an RFC 6901 `json_pointer` and null HCL coordinates/offsets.

The resolver follows direct traversals through variables, locals and local module
arguments, including literal maps/tuples and instance-keyed lookup/indexing. Root
variable precedence is defaults, automatic variable files in Terraform order, then
the bound variable files in argument order. Runtime/provider and secret overrides,
missing/hidden inputs, arbitrary expressions and remote modules are never guessed.
Computed expressions are left for the trusted CI plan. Shared inputs favor a
consumer-specific override; local module literals favor a new scoped input with
the old behavior as its default. Indexed declarations keep the old expression as
fallback for unselected instances. Nested block matching uses baseline evidence
to identify changed configured elements and retains siblings.

The sandbox receives tracked, sanitized repository source, bound/automatic safe
variable files and local module source. State, plans, credentials, private paths,
symlinks, gitlinks and `.terraform` are excluded. Sensitive or ephemeral variable
defaults and their bound input files are withheld. Export accepts only changes to
existing edit-plan files, and checks paths, regular-file modes, limits and the
unchanged trusted baseline before applying the diff. Unknown or hidden inputs
must not fall back to a variable default. Offline effective-value checks reject
known wrong results; they do not replace Terraform's evaluation or PR review.

## Runner and gate integration

The backend changes do not modify runner/policy behavior. The coordinated runner
change must remove `cmd_pr_gate`'s `pr_meta["private_edits"]` requirement whose
message is "Use a caller-level change inside the reviewed root." A local module
edit can be valid even when its blast radius is shared. Include all affected
bindings in the head/base planning matrix and report their changes for PR review.

Path validation must accept bound `.tfvars`/`.tfvars.json` and the resolved local
module closure, retaining repository containment, regular-file checks and the
diff-only security ban. Existing `validate_changed_paths` already accepts those
extensions; do not replace the exact backend file allow-list with whole-directory
authorization. Projections must carry the same automatic/bound variable files in
the same order and the recursive local module source for both baseline and head.
Affected-binding discovery must account for variable files as well as shared
module edits. Adoption outcome checks must compare effective planned values at
full instance addresses and segmented paths; other-resource/environment effects
are review information under the December 11 trust decision. Plan failure and
head/base binding checks still apply. The edit-plan JSON is source guidance,
never trusted proof of the candidate's runtime effects.

## Offline verification

`tests/test_terraform_inputs.py` covers literal/default/tfvars precedence, shared
locals, existing and new module inputs, nested modules and callers, keyed/count
instances, ingress/EBS elements, dotted tags, JSON pointers, CRLF and secret-safe
snapshot/export boundaries. Set `MSP_TEST_TERRAFORM` to a Terraform executable to
also run its built-in-provider integration. It applies only `terraform_data` in a
temporary local workspace and verifies that the subsequent candidate plan changes
exactly the selected keyed instance, counted instance and module caller, with
every sibling a no-op. It uses no AWS, Bedrock or GitHub calls. Sandbox tests fake
the agent and verify retry of incorrect tfvars and default-only patches.

# Read-only organization setup

MSP never changes AWS directly and owns no write role in customer accounts. Restore AWS dispatches the repository workflow using the repository pipeline's own apply role.

Deploy this Terraform StackSet module from the management account or a delegated administrator. Set `hub_account_id`, `organization_id`, `ou_ids`, `region` and the role prefix. The template always creates member-investigator and member-plan; state accounts additionally receive state-reader. Set `state_account_ids` and exact `state_bucket_names` for those accounts. Wildcard bucket names are refused. `call_as` supports delegated administration.

Member-investigator trusts only the hub backend role and grants ReadOnlyAccess plus CloudTrail read with explicit denies on secrets, parameters, KMS decrypt and S3 object reads. Member-plan trusts the hub read-only plan role. State-reader grants S3/KMS/lock-table reads scoped to this account and explicit buckets. No apply or state-writer roles are created.

For manual per-account installation, use roles.json. For investigation alone use readonly-role.json, the synchronized investigator-only subset. The backend's account setup link publishes a private versioned template with a one-hour presigned URL. Deploy to the hub account too: it uses the same member-investigator identity as other accounts.

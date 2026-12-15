variable "aws_region" {
  type    = string
  default = "ap-south-1"
}

variable "deploy_ecs_service" {
  type        = bool
  default     = false
  description = "Set true once the ballast-platform container image has been pushed to the ECR repository."
}

variable "container_image_tag" {
  type    = string
  default = "latest"
}

variable "sandbox_image_digest" {
  type    = string
  default = ""
}

variable "worker_tls_version" {
  type        = string
  default     = ""
  description = "Matching Secrets Manager version ID for the managed worker TLS bundles."
}

variable "worker_subnet_cidr" {
  type        = string
  default     = ""
  description = "Optional unused CIDR inside the platform VPC for the private worker subnet."
}

variable "worker_instance_type" {
  type    = string
  default = "t3.small"
}

variable "bedrock_region" {
  type        = string
  default     = ""
  description = "Optional Bedrock source region override for Strands investigations."
}

variable "strands_model_id" {
  type    = string
  default = "apac.amazon.nova-pro-v1:0"
}

variable "patcher_model_id" {
  type    = string
  default = "in.moonshotai.kimi-k3.1"
}

variable "patcher_bedrock_region" {
  type        = string
  default     = ""
  description = "Optional Bedrock source region override for the Terraform patcher."
}

variable "patcher_docker_host" {
  type        = string
  default     = ""
  description = "Private TLS Docker endpoint for the coding sandbox, such as tcp://sandbox.internal:2376."

  validation {
    condition     = var.patcher_docker_host == "" || can(regex("^tcp://[^/@[:space:]]+:[0-9]+$", var.patcher_docker_host))
    error_message = "Use a tcp://host:port TLS endpoint for the sandbox worker."
  }
}

variable "patcher_docker_tls_secret_arn" {
  type        = string
  default     = ""
  description = "Secrets Manager ARN containing ca.pem, cert.pem, and key.pem for the Docker client."
}

variable "patcher_sandbox_image" {
  type        = string
  default     = "ballast-terraform-sandbox:1.10.5"
  description = "Sandbox image already installed on the dedicated Docker worker."
}

variable "github_repo" {
  type        = string
  default     = ""
  description = "Target IaC GitHub repo in 'owner/repo' format."
}

variable "terraform_repositories" {
  type        = map(string)
  default     = {}
  description = "Additional application-registered repositories mapped to deployment branches. OIDC trust is admin-owned in StackSet PlanRoleRepositories."
}

variable "terraform_roots" {
  type        = list(string)
  default     = []
  description = "Optional legacy Terraform stack folders inside github_repo; onboard external repos dynamically via the UI."
}

variable "github_token" {
  type        = string
  default     = ""
  sensitive   = true
  description = "GitHub token with repo + workflow permissions for dispatching workflows and opening PRs."
}

variable "api_token" {
  type        = string
  default     = ""
  sensitive   = true
  description = "Optional static bearer token enforced on mutating/credential/invocation backend endpoints (BALLAST_API_TOKEN)."
}

variable "allowed_ui_cidrs" {
  type        = list(string)
  default     = []
  description = "Ingress CIDRs permitted to reach the Ballast platform UI/API on port 8080 (must be non-empty and exclude 0.0.0.0/0 when deploy_ecs_service=true)."
}

variable "approval_writer_principal_arns" {
  type        = list(string)
  default     = []
  description = "Additional IAM role ARNs allowed to write approvals/* and restore-authorizations/* in the drift report bucket, for example the role of a backend that runs outside ECS. The platform task role is always allowed. Every other principal is denied by the bucket policy."

  validation {
    condition     = alltrue([for arn in var.approval_writer_principal_arns : can(regex("^arn:aws[a-z-]*:iam::[0-9]{12}:role/", arn))])
    error_message = "Each approval writer must be an IAM role ARN. A session ARN or a user ARN does not match aws:PrincipalArn for assumed roles."
  }
}

variable "member_investigator_enabled" {
  description = "Let the backend assume <role_prefix>member-investigator in member accounts (deployed by bootstrap/org) to investigate findings there."
  type        = bool
  default     = true
}

variable "role_prefix" {
  description = "Prefix of the Ballast roles in member accounts (BALLAST_ROLE_PREFIX)."
  type        = string
  default     = "ballast-"
}

variable "organization_id" {
  description = "AWS Organization ID. When set, member investigator roles can be assumed only inside it."
  type        = string
  default     = ""
}

variable "workflows_ref" {
  type        = string
  default     = ""
  description = "Published 40-character Ballast reusable workflow commit SHA. Required for repo mode."
  validation {
    condition     = var.workflows_ref == "" || can(regex("^[0-9a-f]{40}$", var.workflows_ref))
    error_message = "workflows_ref must be a full commit SHA."
  }
}

variable "central_runner_repo" {
  type        = string
  default     = ""
  description = "owner/repo of the Ballast repository that holds the reusable ballast-*.yml workflows (BALLAST_CENTRAL_RUNNER_REPO)."
}

variable "agent_token" {
  description = "Separate preparation-only agent credential (BALLAST_AGENT_TOKEN)."
  type        = string
  sensitive   = true
  default     = ""
}

variable "approved_secret_prefixes" {
  description = "Comma-separated approved ssm:/ or secretsmanager: prefixes for OpenTofu passphrase refs (BALLAST_APPROVED_SECRET_PREFIXES)."
  type        = string
  default     = ""
}

variable "platform_permissions_boundary_arn" {
  type        = string
  description = "Hub StackSet-managed ballast-platform-boundary ARN. Required for every platform role."
  validation {
    condition     = can(regex("^arn:aws[a-z-]*:iam::[0-9]{12}:policy/ballast-platform-boundary$", var.platform_permissions_boundary_arn))
    error_message = "Use the ballast-platform-boundary ARN from the hub StackSet."
  }
}

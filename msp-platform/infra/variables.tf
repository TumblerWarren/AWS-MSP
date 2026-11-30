variable "aws_region" {
  type    = string
  default = "ap-south-1"
}

variable "state_bucket_arn" {
  type        = string
  description = "ARN of the Terraform state bucket to explicitly DENY the AI investigator from reading."
}

variable "trusted_principal_arns" {
  type        = list(string)
  default     = []
  description = "IAM principal ARNs allowed to assume the investigator role in addition to the ECS task role."
}

variable "deploy_ecs_service" {
  type        = bool
  default     = false
  description = "Set true once the msp-platform container image has been pushed to the ECR repository."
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
  default = "t3.medium"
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
  default     = "msp-terraform-sandbox:1.10.5"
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
  description = "Additional registered Terraform GitHub repositories mapped to their deployment branches."
}

variable "terraform_roots" {
  type = list(string)
  default = [
    "msp-sandbox-infra/stacks/networking",
    "msp-sandbox-infra/stacks/ec2",
    "msp-sandbox-infra/stacks/database",
  ]
  description = "Terraform stack folders inside github_repo scanned by Drift Check and Sync GitHub."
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
  description = "Optional static bearer token enforced on mutating/credential/invocation backend endpoints (MSP_API_TOKEN)."
}

variable "allowed_ui_cidrs" {
  type        = list(string)
  default     = []
  description = "Ingress CIDRs permitted to reach the MSP platform UI/API on port 8080 (must be non-empty and exclude 0.0.0.0/0 when deploy_ecs_service=true)."
}

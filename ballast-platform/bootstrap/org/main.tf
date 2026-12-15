terraform {
  required_version = ">= 1.10.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "= 5.100.0"
    }
  }
}
provider "aws" { region = var.region }
variable "region" {
  type    = string
  default = "ap-south-1"
}
variable "hub_account_id" { type = string }
variable "organization_id" { type = string }
variable "target_ids" {
  description = "Organization root or OU IDs. Target the root to cover every current and future member account."
  type        = set(string)
}
variable "role_prefix" {
  type    = string
  default = "ballast-"
}
variable "hub_backend_role_name" {
  type    = string
  default = "ballast-platform-task-role"
}
variable "state_kms_key_arns" {
  type    = list(string)
  default = []
}
variable "state_bucket_prefix" {
  type    = string
  default = ""
  validation {
    condition     = length(var.state_bucket_prefix) <= 40 && can(regex("^[a-z0-9.-]*$", var.state_bucket_prefix))
    error_message = "State bucket prefix must be at most 40 lowercase letters, digits, dots or hyphens."
  }
}
variable "call_as" {
  type    = string
  default = "SELF"
  validation {
    condition     = contains(["SELF", "DELEGATED_ADMIN"], var.call_as)
    error_message = "Use SELF or DELEGATED_ADMIN."
  }
}
resource "aws_cloudformation_stack_set" "roles" {
  name             = "ballast-organization-roles"
  permission_model = "SERVICE_MANAGED"
  call_as          = var.call_as
  capabilities     = ["CAPABILITY_NAMED_IAM"]
  template_body    = jsonencode(jsondecode(file("${path.module}/roles.json")))
  parameters = {
    PlatformRepository        = var.platform_repository
    PlatformBranch            = var.platform_branch
    PlanRoleRepositories      = join(",", var.plan_role_repositories)
    Region                    = var.region
    CreateGitHubOidcProvider  = var.create_github_oidc_provider
    CreatePlatformStateBucket = var.create_platform_state_bucket
    PlatformStateBucketName   = var.platform_state_bucket_name
    HubAccountId              = var.hub_account_id
    OrganizationId            = var.organization_id
    RolePrefix                = var.role_prefix
    HubBackendRoleName        = var.hub_backend_role_name
    StateKmsKeyArns           = join(",", var.state_kms_key_arns)
    StateBucketPrefix         = var.state_bucket_prefix
  }
  auto_deployment {
    enabled                          = true
    retain_stacks_on_account_removal = false
  }
}
resource "aws_cloudformation_stack_set_instance" "members" {
  stack_set_name = aws_cloudformation_stack_set.roles.name
  region         = var.region
  call_as        = var.call_as
  retain_stack   = false
  deployment_targets { organizational_unit_ids = var.target_ids }
}
variable "platform_repository" {
  type    = string
  default = "TumblerWarren/AWS-MSP"
}
variable "platform_branch" {
  type    = string
  default = "master"
}
variable "plan_role_repositories" {
  type        = list(string)
  default     = []
  description = "GitHub owner/repo OIDC allow-list for the hub plan role; wildcards allowed, empty trusts nobody."
}
variable "create_github_oidc_provider" {
  type    = string
  default = "true"
}
variable "create_platform_state_bucket" {
  type    = string
  default = "true"
}
variable "platform_state_bucket_name" {
  type    = string
  default = ""
}

terraform {
  required_version = ">= 1.10.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.80"
    }
  }
}

provider "aws" {
  region = var.region
}

variable "region" {
  type    = string
  default = "ap-south-1"
}
variable "hub_account_id" {
  type = string
}
variable "organization_id" {
  type = string
}
variable "ou_ids" {
  type = set(string)
}
variable "state_account_ids" {
  type    = set(string)
  default = []
}
variable "role_prefix" {
  type    = string
  default = "msp-"
}
variable "read_only_only" {
  description = "Deploy only <role_prefix>member-investigator (the read-only role the MSP backend assumes) to every account. Use it when each IaC repository's own pipeline roles do the plans and applies. When true, state_account_ids and state_bucket_names are not needed."
  type        = bool
  default     = false
}
variable "state_bucket_names" {
  description = "Exact state bucket names in the state accounts. Required when state_account_ids is set."
  type        = list(string)
  default     = []
  validation {
    condition     = !contains(var.state_bucket_names, "*") && alltrue([for name in var.state_bucket_names : name != ""])
    error_message = "List exact state bucket names. '*' would let the state roles read and write every bucket in the account."
  }
}
variable "lock_table_names" {
  type    = list(string)
  default = ["msp-*"]
}
variable "permissions_boundary_arn" {
  type    = string
  default = ""
}
variable "call_as" {
  type    = string
  default = "SELF"
  validation {
    condition     = contains(["SELF", "DELEGATED_ADMIN"], var.call_as)
    error_message = "Use SELF in management or DELEGATED_ADMIN in a registered delegated administrator."
  }
}

resource "aws_cloudformation_stack_set" "roles" {
  name             = "msp-organization-roles"
  permission_model = "SERVICE_MANAGED"
  call_as          = var.call_as
  capabilities     = ["CAPABILITY_NAMED_IAM"]
  template_body    = file("${path.module}/roles.json")
  parameters = {
    HubAccountId           = var.hub_account_id
    OrganizationId         = var.organization_id
    RolePrefix             = var.role_prefix
    RoleSet                = var.read_only_only ? "readonly" : "all"
    IsStateAccount         = "false"
    StateBucketNames       = join(",", var.state_bucket_names)
    LockTableNames         = join(",", var.lock_table_names)
    PermissionsBoundaryArn = var.permissions_boundary_arn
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
  deployment_targets {
    organizational_unit_ids = var.ou_ids
    accounts                = !var.read_only_only && length(var.state_account_ids) > 0 ? var.state_account_ids : null
    account_filter_type     = !var.read_only_only && length(var.state_account_ids) > 0 ? "DIFFERENCE" : "NONE"
  }
}

resource "aws_cloudformation_stack_set_instance" "state" {
  count          = !var.read_only_only && length(var.state_account_ids) > 0 ? 1 : 0
  stack_set_name = aws_cloudformation_stack_set.roles.name
  region         = var.region
  call_as        = var.call_as
  retain_stack   = false
  parameter_overrides = {
    IsStateAccount = "true"
  }
  deployment_targets {
    organizational_unit_ids = var.ou_ids
    accounts                = var.state_account_ids
    account_filter_type     = "INTERSECTION"
  }
  depends_on = [aws_cloudformation_stack_set_instance.members]
  lifecycle {
    precondition {
      condition     = length(var.state_bucket_names) > 0
      error_message = "Set state_bucket_names to the exact state bucket names in the state accounts."
    }
  }
}

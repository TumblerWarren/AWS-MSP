import type { OnboardingTarget } from "../../types";

export const engineLabels = {
  terraform: "Terraform", opentofu: "OpenTofu", cloudformation: "AWS CloudFormation",
  sam: "AWS SAM", cdk: "AWS CDK", terragrunt: "Terragrunt", pulumi: "Pulumi",
} as const;

export function engineLabel(target: OnboardingTarget) {
  return engineLabels[target.engine ?? "terraform"];
}

export function isHclTarget(target: OnboardingTarget) {
  return !target.engine || target.engine === "terraform" || target.engine === "opentofu";
}

export const editableStatuses = ["approved", "verified", "verification_failed"];

export function pinnedProviders(target: OnboardingTarget) {
  const providers = target.managed_lockfile?.providers;
  return providers ? Object.keys(providers).sort().map(name => `${name} ${providers[name]}`).join(", ") : "";
}

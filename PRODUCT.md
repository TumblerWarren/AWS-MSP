# MSP product context

<!-- impeccable:product-schema 1 -->

## Platform

web

## Product purpose

The existing React application reviews Terraform drift in AWS. Its documented workflows investigate drift, restore AWS to reviewed Terraform intent, or update Terraform through a pull request. Preserve the account, region, repository, Terraform root, workspace and revision context throughout decisions.

## Users

Repository-supported working assumption: infrastructure and platform engineers operating AWS and Terraform. Specific organizational roles and accessibility requirements have not been confirmed.

## Capabilities and constraints

Existing navigation: Drift Inbox, Activity and model traces, Remediation history, Repository onboarding. Additional surfaces: sign-in, finding details, investigation, workspace restore review, Terraform change review, deployment-target approval, AWS and GitHub credentials, AI model settings. Backend authorization, approval gates, verification and audit semantics are outside this design task.

## Brand commitments

The user explicitly requested proper web research and mockups in the current AWS console style, including typography and color specifications. They confirmed coverage of all existing pages and subsequently approved applying that proposal to the actual React frontend. The adopted frontend system is documented in msp-platform/frontend/DESIGN.md. Deployment is separate from the authorized source implementation.

## Evidence on hand

Existing source in msp-platform/frontend/src and product documentation in msp-platform/README.md. Demo fixtures supply resource and change scenarios. Mockup records are illustrative, not live account telemetry.

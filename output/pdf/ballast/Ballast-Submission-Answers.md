# Ballast - submission answers

Prepared 12 December 2026. Bracketed fields require submitter input. Personal survey answers are suggestions.

## 1. Upload a File

Use Ballast-Submission-Package.zip for the supporting documentation upload. Source code remains in the private repository.

## 2. AWS Partner Company Name

Tata Consultancy Services

## 3. AWS SPMS ID

Leave blank if unknown; otherwise enter the company SPMS ID.

## 4. Partner Headquarter Country

India

## 5. AWS Account ID

[REQUIRED: 12-digit project AWS account ID]

## 6. Submitter type

Individual

## 7. Country of residence

India, if accurate for the submitter.

## 8. Start date (MM-DD-YY)

11-25-26

## 9. Track

Track 2

## 10. New or existing project

I created a New Project

## 11. Existing project explanation

Not applicable. The project was started on November 25, 2026.

## 12. AWS AI services

Amazon Bedrock, Strands Agents, and Amazon Nova models. AgentCore-compatible endpoints are implemented; add Amazon Bedrock AgentCore only if the managed service was actually deployed and used.

## 13. Working demo URL

[REQUIRED: reachable hosted application or test-build URL]

## 14. Main technology requirement

Ballast uses Amazon Bedrock at runtime for infrastructure drift investigation, repository onboarding guidance and Terraform code generation. The Strands investigation agent uses BedrockModel with supported Amazon Nova models and read-only AWS API/CloudTrail MCP tools to produce structured explanations. The onboarding service calls Bedrock Converse, and the coding agent uses the Bedrock Chat Completions endpoint with AWS SigV4 authentication to propose Terraform edits in an isolated sandbox. Engineers review decisions and generated GitHub PRs. Deterministic policy checks govern scope, and customer AWS changes execute through repository-owned GitHub Actions workflows.

## 15. Private code repository

https://github.com/TumblerWarren/AWS-MSP
Verify private visibility and grant judging access to testing@devpost.com and aws-msp@amazon.com.

## 16. Testing instructions

Use Ballast-Judge-Testing-Guide.pdf. Add the actual hosted URL and privately supplied judge credentials. The local UI demo is launched with msp-platform\scripts\demo\run-local-demo.ps1 and does not make live Bedrock, GitHub PR or restore calls.

## 17. Architecture Diagram

Upload Ballast-Architecture.pdf or Ballast-Architecture.png.

## 18. HLD Doc

Upload Ballast-High-Level-Design.pdf.

## 19. Likelihood of reuse

Suggested: Very likely. Select only if this reflects your experience.

## 20. Challenges

Key implementation challenges included configuring model and regional inference settings, integrating read-only AWS evidence through MCP tools, and translating AI recommendations into controlled infrastructure proposals. The project addresses these through structured investigation output, isolated code generation, evidence-bound engineer decisions, deterministic policy checks and repository-owned execution workflows. Retry handling and conflicting remediation operations required persistent coordination and recovery logic.

## 21. Requested features

We would value clearer model and inference-profile availability discovery across regions, more consistent tool-calling behavior across Bedrock models, unified tracing across model requests and MCP tools, and better local replay tools and IAM diagnostics for agent workflows.

## 22. Skills and knowledge gained

Suggested: Significantly. Select only if accurate.

## 23. Age of majority

Submitter must personally confirm eligibility before checking the declaration.

## 24. Conflict of interest

Submitter must personally confirm the declaration under Section 3 of the official rules.
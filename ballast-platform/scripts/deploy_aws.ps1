# One-time AWS OIDC + State Bucket Bootstrap (uses local Terraform or Docker hashicorp/terraform:1.10.5).
# After this runs once, ALL platform infrastructure deployments happen through GitHub Actions:
#   - .github/workflows/deploy-platform-infra.yml
#   - .github/workflows/destroy-platform-infra.yml
# And the application runs locally in Docker via:
#   docker compose -f ballast-platform/docker-compose.yml up --build

param(
    [string]$GitHubRepo = "TumblerWarren/AWS-MSP",
    [string]$Region = "ap-south-1",
    [string]$IacRepositoryPattern = "msp-iac-*"
)

$ErrorActionPreference = "Stop"
$WorkspaceRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$BootstrapDir = Join-Path $WorkspaceRoot "ballast-platform\bootstrap"

function Invoke-Terraform {
    param([string]$WorkDir, [string[]]$TfArgs)
    if (Get-Command terraform -ErrorAction SilentlyContinue) {
        Push-Location $WorkDir
        try {
            & terraform @TfArgs
            if ($LASTEXITCODE -ne 0) { throw "terraform exited with code $LASTEXITCODE" }
        } finally {
            Pop-Location
        }
    } else {
        docker run --rm `
            -v "${WorkDir}:/workspace" `
            -w /workspace `
            -e AWS_ACCESS_KEY_ID `
            -e AWS_SECRET_ACCESS_KEY `
            -e AWS_SESSION_TOKEN `
            -e AWS_REGION=$Region `
            hashicorp/terraform:1.10.5 @TfArgs
        if ($LASTEXITCODE -ne 0) { throw "docker terraform exited with code $LASTEXITCODE" }
    }
}

Write-Host "1. Verifying AWS credentials..." -ForegroundColor Cyan
$Caller = aws sts get-caller-identity --output json | ConvertFrom-Json
if (-not $Caller.Account) {
    throw "No valid AWS credentials found. Set AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY, and optionally AWS_SESSION_TOKEN."
}
Write-Host "   Authenticated as $($Caller.Arn) in account $($Caller.Account)" -ForegroundColor Green

$TfApplyArgs = @("apply", "-auto-approve", "-var=aws_region=$Region")

Write-Host "2. Bootstrapping S3 state bucket + GitHub Actions OIDC provider..." -ForegroundColor Cyan
Invoke-Terraform -WorkDir $BootstrapDir -TfArgs @("init", "-input=false")
Invoke-Terraform -WorkDir $BootstrapDir -TfArgs $TfApplyArgs

$StateBucket = (Invoke-Terraform -WorkDir $BootstrapDir -TfArgs @("output", "-raw", "state_bucket_name") | Select-Object -Last 1).Trim()
# New installs use the same CloudFormation role template as the migration workflow.
aws cloudformation deploy --template-file (Join-Path $BootstrapDir "ci-role.json") `
    --stack-name ballast-ci-role --region $Region --capabilities CAPABILITY_NAMED_IAM `
    --no-fail-on-empty-changeset --parameter-overrides "StateBucketName=$StateBucket" `
    "PlatformRepository=$GitHubRepo" "IacRepositoryPattern=$IacRepositoryPattern" "Region=$Region"
if ($LASTEXITCODE -ne 0) { throw "CI role CloudFormation deployment failed" }
$CiRoleArn = "arn:aws:iam::$($Caller.Account):role/ballast-ci-terraform"
$CiPlanRoleArn = "arn:aws:iam::$($Caller.Account):role/ballast-ci-plan-readonly"

Write-Host ""
Write-Host "Bootstrap complete! Configure these on GitHub repository ($GitHubRepo):" -ForegroundColor Green
Write-Host "  Repository Secret   AWS_CI_ROLE_ARN       = $CiRoleArn"
Write-Host "  Repository Variable AWS_CI_PLAN_ROLE_ARN  = $CiPlanRoleArn (created by deploy-platform-infra)"
Write-Host "  Repository Variable TF_STATE_BUCKET       = $StateBucket"
Write-Host "  Repository Variable AWS_REGION            = $Region"
Write-Host ""
Write-Host "Then trigger the GitHub Actions workflow:" -ForegroundColor Cyan
Write-Host "  .github/workflows/deploy-platform-infra.yml ('Deploy Platform AWS Infrastructure')"
Write-Host "  - Set host_on_aws_fargate=false for IAM/ECR/S3/DynamoDB only, or true to deploy ECS Fargate + coding worker."
Write-Host ""
Write-Host "Or run the application locally in Docker:" -ForegroundColor Cyan
Write-Host "  cd ballast-platform"
Write-Host "  docker compose up --build"

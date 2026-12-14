# Safe teardown script for the Ballast platform AWS infrastructure.
# NOTE: When ECS Fargate, the protected DynamoDB operations table, or the drift-reports S3 bucket
# are deployed, running `.github/workflows/destroy-platform-infra.yml` is recommended because it
# stops ECS writers, disables DynamoDB deletion protection, and empties the drift-reports bucket
# before invoking `terraform destroy`.
param(
    [Parameter(Mandatory = $true)]
    [string]$StateBucket,
    [string]$Region = "ap-south-1",
    [switch]$DeployEcsService
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$InfraDir = Join-Path $Root "ballast-platform\infra"

Write-Host "Destroying Ballast platform infra in $InfraDir..." -ForegroundColor Yellow
Push-Location $InfraDir
try {
    $Account = (aws sts get-caller-identity --query Account --output text).Trim()
    $env:TF_VAR_platform_permissions_boundary_arn = "arn:aws:iam::${Account}:policy/ballast-platform-boundary"
    terraform init -input=false `
        -backend-config="bucket=$StateBucket" `
        -backend-config="region=$Region"
    terraform destroy -auto-approve `
        -var="aws_region=$Region" `
        -var="deploy_ecs_service=$($DeployEcsService.IsPresent.ToString().ToLowerInvariant())"
} finally {
    Pop-Location
}

# Safe teardown script for the MSP platform AWS infrastructure.
# NOTE: When ECS Fargate, the protected DynamoDB operations table, or the drift-reports S3 bucket
# are deployed, running `.github/workflows/destroy-platform-infra.yml` is recommended because it
# stops ECS writers, disables DynamoDB deletion protection, and empties the drift-reports bucket
# before invoking `terraform destroy`.
param(
    [Parameter(Mandatory = $true)]
    [string]$StateBucket,
    [string]$Region = "ap-south-1",
    [switch]$DeployEcsService,
    [switch]$IncludeBootstrap
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$InfraDir = Join-Path $Root "msp-platform\infra"
$BootstrapDir = Join-Path $Root "msp-platform\bootstrap"

Write-Host "Destroying MSP platform infra in $InfraDir..." -ForegroundColor Yellow
Push-Location $InfraDir
try {
    terraform init -input=false `
        -backend-config="bucket=$StateBucket" `
        -backend-config="region=$Region"
    terraform destroy -auto-approve `
        -var="aws_region=$Region" `
        -var="state_bucket_arn=arn:aws:s3:::$StateBucket" `
        -var="deploy_ecs_service=$($DeployEcsService.IsPresent.ToString().ToLowerInvariant())"
} finally {
    Pop-Location
}

if ($IncludeBootstrap) {
    Write-Host "Destroying bootstrap resources in $BootstrapDir..." -ForegroundColor Red
    Push-Location $BootstrapDir
    try {
        terraform init -input=false
        terraform destroy -var="aws_region=$Region"
    } finally {
        Pop-Location
    }
}

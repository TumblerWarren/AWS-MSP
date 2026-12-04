output "investigator_role_arn" {
  value = aws_iam_role.investigator_readonly.arn
}

output "platform_task_role_arn" {
  value = aws_iam_role.platform_task.arn
}

output "ecr_repository_url" {
  value = aws_ecr_repository.platform.repository_url
}

output "sandbox_ecr_repository_url" {
  value = aws_ecr_repository.sandbox.repository_url
}

output "managed_worker" {
  value = local.managed_worker ? {
    private_ip    = aws_network_interface.worker[0].private_ip
    server_secret = aws_secretsmanager_secret.worker["server"].arn
    client_secret = aws_secretsmanager_secret.worker["client"].arn
  } : null
}

output "ecs_cluster_name" {
  value = aws_ecs_cluster.main.name
}

output "drift_report_bucket" {
  value = aws_s3_bucket.drift_reports.bucket
}

output "operation_table" {
  value = aws_dynamodb_table.operations.name
}

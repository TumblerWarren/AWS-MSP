locals {
  managed_worker = var.deploy_ecs_service && var.patcher_docker_host == ""
  worker_count   = local.managed_worker ? 1 : 0
  worker_host    = local.managed_worker ? "tcp://${aws_network_interface.worker[0].private_ip}:2376" : var.patcher_docker_host
  worker_client  = local.managed_worker ? aws_secretsmanager_secret.worker["client"].arn : var.patcher_docker_tls_secret_arn
  worker_image   = local.managed_worker ? "${aws_ecr_repository.sandbox.repository_url}@${var.sandbox_image_digest}" : var.patcher_sandbox_image
}

resource "aws_ecr_repository" "sandbox" {
  name                 = "ballast-terraform-sandbox"
  image_tag_mutability = "IMMUTABLE"
  force_delete         = true
}

resource "aws_subnet" "worker" {
  count                   = local.worker_count
  vpc_id                  = data.aws_vpc.default[0].id
  cidr_block              = var.worker_subnet_cidr != "" ? var.worker_subnet_cidr : cidrsubnet(data.aws_vpc.default[0].cidr_block, 8, 250)
  map_public_ip_on_launch = false
  tags                    = { Name = "ballast-coding-worker" }
}

resource "aws_route_table" "worker" {
  count  = local.worker_count
  vpc_id = data.aws_vpc.default[0].id
}

resource "aws_route_table_association" "worker" {
  count          = local.worker_count
  subnet_id      = aws_subnet.worker[0].id
  route_table_id = aws_route_table.worker[0].id
}

resource "aws_security_group" "worker" {
  count       = local.worker_count
  name        = "ballast-coding-worker"
  description = "Docker TLS from the Ballast ECS service"
  vpc_id      = data.aws_vpc.default[0].id

  ingress {
    from_port       = 2376
    to_port         = 2376
    protocol        = "tcp"
    security_groups = [aws_security_group.platform_service[0].id]
  }

  egress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_security_group" "worker_endpoints" {
  count       = local.worker_count
  name        = "ballast-coding-worker-endpoints"
  description = "HTTPS from the coding worker to AWS service endpoints"
  vpc_id      = data.aws_vpc.default[0].id

  ingress {
    from_port       = 443
    to_port         = 443
    protocol        = "tcp"
    security_groups = [aws_security_group.worker[0].id]
  }
}

resource "aws_vpc_endpoint" "worker" {
  for_each            = local.managed_worker ? toset(["ecr.api", "ecr.dkr", "secretsmanager"]) : toset([])
  vpc_id              = data.aws_vpc.default[0].id
  service_name        = "com.amazonaws.${var.aws_region}.${each.key}"
  vpc_endpoint_type   = "Interface"
  private_dns_enabled = false
  subnet_ids          = [aws_subnet.worker[0].id]
  security_group_ids  = [aws_security_group.worker_endpoints[0].id]
}

resource "aws_vpc_endpoint" "worker_s3" {
  count             = local.worker_count
  vpc_id            = data.aws_vpc.default[0].id
  service_name      = "com.amazonaws.${var.aws_region}.s3"
  vpc_endpoint_type = "Gateway"
  route_table_ids   = [aws_route_table.worker[0].id]
}

data "aws_network_interface" "registry_endpoint" {
  count = local.worker_count
  id    = one(aws_vpc_endpoint.worker["ecr.dkr"].network_interface_ids)
}

resource "aws_network_interface" "worker" {
  count           = local.worker_count
  subnet_id       = aws_subnet.worker[0].id
  security_groups = [aws_security_group.worker[0].id]
  description     = "Stable private IP for Ballast coding worker TLS"
}

resource "aws_secretsmanager_secret" "worker" {
  for_each                = local.managed_worker ? toset(["client", "server"]) : toset([])
  name_prefix             = "ballast-platform/coding-worker/${each.key}-"
  recovery_window_in_days = 0
}

resource "aws_iam_role" "worker" {
  permissions_boundary = var.platform_permissions_boundary_arn
  count                = local.worker_count
  name                 = "ballast-platform-coding-worker"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow", Action = "sts:AssumeRole", Principal = { Service = "ec2.amazonaws.com" }
    }]
  })
}

resource "aws_iam_instance_profile" "worker" {
  count = local.worker_count
  name  = "ballast-platform-coding-worker"
  role  = aws_iam_role.worker[0].name
}

resource "aws_iam_role_policy" "worker" {
  count = local.worker_count
  name  = "read-worker-boot-material"
  role  = aws_iam_role.worker[0].id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = ["ecr:GetAuthorizationToken"], Resource = "*" },
      { Effect = "Allow", Action = ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer", "ecr:BatchCheckLayerAvailability"], Resource = aws_ecr_repository.sandbox.arn },
      { Effect = "Allow", Action = ["secretsmanager:GetSecretValue"], Resource = aws_secretsmanager_secret.worker["server"].arn }
    ]
  })
}

data "aws_ssm_parameter" "worker_ami" {
  count = local.worker_count
  name  = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
}

resource "aws_instance" "worker" {
  count                       = local.worker_count
  ami                         = data.aws_ssm_parameter.worker_ami[0].value
  instance_type               = var.worker_instance_type
  iam_instance_profile        = aws_iam_instance_profile.worker[0].name
  user_data_replace_on_change = true
  volume_tags                 = { Project = "ballast-platform" }

  network_interface {
    network_interface_id = aws_network_interface.worker[0].id
    device_index         = 0
  }

  metadata_options {
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
  }

  root_block_device {
    encrypted   = true
    volume_size = 30
    volume_type = "gp3"
  }

  user_data = templatefile("${path.module}/worker-init.sh.tftpl", {
    region           = var.aws_region
    image            = local.worker_image
    registry         = split("/", aws_ecr_repository.sandbox.repository_url)[0]
    server_secret    = aws_secretsmanager_secret.worker["server"].arn
    tls_version      = var.worker_tls_version
    secrets_endpoint = try(aws_vpc_endpoint.worker["secretsmanager"].dns_entry[0].dns_name, "")
    ecr_api_endpoint = try(aws_vpc_endpoint.worker["ecr.api"].dns_entry[0].dns_name, "")
    registry_ip      = data.aws_network_interface.registry_endpoint[0].private_ip
  })

  depends_on = [aws_iam_role_policy.worker, aws_vpc_endpoint.worker, aws_vpc_endpoint.worker_s3, aws_route_table_association.worker]
  tags       = { Name = "ballast-platform-coding-worker" }

  lifecycle {
    precondition {
      condition     = can(regex("^sha256:[a-f0-9]{64}$", var.sandbox_image_digest)) && var.worker_tls_version != ""
      error_message = "Publish the managed sandbox image and provision both TLS bundles before starting the worker."
    }
  }
}

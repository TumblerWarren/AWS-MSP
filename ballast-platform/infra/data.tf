# Persistent storage for the platform database. Without it, every redeploy starts a fresh container and loses
# onboarded repositories, bindings, findings and decisions (SQLite lived inside the container).

locals {
  service_subnets = var.deploy_ecs_service ? setsubtract(toset(data.aws_subnets.default[0].ids), toset(aws_subnet.worker[*].id)) : toset([])
}

resource "aws_efs_file_system" "platform_data" {
  count          = var.deploy_ecs_service ? 1 : 0
  creation_token = "ballast-platform-data"
  encrypted      = true
  tags = {
    Name = "ballast-platform-data"
  }
}

resource "aws_security_group" "platform_data" {
  count       = var.deploy_ecs_service ? 1 : 0
  name        = "ballast-platform-data-sg"
  description = "NFS from the Ballast platform service only"
  vpc_id      = data.aws_vpc.default[0].id

  ingress {
    description     = "NFS from the platform service"
    from_port       = 2049
    to_port         = 2049
    protocol        = "tcp"
    security_groups = [aws_security_group.platform_service[0].id]
  }
}

resource "aws_efs_mount_target" "platform_data" {
  for_each        = local.service_subnets
  file_system_id  = aws_efs_file_system.platform_data[0].id
  subnet_id       = each.value
  security_groups = [aws_security_group.platform_data[0].id]
}

resource "aws_efs_access_point" "platform_data" {
  count          = var.deploy_ecs_service ? 1 : 0
  file_system_id = aws_efs_file_system.platform_data[0].id
  posix_user {
    uid = 0
    gid = 0
  }
  root_directory {
    path = "/ballast"
    creation_info {
      owner_uid   = 0
      owner_gid   = 0
      permissions = "0750"
    }
  }
}

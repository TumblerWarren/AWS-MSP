data "aws_ami" "al2023" {
  count       = var.ec2_ami_id == "" ? 1 : 0
  most_recent = true
  owners      = ["amazon"]

  filter {
    name   = "name"
    values = ["al2023-ami-2023*-x86_64"]
  }

  filter {
    name   = "virtualization-type"
    values = ["hvm"]
  }
}

resource "aws_instance" "app" {
  ami                         = var.ec2_ami_id != "" ? var.ec2_ami_id : data.aws_ami.al2023[0].id
  instance_type               = var.ec2_instance_type
  ebs_optimized               = true
  subnet_id                   = data.aws_subnet.private_a.id
  vpc_security_group_ids      = [data.aws_security_group.app.id]
  associate_public_ip_address = false
  disable_api_termination     = true

  metadata_options {
    http_endpoint = "enabled"
    http_tokens   = "required"
  }

  tags = {
    Name    = "${var.project_name}-app-ec2"
    Service = "orders-api"
    Owner   = "platform-team"
  }
}

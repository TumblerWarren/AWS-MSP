FROM hashicorp/terraform:1.10.5@sha256:679ac5e095bf550bc726742cd12efa6050f0913080df479fdabfeb202953af28 AS terraform

FROM debian:bookworm-slim
LABEL com.ballast.terraform-sandbox=1

RUN apt-get update && apt-get install -y --no-install-recommends \
      bash ca-certificates git procps python3 ripgrep unzip \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home --shell /bin/bash patcher

COPY --from=terraform /bin/terraform /usr/local/bin/terraform

# Match the target stacks' AWS provider constraint and install it offline at run time.
RUN mkdir -p /tmp/provider-build /opt/terraform/providers \
    && printf '%s\n' 'terraform {' '  required_providers {' '    aws = {' \
       '      source = "hashicorp/aws"' '      version = "5.100.0"' '    }' '  }' '}' \
       > /tmp/provider-build/versions.tf \
    && terraform -chdir=/tmp/provider-build providers mirror /opt/terraform/providers \
    && rm -rf /tmp/provider-build \
    && printf '%s\n' 'provider_installation {' '  filesystem_mirror {' \
       '    path = "/opt/terraform/providers"' '  }' '}' > /etc/terraformrc

ENV TF_CLI_CONFIG_FILE=/etc/terraformrc TF_IN_AUTOMATION=1 CHECKPOINT_DISABLE=1

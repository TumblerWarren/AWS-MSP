# Multi-stage Dockerfile for deploying the Ballast Platform + Agents to AWS
# Compatible with both AWS ECS Fargate (UI + API + Agents on :8080) and
# Amazon Bedrock AgentCore Runtime (/ping and /invocations on :8080).

FROM node:22-alpine AS frontend-builder
WORKDIR /build/frontend
COPY frontend/package*.json ./
RUN npm ci
COPY frontend/ ./
RUN npm run build

FROM python:3.12-slim AS runtime
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_SYSTEM_PYTHON=1 \
    PORT=8080

RUN apt-get update && apt-get install -y --no-install-recommends \
      git \
      curl \
      ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Terraform from an image pinned by digest (pushed January 2025, before HashiCorp's December 2026 CI compromise).
COPY --from=hashicorp/terraform:1.10.5@sha256:679ac5e095bf550bc726742cd12efa6050f0913080df479fdabfeb202953af28 /bin/terraform /usr/local/bin/terraform

# Install uv & uvx (used by Strands MCPClient to launch official AWS Labs MCP servers)
COPY --from=ghcr.io/astral-sh/uv:latest /uv /uvx /usr/local/bin/

WORKDIR /app
COPY packages/ballast_policy /app/packages/ballast_policy
COPY packages/ballast_adapters /app/packages/ballast_adapters
COPY backend /app/backend
COPY bootstrap/org/roles.json /app/bootstrap/org/roles.json
COPY docker_entrypoint.py /app/docker_entrypoint.py
COPY --from=frontend-builder /build/frontend/dist /app/frontend/dist

WORKDIR /app/backend
RUN uv sync --locked --no-dev \
    && uv tool install awslabs.aws-api-mcp-server==1.6.1 \
    && uv tool install awslabs.cloudtrail-mcp-server==0.1.2

EXPOSE 8080
ENTRYPOINT ["python", "/app/docker_entrypoint.py"]
CMD ["/app/backend/.venv/bin/uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8080"]

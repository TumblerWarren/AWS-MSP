"""Prepare explicitly requested platform destruction using Terraform-owned identities."""
from __future__ import annotations

import argparse
import json

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError


def stop_writers(ecs, cluster, service):
    for page in ecs.get_paginator("list_services").paginate(cluster=cluster):
        for arn in page.get("serviceArns", []):
            if not service or arn.rsplit("/", 1)[-1] != service["name"]:
                raise RuntimeError("Unexpected service in the platform cluster; refusing storage cleanup")
    if service:
        response = ecs.describe_services(cluster=cluster, services=[service["name"]])
        failures = response.get("failures", [])
        if any(item.get("reason") != "MISSING" for item in failures):
            raise RuntimeError("Could not verify the platform service")
        if any(item.get("status") == "ACTIVE" for item in response.get("services", [])):
            ecs.update_service(cluster=cluster, service=service["name"], desiredCount=0)
            ecs.get_waiter("services_stable").wait(cluster=cluster, services=[service["name"]],
                                                  WaiterConfig={"Delay": 5, "MaxAttempts": 120})
    tasks = []
    for page in ecs.get_paginator("list_tasks").paginate(cluster=cluster, desiredStatus="RUNNING"):
        tasks.extend(page.get("taskArns", []))
    # The exact dedicated Terraform-owned cluster may also contain a probe task.
    for task in tasks:
        ecs.stop_task(cluster=cluster, task=task, reason="Explicit platform infrastructure teardown")
    for start in range(0, len(tasks), 100):
        ecs.get_waiter("tasks_stopped").wait(cluster=cluster, tasks=tasks[start:start + 100],
                                            WaiterConfig={"Delay": 5, "MaxAttempts": 120})


def prepare(state, sts, ecs, dynamodb, region, *, restore=False):
    resources = {item["address"]: item["values"]
                 for item in state.get("values", {}).get("root_module", {}).get("resources", [])}
    identity = sts.get_caller_identity()
    partition = identity["Arn"].split(":")[1]
    account = identity["Account"]
    table = resources.get("aws_dynamodb_table.operations")
    expected_table = f"arn:{partition}:dynamodb:{region}:{account}:table/ballast-platform-operations"
    if table and (table.get("arn") != expected_table or table.get("name") != "ballast-platform-operations"):
        raise ValueError("Refusing to change an unexpected operation table")
    cluster = resources.get("aws_ecs_cluster.main")
    service = resources.get("aws_ecs_service.platform[0]")
    expected_cluster = f"arn:{partition}:ecs:{region}:{account}:cluster/ballast-platform-cluster"
    if cluster and cluster.get("arn") != expected_cluster:
        raise ValueError("Refusing to stop an unexpected ECS cluster")
    if service and (not cluster or service.get("cluster") != expected_cluster
                    or service.get("name") != "ballast-platform-service"):
        raise ValueError("Refusing to stop an unexpected ECS service")
    # Validate every identity before the first mutation.
    if not restore and cluster:
        try:
            stop_writers(ecs, expected_cluster, service)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ClusterNotFoundException":
                raise
    if table:
        try:
            current = dynamodb.describe_table(TableName=expected_table)["Table"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if current["TableArn"] != expected_table:
            raise ValueError("Operation table identity changed")
        if current.get("DeletionProtectionEnabled", False) != restore:
            dynamodb.update_table(TableName=expected_table, DeletionProtectionEnabled=restore)
            dynamodb.get_waiter("table_exists").wait(TableName=expected_table,
                                                    WaiterConfig={"Delay": 5, "MaxAttempts": 60})
            if dynamodb.describe_table(TableName=expected_table)["Table"].get("DeletionProtectionEnabled", False) != restore:
                raise RuntimeError("Operation table protection update was not confirmed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state", required=True)
    parser.add_argument("--region", required=True)
    parser.add_argument("--restore-protection", action="store_true")
    args = parser.parse_args()
    with open(args.state, encoding="utf-8") as source:
        state = json.load(source)
    options = {"region_name": args.region, "config": Config(connect_timeout=5, read_timeout=30,
                                                            retries={"max_attempts": 3})}
    prepare(state, boto3.client("sts", **options), boto3.client("ecs", **options),
            boto3.client("dynamodb", **options), args.region, restore=args.restore_protection)


if __name__ == "__main__":
    main()

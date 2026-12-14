"""Collect terminal operation blobs; retain coordination and idempotency tombstones.

Standalone maintenance entry point: only boto3 is needed, never app credentials.
"""
from __future__ import annotations

import argparse
import json
import math
import os
import re
import time

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError

RETENTION_SECONDS = 14 * 24 * 60 * 60


def eligible(op, now):
    """Lease expiry, stale published PRs and unknown outcomes are never sufficient."""
    if not re.fullmatch(r"rem_[0-9a-f]{10}", op.get("id", "")):
        return False
    ended = op.get("terminal_at")
    if not isinstance(ended, (float, int)) or not math.isfinite(ended) or ended <= 0:
        return False
    if ended > now - RETENTION_SECONDS:
        return False
    if op.get("phase") in ("pr_closed", "pr_merged"):
        return True
    rem = op.get("remediation", {})
    return op.get("phase") in ("failed", "stale") and not any(
        op.get(field) for field in ("publication", "receipt", "reapproval", "head_sha")
    ) and not (rem.get("pr_number") or rem.get("pr_url"))


def collect(registry, s3, bucket, documents, *, now=None):
    now = time.time() if now is None else now
    count, seen = 0, set()
    versioned = s3.get_bucket_versioning(Bucket=bucket).get("Status") in ("Enabled", "Suspended")
    for key, document in documents:
        op = document.get("operation", {})
        if not eligible(op, now) or op["id"] in seen:
            continue
        # Scans may lag. Verify a consistent current receipt before collecting.
        _, current = registry.read(key)
        current = current.get("operation", {})
        if current.get("id") != op["id"] or not eligible(current, now):
            continue
        # Readers fall back to the compact receipt BEFORE any blob is removed.
        marker = "cleanup:" + op["id"]
        registry.cas(marker, 0, {"id": op["id"], "phase": current["phase"], "cleaned_at": now})
        if not registry.read(marker)[0]:
            raise RuntimeError("Could not persist cleanup receipt")
        prefix = f"operations/{op['id']}/"
        method = "list_object_versions" if versioned else "list_objects_v2"
        for page in s3.get_paginator(method).paginate(Bucket=bucket, Prefix=prefix):
            entries = page.get("Versions", []) + page.get("DeleteMarkers", []) if versioned else page.get("Contents", [])
            objects = [{"Key": item["Key"], **({"VersionId": item["VersionId"]} if versioned else {})} for item in entries]
            if any(not item["Key"].startswith(prefix) for item in objects):
                raise RuntimeError("Unexpected artifact outside the operation prefix")
            if objects:
                for start in range(0, len(objects), 1000):
                    batch = objects[start:start + 1000]
                    response = s3.delete_objects(Bucket=bucket, Delete={"Objects": batch, "Quiet": True})
                    if response.get("Errors"):
                        raise RuntimeError("Some operation artifacts could not be deleted; retry maintenance")
                    count += len(batch)
        seen.add(op["id"])
    return count


class DynamoRegistry:
    def __init__(self, client, table):
        self.client, self.table = client, table

    def documents(self):
        for page in self.client.get_paginator("scan").paginate(TableName=self.table,
                ProjectionExpression="#k, payload", ExpressionAttributeNames={"#k": "key"}):
            for item in page.get("Items", []):
                key = item["key"]["S"]
                if key.startswith(("cleanup:", "request:")):
                    continue
                yield key, json.loads(item["payload"]["S"])

    def read(self, key):
        item = self.client.get_item(TableName=self.table, Key={"key": {"S": key}},
                                    ConsistentRead=True).get("Item")
        return (int(item["version"]["N"]), json.loads(item["payload"]["S"])) if item else (0, {})

    def cas(self, key, version, document):
        if version or not key.startswith("cleanup:"):
            raise ValueError("Maintenance may only create cleanup receipts")
        try:
            self.client.put_item(TableName=self.table, Item={"key": {"S": key}, "version": {"N": "1"},
                "payload": {"S": json.dumps(document)}}, ConditionExpression="attribute_not_exists(#k)",
                ExpressionAttributeNames={"#k": "key"})
            return True
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ConditionalCheckFailedException":
                return False
            raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--region", required=True)
    parser.add_argument("--table", required=True)
    parser.add_argument("--bucket", required=True)
    args = parser.parse_args()
    options = {"region_name": args.region, "config": Config(connect_timeout=5, read_timeout=30,
                                                            retries={"max_attempts": 3})}
    account = boto3.client("sts", **options).get_caller_identity()["Account"]
    expected_table = os.environ.get("BALLAST_OPERATION_TABLE", "ballast-platform-operations").strip() or "ballast-platform-operations"
    expected_bucket = os.environ.get("BALLAST_DRIFT_REPORT_BUCKET", "").strip() or f"ballast-drift-reports-{account}-{args.region}"
    if args.table != expected_table or args.bucket != expected_bucket:
        parser.error("Maintenance requires the platform table and current account's report bucket")
    registry = DynamoRegistry(boto3.client("dynamodb", **options), args.table)
    try:
        registry.client.describe_table(TableName=args.table)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            print("Platform operation registry is absent; nothing to collect.")
            return
        raise
    count = collect(registry, boto3.client("s3", **options), args.bucket, registry.documents())
    print(f"Deleted {count} terminal operation artifacts; retained registry receipts.")


if __name__ == "__main__":
    main()

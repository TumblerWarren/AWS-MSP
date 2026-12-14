"""Validate a coordinated approval against the current shared publication record."""
import json
import os
import re
import subprocess

_TABLE_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,255}$")


def validate_current_operation(intent, region, *, table_name=None):
    if not any(key.startswith("operation_") for key in intent):
        return  # Existing, immutable legacy approvals keep their original CI checks.
    if not all(intent.get(key) for key in ("operation_key", "operation_id", "operation_revision")):
        raise ValueError("Coordinated approval has incomplete operation metadata.")
    table = (table_name or os.environ.get("BALLAST_OPERATION_TABLE") or intent.get("operation_table") or "ballast-platform-operations").strip()
    if not _TABLE_NAME_RE.fullmatch(table):
        raise ValueError("Invalid operation table name.")
    response = json.loads(subprocess.check_output([
        "aws", "dynamodb", "get-item", "--table-name", table, "--consistent-read",
        "--key", json.dumps({"key": {"S": intent["operation_key"]}}),
        "--region", region, "--output", "json", "--no-cli-pager",
    ], text=True, timeout=45))
    document = json.loads((response.get("Item") or {}).get("payload", {}).get("S", "{}"))
    validate_operation(intent, document)


def validate_operation(intent, document):
    operation = document.get("operation") or {}
    expected = intent.get("operation_revision")
    if (not intent.get("operation_id") or not expected or not intent.get("operation_key")
            or document.get("resolved") or document.get("conflicted") or document.get("revision") != expected
            or operation.get("id") != intent["operation_id"] or operation.get("revision") != expected
            or operation.get("phase") not in ("publishing", "pr_open")
            or operation.get("head_sha") != intent.get("head_sha")
            or operation.get("base_sha") != intent.get("base_sha")):
        raise ValueError("Operation is stale, superseded or does not match the approved PR revision.")

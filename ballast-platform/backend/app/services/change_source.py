"""Change-source attribution: who or what changed a resource, from CloudTrail, without the AI.

``classify_event`` and ``attribute_finding`` are deterministic. The investigator is told the result as a fact and may
not contradict the category. See docs/design/out-of-band-changes.md, Feature 1.

CloudTrail ``LookupEvents`` returns management events only, for 90 days, in one region, at about 2 calls per second.
It does not return S3 data events, so the writer of a state object cannot be named here.
"""
from __future__ import annotations

import json
import logging
import re
import time
from datetime import datetime, timedelta, timezone
from typing import Any

from botocore.config import Config
from botocore.exceptions import ClientError

from . import repo_variables
from .aws_session import readonly_session

logger = logging.getLogger(__name__)

CATEGORIES = ("repo_pipeline", "ballast", "console", "local_iac", "sdk_cli", "aws_service", "unknown")
#: Categories that mean the change did not go through the repository pipeline.
OUT_OF_BAND = frozenset({"console", "local_iac", "sdk_cli", "unknown"})

_LOCAL_IAC_MARKERS = ("terraform/", "terraform-provider-aws", "hashicorp", "opentofu", "pulumi", "aws-cdk", "cloudformation")
_SDK_CLI_MARKERS = (
    "aws-cli/", "boto3/", "botocore/", "aws-sdk-", "awspowershell", "aws-sdk-java", "aws-sdk-go",
)
#: First match wins when reading the tool out of a user agent. Infrastructure tools come before SDKs.
_TOOL_NAMES = (
    "terraform", "opentofu", "pulumi", "aws-cdk", "aws-cli", "boto3", "botocore", "awspowershell",
    "aws-sdk-java", "aws-sdk-go-v2", "aws-sdk-go", "aws-sdk-js", "aws-sdk-ruby", "aws-sdk-net", "aws-sdk-php",
)
_TOOL_RES = tuple(
    (name, re.compile(r"(?i)(?<![\w-])" + re.escape(name) + r"(?![\w-])(?:/([\w.+-]+))?")) for name in _TOOL_NAMES
)

_THROTTLE_CODES = frozenset(
    {"Throttling", "ThrottlingException", "RequestLimitExceeded", "TooManyRequestsException", "RateExceeded"}
)
_MAX_ATTEMPTS = 5
_MAX_PAGES = 20
_CALL_INTERVAL_SECONDS = 0.5  # LookupEvents allows about 2 calls per second.
_sleep = time.sleep


def _truthy(value: Any) -> bool:
    return value is True or str(value).lower() == "true"


def _role_arn_from_session_arn(arn: str) -> str:
    """``arn:aws:sts::123:assumed-role/Name/session`` -> ``arn:aws:iam::123:role/Name`` (path unknown)."""
    match = re.fullmatch(r"arn:(aws[\w-]*):sts::(\d{12}):assumed-role/([^/]+)/.+", arn or "")
    return f"arn:{match.group(1)}:iam::{match.group(2)}:role/{match.group(3)}" if match else ""


def _tool(user_agent: str) -> str:
    for name, pattern in _TOOL_RES:
        match = pattern.search(user_agent or "")
        if match:
            return f"{name}/{match.group(1)}" if match.group(1) else name
    return ""


def classify_event(event: dict[str, Any], pipeline_roles: set[str], role_prefix: str) -> dict[str, Any]:
    """Classify one parsed CloudTrail event (the ``CloudTrailEvent`` JSON of ``LookupEvents``). First rule wins."""
    identity = event.get("userIdentity") if isinstance(event.get("userIdentity"), dict) else {}
    context = identity.get("sessionContext") if isinstance(identity.get("sessionContext"), dict) else {}
    issuer = context.get("sessionIssuer") if isinstance(context.get("sessionIssuer"), dict) else {}
    principal_arn = str(identity.get("arn") or identity.get("principalId") or "")
    principal_type = str(identity.get("type") or "")
    role_arn = str(issuer.get("arn") or "") or _role_arn_from_session_arn(principal_arn)
    session_name = principal_arn.rsplit("/", 1)[-1] if ":assumed-role/" in principal_arn else ""
    role_name = role_arn.rsplit("/", 1)[-1] if role_arn else ""
    user_agent = str(event.get("userAgent") or "")
    source_ip = str(event.get("sourceIPAddress") or "")
    invoked_by = str(identity.get("invokedBy") or "")
    agent = user_agent.lower()
    prefix = role_prefix or "ballast-"
    candidates = {role_arn, _role_arn_from_session_arn(principal_arn)} - {""}

    if principal_type == "AWSService" or invoked_by.endswith(".amazonaws.com") or source_ip.endswith(".amazonaws.com"):
        category, reason = "aws_service", "The call was made by an AWS service, not by a person or a pipeline."
    elif candidates & set(pipeline_roles):
        category = "repo_pipeline"
        reason = f"The role {role_arn or sorted(candidates)[0]} is a plan or apply role of the repository's targets."
    elif (role_name and role_name.startswith(prefix)) or (session_name and session_name.startswith(prefix)):
        category = "ballast"
        reason = f"The role or session name starts with the Ballast prefix {prefix!r}."
    elif (
        any(_truthy(v) for v in (identity.get("sessionCredentialFromConsole"), context.get("sessionCredentialFromConsole"),
                                 (context.get("attributes") or {}).get("sessionCredentialFromConsole")))
        or "console.amazonaws.com" in agent
        or "signin.amazonaws.com" in agent
        or agent.startswith("aws internal")
    ):
        category, reason = "console", "The session was started from the AWS Management Console."
    elif any(marker in agent for marker in _LOCAL_IAC_MARKERS):
        category = "local_iac"
        reason = "The user agent is an infrastructure-as-code tool and the role is not a repository pipeline role."
    elif any(marker in agent for marker in _SDK_CLI_MARKERS):
        category, reason = "sdk_cli", "The user agent is an AWS SDK or CLI and the role is not a repository pipeline role."
    else:
        category, reason = "unknown", "No rule matched the principal, session or user agent."

    return {
        "category": category,
        "tool": _tool(user_agent),
        "principal_arn": principal_arn,
        "principal_type": principal_type,
        "role_arn": role_arn,
        "session_name": session_name,
        "user_agent": user_agent,
        "source_ip": source_ip,
        "event_name": event.get("eventName", ""),
        "event_time": event.get("eventTime", ""),
        "event_id": event.get("eventID", ""),
        "event_source": event.get("eventSource", ""),
        "region": event.get("awsRegion", ""),
        "read_only": event.get("readOnly"),
        "reason": reason,
    }


def _call_with_retry(call, **kwargs) -> dict[str, Any]:
    for attempt in range(_MAX_ATTEMPTS):
        try:
            return call(**kwargs)
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "")
            if code not in _THROTTLE_CODES or attempt == _MAX_ATTEMPTS - 1:
                raise
            _sleep(min(0.5 * 2**attempt, 8.0))
    raise AssertionError("unreachable")  # pragma: no cover


def _parse_event(raw: dict[str, Any]) -> dict[str, Any] | None:
    try:
        event = json.loads(raw.get("CloudTrailEvent") or "")
    except (TypeError, ValueError):
        return None
    if not isinstance(event, dict):
        return None
    event.setdefault("eventID", raw.get("EventId", ""))
    if "readOnly" not in event and raw.get("ReadOnly") is not None:
        event["readOnly"] = str(raw["ReadOnly"]).lower() == "true"
    if not event.get("eventTime") and isinstance(raw.get("EventTime"), datetime):
        event["eventTime"] = raw["EventTime"].astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return event


def _is_write(event: dict[str, Any]) -> bool:
    read_only = event.get("readOnly")
    return read_only is False or str(read_only).lower() == "false"


def lookup_write_events(
    session: Any, identifiers: list[str], start: datetime, end: datetime, max_events: int = 50
) -> list[dict[str, Any]]:
    """Write events that name any of ``identifiers`` (resource id, then ARN), newest first, deduped by ``eventID``."""
    client = session.client("cloudtrail", config=Config(retries={"total_max_attempts": 1}, connect_timeout=5, read_timeout=30))
    seen: dict[str, dict[str, Any]] = {}
    calls = 0
    for identifier in dict.fromkeys(i for i in identifiers if i):
        token: str | None = None
        for _ in range(_MAX_PAGES):
            if len(seen) >= max_events:
                break
            if calls:
                _sleep(_CALL_INTERVAL_SECONDS)
            calls += 1
            kwargs: dict[str, Any] = {
                "LookupAttributes": [{"AttributeKey": "ResourceName", "AttributeValue": identifier}],
                "StartTime": start,
                "EndTime": end,
                "MaxResults": 50,
            }
            if token:
                kwargs["NextToken"] = token
            page = _call_with_retry(client.lookup_events, **kwargs)
            for raw in page.get("Events") or []:
                event = _parse_event(raw)
                if event is None or not _is_write(event):
                    continue
                seen.setdefault(str(event.get("eventID") or id(event)), event)
            token = page.get("NextToken")
            if not token:
                break
    ordered = sorted(seen.values(), key=lambda e: str(e.get("eventTime") or ""), reverse=True)
    return ordered[:max_events]


def _finding_identifiers(finding: Any) -> list[str]:
    """The resource id, then an ARN when the plan diff carries one."""
    values: list[str] = []
    if getattr(finding, "resource_id", None):
        values.append(str(finding.resource_id))
    try:
        changes = json.loads(getattr(finding, "changes_json", None) or "[]")
    except ValueError:
        changes = []
    for change in changes if isinstance(changes, list) else []:
        if isinstance(change, dict) and change.get("path") == "arn":
            values += [v for v in (change.get("before"), change.get("after")) if isinstance(v, str) and v.startswith("arn:")]
    return list(dict.fromkeys(values))


def _as_utc(value: datetime) -> datetime:
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)


def _summary(latest: dict[str, Any]) -> str:
    who = latest["principal_arn"] or "an unidentified principal"
    tool = f" using {latest['tool']}" if latest["tool"] else ""
    category = latest["category"]
    if category == "repo_pipeline":
        return f"Changed by {who} through the repository pipeline"
    if category == "ballast":
        return f"Changed by {who}, a Ballast session"
    if category == "aws_service":
        return f"Changed by an AWS service ({latest['event_source'] or who}), not a person"
    if category == "console":
        return f"Changed by {who} in the AWS console, not the repository pipeline"
    if category == "local_iac":
        return f"Changed by {who}{tool} from a workstation, not the repository pipeline"
    if category == "sdk_cli":
        return f"Changed by {who}{tool} through the AWS SDK or CLI, not the repository pipeline"
    return f"Changed by {who}{tool} through an unrecognized client, not the repository pipeline"


def attribute_finding(finding: Any, targets: list[dict[str, Any]], settings: Any, now: datetime) -> dict[str, Any]:
    """Who last changed the finding's resource, from CloudTrail. Never raises: failures give ``status = "unavailable"``."""
    now = _as_utc(now)
    lookback = int(getattr(settings, "change_source_lookback_hours", 168) or 168)
    created = _as_utc(getattr(finding, "created_at", None) or now)
    start, end = created - timedelta(hours=lookback), now
    result: dict[str, Any] = {
        "status": "unavailable",
        "window_start": start.isoformat(),
        "window_end": end.isoformat(),
        "events": [],
        "latest": None,
        "out_of_band": False,
        "summary": "",
        "error": None,
        "computed_at": now.isoformat(),
    }
    try:
        if not getattr(settings, "change_source_enabled", True):
            raise RuntimeError("Change-source attribution is disabled.")
        account = str(getattr(finding, "account_id", "") or "")
        if not re.fullmatch(r"\d{12}", account):
            raise RuntimeError(f"Account {account or '(none)'!r} is not a 12-digit AWS account ID.")
        identifiers = _finding_identifiers(finding)
        if not identifiers:
            raise RuntimeError("The finding has no AWS resource identifier to look up.")
        pipeline_roles = repo_variables.apply_roles(targets) | repo_variables.plan_roles(
            targets, repo_variables.hub_plan_role(settings, targets)
        )
        prefix = getattr(settings, "role_prefix", "ballast-") or "ballast-"
        session = readonly_session(account, getattr(finding, "region", "") or getattr(settings, "aws_region", ""), settings)
        raw_events = lookup_write_events(session, identifiers, start, end)
        events = [classify_event(event, pipeline_roles, prefix) for event in raw_events]
    except Exception as exc:  # attribution is evidence, never a reason to fail an investigation
        logger.warning("Change-source attribution unavailable for %s: %s", getattr(finding, "id", ""), exc)
        result["error"] = str(exc)[:500] or exc.__class__.__name__
        result["summary"] = "Change source could not be determined."
        return result

    result["events"] = events
    if not events:
        result.update(status="none", summary="No CloudTrail write events for this resource in the lookup window.")
        return result
    latest = events[0]
    result.update(
        status="found",
        latest=latest,
        out_of_band=latest["category"] in OUT_OF_BAND,
        summary=_summary(latest),
    )
    return result

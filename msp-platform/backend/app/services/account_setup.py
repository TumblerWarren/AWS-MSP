"""Account setup links and conservative evidence from trusted Verify receipts."""
import hashlib
import re
from pathlib import Path
from urllib.parse import urlencode

import boto3
from botocore.exceptions import BotoCoreError, ClientError
from fastapi import HTTPException

from ..config import Settings

STACKSET_HINT = "Deploy bootstrap/org from the management or delegated administrator account to this account's OU."


def setup_path(account: str, region: str, state: bool = False) -> str:
    return "/api/onboarding/account-setup?" + urlencode({"account_id": account, "region": region, "is_state_account": str(state).lower(), "redirect": "true"})


def quick_create_url(settings: Settings, account_id: str, region: str, is_state_account: bool, s3=None, sts=None) -> str:
    if not re.fullmatch(r"\d{12}", account_id) or not re.fullmatch(r"[a-z]{2}(?:-[a-z]+)+-\d", region):
        raise HTTPException(422, "Expected a 12-digit account ID and AWS region.")
    if not settings.drift_report_bucket:
        raise HTTPException(503, "Configure MSP_DRIFT_REPORT_BUCKET to host the private setup template.")
    try:
        hub = settings.hub_account_id or (sts or boto3.client("sts", region_name=settings.aws_region)).get_caller_identity()["Account"]
        template = (Path(__file__).resolve().parents[3] / "bootstrap/org/roles.json").read_bytes()
        key = "drift-reports/bootstrap/roles-" + hashlib.sha256(template).hexdigest() + ".json"
        client = s3 or boto3.client("s3", region_name=settings.aws_region)
        client.put_object(Bucket=settings.drift_report_bucket, Key=key, Body=template, ContentType="application/json", ServerSideEncryption="AES256")
        template_url = client.generate_presigned_url("get_object", Params={"Bucket": settings.drift_report_bucket, "Key": key}, ExpiresIn=3600)
    except (BotoCoreError, ClientError, OSError):
        raise HTTPException(503, "Could not publish the private account setup template. Check backend bucket permissions.") from None
    query = urlencode({"templateURL": template_url, "stackName": "msp-account-roles", "param_HubAccountId": hub,
                       "param_OrganizationId": settings.organization_id, "param_RolePrefix": settings.role_prefix,
                       "param_RoleSet": settings.role_set,
                       "param_IsStateAccount": str(is_state_account and settings.role_set == "all").lower()})
    return f"https://{region}.console.aws.amazon.com/cloudformation/home?region={region}#/stacks/quickcreate?{query}"


def account_checks(settings: Settings, targets: list[dict]) -> list[dict]:
    evidence: dict[tuple[str, str], list[tuple[str, str, bool, float]]] = {}
    # With role_set=readonly the repositories' own pipeline roles plan and apply, so MSP's plan, apply and state
    # roles aren't expected and aren't reported. Only the read-only investigator role is checked below.
    for target in (targets if settings.role_set == "all" else []):
        if target.get("status") in {"archived", "superseded"}:
            continue
        bindings = [(target.get("account_id"), target.get("region"), "member-plan", False, target.get("plan_role_arn")),
                    (target.get("state_account_id"), target.get("state_region") or target.get("region"), "state-reader", True, target.get("state_role_arn"))]
        providers = target.get("provider_roles") or {}
        if isinstance(providers, dict):
            bindings += [(p.get("account_id"), p.get("region") or target.get("region"), "member-plan", False, p.get("plan_role_arn"))
                         for p in providers.values() if isinstance(p, dict)]
        for account, region, suffix, state, role_arn in bindings:
            if not isinstance(account, str) or not re.fullmatch(r"\d{12}", account):
                continue
            if account == settings.hub_account_id and not state:
                continue
            # Successful Verify covers read sessions only; failure in a later step does not prove a missing role.
            expected_arn = f"arn:aws:iam::{account}:role/{settings.role_prefix}{suffix}"
            used_standard = role_arn == expected_arn
            message = str(target.get("verification_message") or "")
            failed = target.get("verification_error_category") == "aws_auth" and (
                f"Account {account} has no {settings.role_prefix}{suffix} role MSP can assume" in message
                or (not state and account == target.get("account_id") and used_standard and "role MSP can assume" not in message))
            status = "fail" if failed else "pass" if used_standard and target.get("status") == "verified" else "warn"
            started = target.get("verification_started")
            timestamp = float(started) if isinstance(started, (int, float)) else 0.0
            evidence.setdefault((account, suffix), []).append((status, region or settings.aws_region, state, timestamp))
            evidence.setdefault((account, "state-writer" if state else "member-apply"), []).append(("warn", region or settings.aws_region, state, timestamp))
    checks = []
    for (account, suffix), results in sorted(evidence.items()):
        # Use the newest known assumption result, rather than letting an old failure mask a newer success.
        latest = max((r for r in results if r[0] != "warn"), key=lambda r: r[3], default=None)
        status = latest[0] if latest else "warn"
        checks.append({"id": f"account-role:{account}:{suffix}", "title": f"Account {account}: {settings.role_prefix}{suffix}",
                       "status": status, "message": "Read-only Verify succeeded." if status == "pass" else "Role assumption failed in Verify." if status == "fail" else "Role access is unknown; run Verify after setup. Apply roles require an apply session to confirm access.",
                       "fix_hint": STACKSET_HINT, "setup_url": setup_path(account, results[0][1], results[0][2])})
    investigator_accounts = {}
    for target in targets:
        if target.get("status") in {"archived", "superseded"}:
            continue
        accounts = {target.get("account_id"), target.get("state_account_id")} | {p.get("account_id") for p in (target.get("provider_roles") or {}).values()}
        for account in accounts:
            if account and re.fullmatch(r"\d{12}", account):
                investigator_accounts[account] = target.get("region") or settings.aws_region
    for account, region in sorted(investigator_accounts.items()):
        known = [t.get("investigator_access", {}).get(account, {}) for t in targets]
        latest = max(known, key=lambda e: e.get("at", ""), default={})
        confirmed = latest.get("status") == "pass"
        hub_account = settings.hub_account_id or (settings.investigator_role_arn.split(":")[4] if settings.investigator_role_arn else "")
        role_name = "msp-investigator-readonly" if account == hub_account else settings.role_prefix + "member-investigator"
        checks.append({"id": f"investigator-role:{account}", "title": f"Account {account}: {role_name}", "status": "pass" if confirmed else "warn",
                       "message": "Read-only investigation succeeded at " + latest.get("at", "") if confirmed else "Investigator access is unknown. Verify checks plan access, not investigator access. Deploy the guarded investigator role and run an investigation to confirm.",
                       "fix_hint": "Deploy bootstrap/org and enable member_investigator_enabled in infra for non-hub accounts.", "setup_url": setup_path(account, region)})
    return checks

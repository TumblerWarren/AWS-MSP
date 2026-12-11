"""Safe account-setup guidance; never echo AWS response text or credentials."""
import os
import re
from urllib.parse import urlencode


def role_setup_error(code: str, arn: str, region: str = "us-east-1", prefix: str | None = None) -> str | None:
    prefix = os.environ.get("MSP_ROLE_PREFIX", "msp-") if prefix is None else prefix
    match = re.fullmatch(r"arn:aws[a-z-]*:iam::(\d{12}):role/(" + re.escape(prefix) + r"(?:member-plan|member-apply|member-investigator|state-reader|state-writer))", arn)
    if code not in {"AccessDenied", "AccessDeniedException"} or not match:
        return None
    account, role = match.groups()
    url = "/api/onboarding/account-setup?" + urlencode({"account_id": account, "region": region, "is_state_account": str(role.endswith(("state-reader", "state-writer"))).lower(), "redirect": "true"})
    return f"Account {account} has no {role} role MSP can assume. Deploy the MSP StackSet to it. ({code}) Setup: {url}"

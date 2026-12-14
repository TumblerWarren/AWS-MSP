"""Seed a running Ballast backend with realistic drift so the UI has something to show.

Usage:  python seed_demo.py [--url http://127.0.0.1:8080] [--token <BALLAST_API_TOKEN>]

Uses the same Terraform plan fixtures as the test suite (security group opened to the internet, an EC2 tag
changed by hand, an RDS backup retention reduced). No AWS or GitHub access is needed.
"""
from __future__ import annotations

import argparse
import json
import sys
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "backend"))
from app.demo_fixtures import combined_demo_plan  # noqa: E402

DEMO_META = {
    "engine": "terraform",
    "repo": "demo-org/acme-platform-infra",
    "root_dir": "envs/prod",
    "workspace": "default",
    "account_id": "111122223333",
    "region": "ap-south-1",
    "commit_sha": "0123456789abcdef0123456789abcdef01234567",
    "state_lineage": "demo-lineage-0001",
    "state_serial": 42,
}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--url", default="http://127.0.0.1:8080")
    parser.add_argument("--token", default="")
    args = parser.parse_args()
    body = json.dumps({"plan": combined_demo_plan(), "meta": DEMO_META}).encode()
    request = urllib.request.Request(
        args.url.rstrip("/") + "/api/scans/ingest", data=body, method="POST",
        headers={"Content-Type": "application/json", **({"Authorization": f"Bearer {args.token}"} if args.token else {})},
    )
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            result = json.load(response)
    except urllib.error.HTTPError as exc:
        print(f"Seeding failed: HTTP {exc.code} {exc.read().decode(errors='replace')[:300]}", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"Could not reach {args.url}: {exc}", file=sys.stderr)
        return 1
    print(f"Seeded {result['ingested']} drift findings:")
    for finding in result["findings"]:
        print(f"  {finding['severity']:<7} {finding['address']}  ({finding['status']})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

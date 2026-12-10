"""FastAPI application entrypoint for MSP MVP 1."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import httpx
from fastapi import Body, Depends, FastAPI, Header, HTTPException, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from msp_adapters.review_identity import REVIEW_CHANGED
from pydantic import BaseModel, Field

from .config import BEDROCK_MODELS, PATCHER_MODELS, Settings, get_settings

from .services.github_client import GitHubError
from .models import (
    AuditEvent,
    ConsumerApprovalsRequest,
    DecisionRequest,
    ExecuteDecisionSurfaceRequest,
    Finding,
    IngestPlanRequest,
    Investigation,
    ModelTrace,
    ReapproveRequest,
    RevisionRequest,
    Remediation,
    RestoreBatchRequest,
    TriggerScanRequest,
    UpdateCredentialsRequest,
    UpdateModelsRequest,
    VerifyRequest,
)
from .services.a2ui_compiler import compile_decision_surface
from .services.aws_session import aws_credential_mode, has_aws_credentials
from .services.orchestrator import Orchestrator
from .services.restore_approval import canonical_json, issue_receipt, load_review
from .services.scan_evidence import normalize_legacy_evidence, normalize_typed_evidence
from .store import Store


def _serialize_investigation(inv: Investigation | None) -> dict[str, Any] | None:
    if inv is None:
        return None
    report = None
    if inv.report_json and inv.report_json != "{}":
        try:
            report = json.loads(inv.report_json)
        except json.JSONDecodeError:
            report = None
    return {
        "id": inv.id,
        "finding_id": inv.finding_id,
        "status": inv.status,
        "engine": inv.engine,
        "model_id": inv.model_id,
        "bound_fingerprint": inv.bound_fingerprint,
        "mcp_servers": json.loads(inv.mcp_servers_json or "[]"),
        "report": report,
        "error": inv.error,
        "created_at": inv.created_at.isoformat(),
        "completed_at": inv.completed_at.isoformat() if inv.completed_at else None,
    }


def _serialize_remediation(rem: Remediation | None) -> dict[str, Any] | None:
    if rem is None:
        return None
    return {
        "id": rem.id,
        "finding_id": rem.finding_id,
        "direction": rem.direction,
        "status": rem.status,
        "decided_by": rem.decided_by,
        "rationale": rem.rationale,
        "bound_fingerprint": rem.bound_fingerprint,
        "bound_drift_hash": rem.bound_drift_hash,
        "correlation_id": rem.correlation_id,
        "head_sha": rem.head_sha,
        "base_sha": rem.base_sha,
        "decision_version": rem.decision_version,
        "github_run_id": rem.github_run_id,
        "github_run_url": rem.github_run_url,
        "pr_number": rem.pr_number,
        "pr_url": rem.pr_url,
        "branch_name": rem.branch_name,
        "patch_summary": rem.patch_summary,
        "patch_diff": rem.patch_diff,
        "policy_result": json.loads(rem.policy_result_json) if rem.policy_result_json else None,
        "error": rem.error,
        "created_at": rem.created_at.isoformat(),
        "updated_at": rem.updated_at.isoformat(),
    }


def _serialize_audit(ev: AuditEvent) -> dict[str, Any]:
    return {
        "id": ev.id,
        "finding_id": ev.finding_id,
        "event_type": ev.event_type,
        "actor": ev.actor,
        "summary": ev.summary,
        "details": json.loads(ev.details_json or "{}"),
        "created_at": ev.created_at.isoformat(),
    }


def _serialize_trace(tr: ModelTrace) -> dict[str, Any]:
    return {
        "id": tr.id,
        "finding_id": tr.finding_id,
        "finding_address": tr.finding_address,
        "kind": tr.kind,
        "status": tr.status,
        "engine": tr.engine,
        "model_id": tr.model_id,
        "bedrock_region": tr.bedrock_region,
        "mcp_servers": json.loads(tr.mcp_servers_json or "[]"),
        "system_prompt": tr.system_prompt,
        "user_prompt": tr.user_prompt,
        "reply_text": tr.reply_text,
        "events": json.loads(tr.events_json or "[]"),
        "error": tr.error,
        "created_at": tr.created_at.isoformat(),
        "completed_at": tr.completed_at.isoformat() if tr.completed_at else None,
    }


def _serialize_finding(
    store: Store,
    f: Finding,
    *,
    full: bool = False,
    orch: Orchestrator | None = None,
) -> dict[str, Any]:
    invs = store.list_investigations(f.id)
    fresh_inv = orch.latest_fresh_investigation(f) if orch else (invs[0] if invs else None)
    rems = store.list_remediations(f.id)
    base = {
        "id": f.id,
        "address": f.address,
        "resource_type": f.resource_type,
        "resource_name": f.resource_name,
        "resource_id": f.resource_id,
        "aws_identity_key": f.aws_identity_key,
        "drift_kind": f.drift_kind,
        "severity": f.severity,
        "status": f.status,
        "account_id": f.account_id,
        "region": f.region,
        "engine": f.engine,
        "repo": f.repo,
        "root_dir": f.root_dir,
        "workspace": f.workspace,
        "target_id": f.target_id,
        "commit_sha": f.commit_sha,
        "state_serial": f.state_serial,
        "state_lineage": f.state_lineage,
        "state_digest": f.state_digest,
        "drift_hash": f.drift_hash,
        "fingerprint": f.fingerprint,
        "changes": json.loads(f.changes_json or "[]"),
        "restore_actions": json.loads(f.restore_actions_json or "[]"),
        "created_at": f.created_at.isoformat(),
        "updated_at": f.updated_at.isoformat(),
        "latest_investigation": _serialize_investigation(fresh_inv),
        "latest_remediation": _serialize_remediation(rems[0] if rems else None),
    }
    if full:
        latest_report = _serialize_investigation(fresh_inv)
        report_payload = latest_report["report"] if latest_report else None
        plan = json.loads(f.redacted_plan_json or "{}")
        typed = json.loads(f.changeset_json or "{}")
        base["redacted_plan"] = (
            normalize_typed_evidence(plan, trusted_runner=True).to_dict()
            if "unit" in plan and "completeness" in plan else normalize_legacy_evidence(plan, trusted_runner=True)
        )
        base["changeset"] = normalize_typed_evidence(typed, trusted_runner=True).to_dict() if typed else {}
        base["investigations"] = [_serialize_investigation(i) for i in invs]
        base["remediations"] = [_serialize_remediation(r) for r in rems]
        base["audit_events"] = [_serialize_audit(a) for a in store.list_audit(f.id)]
        base["decision_surface"] = compile_decision_surface(f, report_payload)
    return base


class LoginRequest(BaseModel):
    username: str
    password: str


class ApproveRestoreApply(BaseModel):
    reviewed_manifest_sha: str = Field(pattern=r"^[0-9a-f]{64}$")


def create_app(settings: Settings | None = None) -> FastAPI:
    cfg = settings or get_settings()
    store = Store(cfg.database_url)
    orch = Orchestrator(store, cfg)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        if not cfg.api_token.strip() and not cfg.allow_insecure_local:
            raise RuntimeError(
                "MSP_API_TOKEN must be configured before starting MSP "
                "(or set MSP_ALLOW_INSECURE_LOCAL=true for local development)."
            )
        if cfg.agent_token.strip() and hmac.compare_digest(cfg.agent_token.strip().encode(), cfg.api_token.strip().encode()):
            raise RuntimeError("MSP_AGENT_TOKEN must be distinct from MSP_API_TOKEN.")
        store.init_db()
        yield

    app = FastAPI(title="MSP Drift Investigation & Reconciliation API", version="0.1.0", lifespan=lifespan)

    @app.exception_handler(GitHubError)
    async def github_error_handler(_request: Request, exc: GitHubError) -> JSONResponse:
        code = f"github_http_{exc.status_code}" if exc.status_code else "github_api_error"
        detail = f"GitHub request failed (HTTP {exc.status_code})." if exc.status_code else "GitHub request failed."
        return JSONResponse(status_code=502, content={"detail": detail, "code": code})

    @app.exception_handler(httpx.RequestError)
    async def httpx_request_error_handler(_request: Request, exc: httpx.RequestError) -> JSONResponse:
        code = "github_timeout" if isinstance(exc, httpx.TimeoutException) else "upstream_unreachable"
        detail = "Upstream request timed out." if isinstance(exc, httpx.TimeoutException) else "Could not reach upstream service."
        return JSONResponse(status_code=502, content={"detail": detail, "code": code})
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    def get_store() -> Store:
        return store

    def get_orch() -> Orchestrator:
        return orch

    session_cookie = "msp_session"
    session_lifetime = 12 * 60 * 60

    def sign_session(payload: str) -> str:
        message = f"msp-ui-session:{cfg.login_username}:{payload}".encode()
        return hmac.digest(cfg.api_token.strip().encode(), message, "sha256").hex()

    def has_session(request: Request) -> bool:
        if not cfg.api_token.strip():
            return cfg.allow_insecure_local
        cookie = request.cookies.get(session_cookie, "")
        payload, _, signature = cookie.rpartition(".")
        expiry, _, nonce = payload.partition(".")
        return (
            len(expiry) == 10
            and expiry.isascii()
            and expiry.isdecimal()
            and int(expiry) > time.time()
            and bool(nonce)
            and hmac.compare_digest(signature.encode(), sign_session(payload).encode())
        )

    def check_browser_origin(request: Request) -> None:
        origin = request.headers.get("origin")
        if origin and origin != f"{request.url.scheme}://{request.url.netloc}":
            raise HTTPException(status_code=403, detail="Open MSP directly to sign in or change settings.")

    def require_api_token(
        request: Request,
        authorization: str | None = Header(default=None),
        x_msp_token: str | None = Header(default=None),
    ) -> str | None:
        expected = cfg.api_token.strip()
        if not expected:
            if cfg.allow_insecure_local:
                return None
            raise HTTPException(
                status_code=503,
                detail="Configure MSP_API_TOKEN or set MSP_ALLOW_INSECURE_LOCAL=true.",
            )
        supplied = ""
        if authorization and authorization.lower().startswith("bearer "):
            supplied = authorization[7:].strip()
        elif x_msp_token:
            supplied = x_msp_token.strip()
        if hmac.compare_digest(supplied.encode(), expected.encode()):
            return "api-token"
        if has_session(request):
            if request.method not in ("GET", "HEAD", "OPTIONS"):
                check_browser_origin(request)
            return cfg.login_username
        raise HTTPException(status_code=401, detail="Sign in to MSP to continue.")

    def require_engineer_session(request: Request) -> str:
        if not cfg.api_token.strip() or not has_session(request):
            raise HTTPException(401, "Sign in as an engineer to approve restore apply.")
        if request.method != "GET":
            check_browser_origin(request)
        return cfg.login_username

    def require_agent_token(authorization: str | None = Header(default=None)) -> None:
        expected = cfg.agent_token.strip()
        if not expected or hmac.compare_digest(expected.encode(), cfg.api_token.strip().encode()):
            if cfg.allow_insecure_local and not expected and not cfg.api_token.strip():
                return
            raise HTTPException(403, "Configure a distinct MSP_AGENT_TOKEN for invocation access. Approvals require an engineer.")
        supplied = authorization[7:].strip() if authorization and authorization.lower().startswith("bearer ") else ""
        if not hmac.compare_digest(supplied.encode(), expected.encode()):
            raise HTTPException(401, "A valid MSP_AGENT_TOKEN bearer credential is required.")

    from .services import onboarding, onboarding_prerequisites, onboarding_verification

    def require_onboarding_auth(request: Request, _: None = Depends(require_api_token)) -> None:
        if not cfg.api_token.strip():
            raise HTTPException(403, "Configure MSP authentication before onboarding repositories.")

    def require_prerequisites_auth(request: Request) -> None:
        if cfg.api_token.strip():
            require_api_token(request, request.headers.get("authorization"), request.headers.get("x-msp-token"))

    app.include_router(
        onboarding_prerequisites.router(cfg, store), dependencies=[Depends(require_prerequisites_auth)],
    )

    for registry_router in (onboarding.router, onboarding_verification.router):
        app.include_router(registry_router(cfg, store), dependencies=[Depends(require_onboarding_auth)])

    @app.get("/api/auth/session")
    def session_status(request: Request, response: Response) -> dict[str, bool]:
        response.headers["Cache-Control"] = "no-store"
        return {
            "required": bool(cfg.api_token.strip()) or not cfg.allow_insecure_local,
            "authenticated": has_session(request),
        }

    @app.post("/api/auth/login")
    def login(body: LoginRequest, request: Request, response: Response) -> dict[str, bool]:
        check_browser_origin(request)
        expected = cfg.api_token.strip()
        valid_user = hmac.compare_digest(body.username.encode(), cfg.login_username.encode())
        valid_password = hmac.compare_digest(body.password.encode(), expected.encode())
        if not expected or not (valid_user and valid_password):
            raise HTTPException(status_code=401, detail="Incorrect username or password.")
        payload = f"{int(time.time()) + session_lifetime}.{secrets.token_urlsafe(24)}"
        response.set_cookie(
            session_cookie, f"{payload}.{sign_session(payload)}",
            max_age=session_lifetime, httponly=True, samesite="strict",
            secure=request.url.scheme == "https",
        )
        response.headers["Cache-Control"] = "no-store"
        return {"required": True, "authenticated": True}

    @app.post("/api/auth/logout")
    def logout(request: Request, response: Response) -> dict[str, bool]:
        check_browser_origin(request)
        response.delete_cookie(session_cookie, httponly=True, samesite="strict", secure=request.url.scheme == "https")
        response.headers["Cache-Control"] = "no-store"
        return {
            "required": bool(cfg.api_token.strip()) or not cfg.allow_insecure_local,
            "authenticated": not cfg.api_token.strip() and cfg.allow_insecure_local,
        }

    @app.get("/api/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    # Bedrock AgentCore Runtime container contract (/ping + /invocations on port 8080)
    @app.get("/ping")
    def agentcore_ping() -> dict[str, str]:
        return {"status": "Healthy"}

    @app.post("/invocations", dependencies=[Depends(require_agent_token)])
    async def agentcore_invocations(
        payload: dict[str, Any] = Body(...),
        o: Orchestrator = Depends(get_orch),
    ) -> dict[str, Any]:
        """Run preparation-only investigation for an existing finding."""
        def result(finding: Finding) -> dict[str, Any]:
            investigation = o.latest_fresh_investigation(finding)
            return {
                "id": finding.id,
                "address": finding.address,
                "status": finding.status,
                "fingerprint": finding.fingerprint,
                "report": json.loads(investigation.report_json) if investigation else None,
            }

        action = payload.get("action", "investigate")
        if action in ("update_terraform", "update_iac", "restore", "approve"):
            raise HTTPException(403, "Approvals must come from an authenticated engineer.")
        if action == "ingest_and_investigate":
            if not cfg.allow_insecure_local or cfg.api_token.strip() or cfg.agent_token.strip():
                raise HTTPException(403, "Use authenticated scan ingestion before requesting investigation.")
            findings = o.ingest_plan(payload.get("plan") or {}, payload.get("meta") or {})
            results = []
            for finding in findings:
                finding = await o.run_investigation(finding.id)
                results.append(result(finding))
            return {"action": action, "count": len(results), "findings": results}

        if action in ("approve_consumers", "approve_collateral") or payload.get("consumer_approvals"):
            # Agents prepare; only an engineer may approve changes in other environments.
            raise HTTPException(
                status_code=403,
                detail="Collateral consumer approvals must come from an engineer in the MSP console.",
            )
        if action != "investigate":
            raise HTTPException(400, "Unsupported invocation action.")
        finding_id = payload.get("finding_id")
        if not finding_id:
            raise HTTPException(400, "finding_id is required")

        f = await o.run_investigation(finding_id)
        return result(f)

    @app.get("/api/config", dependencies=[Depends(require_api_token)])
    def platform_config() -> dict[str, Any]:
        preferences = store.get_model_preferences()
        bedrock_catalog = cfg.available_bedrock_models()
        patcher_catalog = cfg.available_patcher_models()
        investigation = preferences.investigation if preferences.investigation in bedrock_catalog else None
        patcher = preferences.patcher if preferences.patcher in patcher_catalog else None
        investigation_id, _ = cfg.resolve_bedrock_model(investigation)
        patcher_id, _ = cfg.resolve_patcher_model(patcher)
        return {
            "github_configured": cfg.github_configured,
            "github_repo": cfg.github_repo,
            "aws_region": cfg.aws_region,
            "aws_credentials_detected": has_aws_credentials(),
            "aws_credential_mode": aws_credential_mode(),
            "investigator_role_configured": bool(cfg.investigator_role_arn),
            "investigator_role_arn": cfg.investigator_role_arn,
            "strands_model_id": investigation_id,
            "patcher_model_id": patcher_id,
            "aws_mcp_enabled": cfg.aws_mcp_enabled,
            "auth_required": bool(cfg.api_token.strip()) or not cfg.allow_insecure_local,
            "demo_mode": cfg.demo_mode,
            "model_preferences": {"investigation": investigation, "patcher": patcher},
            "bedrock_models": [{"id": model_id, "label": label} for model_id, (label, _) in bedrock_catalog.items()],
            "patcher_models": [{"id": model_id, "label": label} for model_id, (label, _) in patcher_catalog.items()],
        }

    @app.put("/api/config/models", dependencies=[Depends(require_api_token)])
    def update_models(body: UpdateModelsRequest) -> dict[str, Any]:
        if body.investigation is not None and body.investigation not in cfg.available_bedrock_models():
            raise HTTPException(status_code=422, detail="Choose a supported investigation model.")
        if body.patcher is not None and body.patcher not in cfg.available_patcher_models():
            raise HTTPException(status_code=422, detail="Choose a supported Bedrock patching model or use the deployment default.")
        store.save_model_preferences(body.investigation, body.patcher)
        return platform_config()

    @app.post("/api/config/credentials", dependencies=[Depends(require_api_token)])
    def update_credentials(body: UpdateCredentialsRequest) -> dict[str, Any]:
        """Update AWS Access Key / Secret Key / optional Session Token & GitHub credentials at runtime."""
        if body.github_repo is not None and body.github_repo.strip():
            if not cfg.central_runner_repo.strip():
                raise HTTPException(
                    status_code=403,
                    detail="Cannot change github_repo when MSP_CENTRAL_RUNNER_REPO is unset.",
                )
            cfg.github_repo = body.github_repo.strip()

        for field in body.clear:
            setattr(cfg, field, "")
            if field == "aws_access_key_id":
                os.environ.pop("AWS_ACCESS_KEY_ID", None)
            elif field == "aws_secret_access_key":
                os.environ.pop("AWS_SECRET_ACCESS_KEY", None)
            elif field == "aws_session_token":
                os.environ.pop("AWS_SESSION_TOKEN", None)

        for field in (
            "aws_region",
            "aws_access_key_id",
            "aws_secret_access_key",
            "aws_session_token",
            "investigator_role_arn",
            "github_token",
        ):
            val = getattr(body, field)
            if val is not None and val.strip():
                setattr(cfg, field, val.strip())

        cfg.sync_aws_env()
        return platform_config()

    @app.get("/api/findings", dependencies=[Depends(require_api_token)])
    def list_findings(s: Store = Depends(get_store), o: Orchestrator = Depends(get_orch)) -> list[dict[str, Any]]:
        return [_serialize_finding(s, f, orch=o) for f in s.list_findings()]

    @app.get("/api/findings/{finding_id}", dependencies=[Depends(require_api_token)])
    def get_finding(finding_id: str, s: Store = Depends(get_store), o: Orchestrator = Depends(get_orch)) -> dict[str, Any]:
        f = s.get_finding(finding_id)
        if not f:
            raise HTTPException(status_code=404, detail="Finding not found")
        return _serialize_finding(s, f, full=True, orch=o)

    @app.post("/api/scans/trigger", dependencies=[Depends(require_api_token)])
    async def trigger_scan(body: TriggerScanRequest, o: Orchestrator = Depends(get_orch)) -> dict[str, Any]:
        return await o.trigger_scan(ref=body.ref, repo=body.repo, target_id=body.target_id)

    @app.get("/api/scans", dependencies=[Depends(require_api_token)])
    def list_scans(o: Orchestrator = Depends(get_orch)) -> list[dict[str, Any]]:
        return o.list_scans()

    @app.get("/api/scans/active", dependencies=[Depends(require_api_token)])
    def get_active_scan(o: Orchestrator = Depends(get_orch)) -> dict[str, Any] | None:
        return o.get_latest_scan()

    @app.get("/api/scans/{correlation_id}", dependencies=[Depends(require_api_token)])
    async def poll_scan(correlation_id: str, o: Orchestrator = Depends(get_orch)) -> dict[str, Any]:
        return await o.poll_scan_status(correlation_id)

    @app.get("/api/traces", dependencies=[Depends(require_api_token)])
    def list_traces(finding_id: str | None = None, s: Store = Depends(get_store)) -> list[dict[str, Any]]:
        return [_serialize_trace(t) for t in s.list_model_traces(finding_id=finding_id)]

    @app.post("/api/scans/sync", dependencies=[Depends(require_api_token)])
    async def sync_latest_scan(o: Orchestrator = Depends(get_orch), s: Store = Depends(get_store)) -> dict[str, Any]:
        from .services.pr_sync import sync_pr_statuses

        pr_notices = await sync_pr_statuses(cfg, s, o.verify_finding)
        repos = list(dict.fromkeys([
            *cfg.registered_repositories.keys(),
            *(t["repo"].strip().lower() for t in s.list_verified_targets() if t.get("repo")),
        ]))
        if len(repos) <= 1:
            res = await o.sync_latest_drift_run(repos[0] if repos else None)
        else:
            results, messages = [], []
            for repo in repos:
                try:
                    result = await o.sync_latest_drift_run(repo)
                    results.append(result)
                    messages.append(f"{repo}: {result['message']}")
                except HTTPException as exc:
                    messages.append(f"{repo}: {exc.detail}")
                except GitHubError:
                    messages.append(f"{repo}: GitHub could not provide the scan report.")
            res = {
                "synced": any(result["synced"] for result in results),
                "run_id": None,
                "message": " · ".join(messages),
                "findings": [finding for result in results for finding in result["findings"]],
            }
        return {
            "synced": res["synced"],
            "run_id": res["run_id"],
            "run_url": res.get("run_url"),
            "message": " ".join([res["message"], *pr_notices]),
            "findings": [_serialize_finding(s, f, orch=o) for f in res.get("findings", [])],
        }

    @app.post("/api/scans/ingest", dependencies=[Depends(require_api_token)])
    def ingest_plan(
        body: IngestPlanRequest,
        o: Orchestrator = Depends(get_orch),
        s: Store = Depends(get_store),
    ) -> dict[str, Any]:
        try:
            findings = o.ingest_plan(body.plan, body.meta)
        except (AttributeError, KeyError, TypeError, ValueError) as exc:
            raise HTTPException(422, "Invalid scan evidence.") from exc
        return {"ingested": len(findings), "findings": [_serialize_finding(s, f, orch=o) for f in findings]}

    @app.post("/api/findings/{finding_id}/investigate", dependencies=[Depends(require_api_token)])
    async def investigate(
        finding_id: str,
        o: Orchestrator = Depends(get_orch),
        s: Store = Depends(get_store),
    ) -> dict[str, Any]:
        f = await o.run_investigation(finding_id)
        return _serialize_finding(s, f, full=True, orch=o)

    @app.post("/api/findings/{finding_id}/remediate/restore")
    async def remediate_restore(
        finding_id: str,
        body: DecisionRequest,
        auth_actor: str | None = Depends(require_api_token),
        o: Orchestrator = Depends(get_orch),
        s: Store = Depends(get_store),
    ) -> dict[str, Any]:
        f = await o.decide_restore(
            finding_id,
            decided_by=auth_actor or "local-engineer",
            rationale=body.rationale,
            expected_fingerprint=body.expected_fingerprint,
        )
        return _serialize_finding(s, f, full=True, orch=o)

    @app.get("/api/remediations/history", dependencies=[Depends(require_api_token)])
    def remediation_history(s: Store = Depends(get_store)):
        return s.remediation_history()

    @app.post("/api/remediations/restore-workspace")
    async def restore_workspace(
        body: RestoreBatchRequest,
        auth_actor: str | None = Depends(require_api_token),
        o: Orchestrator = Depends(get_orch),
    ) -> dict[str, Any]:
        findings, remediation = await o.restore_workspace(
            body.selections,
            body.rationale,
            decided_by=auth_actor or "local-engineer",
            targeted=body.targeted,
        )
        return {"finding_ids": [finding.id for finding in findings], "remediation": _serialize_remediation(remediation)}

    @app.get("/api/remediations/{remediation_id}/apply-review")
    async def restore_apply_review(
        remediation_id: str,
        _: str = Depends(require_engineer_session),
        o: Orchestrator = Depends(get_orch),
    ) -> dict[str, Any]:
        rem = await o.refresh_workspace_restore(remediation_id)
        review = await load_review(o._central_gh(), rem)
        return {"review": review, "reviewed_manifest_sha": hashlib.sha256(canonical_json(review)).hexdigest()}

    @app.post("/api/remediations/{remediation_id}/approve-apply")
    async def approve_restore_apply(
        remediation_id: str,
        body: ApproveRestoreApply,
        actor: str = Depends(require_engineer_session),
        o: Orchestrator = Depends(get_orch),
        s: Store = Depends(get_store),
    ) -> dict[str, Any]:
        rem = await o.refresh_workspace_restore(remediation_id)
        finding = s.get_finding(rem.finding_id)
        target = o._verified_target_for(finding) if finding else None
        reviewed = json.loads(rem.policy_result_json or "{}").get("restore_ci", {}).get("reviewed_identity")
        if not finding or not target or o.reviewed_identity(finding, target) != reviewed:
            raise HTTPException(409, REVIEW_CHANGED)
        receipt = await issue_receipt(cfg, o._central_gh(), rem, actor, body.reviewed_manifest_sha)
        s.record_audit(rem.finding_id, "restore_apply_approved", "Engineer approved the gated restore plan.",
                       actor=actor, details={"correlation_id": rem.correlation_id,
                                             "reviewed_manifest_sha": body.reviewed_manifest_sha})
        return receipt

    @app.get("/api/remediations/{remediation_id}/refresh", dependencies=[Depends(require_api_token)])
    async def refresh_workspace_restore(remediation_id: str, o: Orchestrator = Depends(get_orch)) -> dict[str, Any] | None:
        return _serialize_remediation(await o.refresh_workspace_restore(remediation_id))

    @app.get("/api/remediations/{remediation_id}/pr-status", dependencies=[Depends(require_api_token)])
    async def remediation_pr_status(remediation_id: str, o: Orchestrator = Depends(get_orch)) -> dict[str, Any]:
        return await o.get_remediation_pr_status(remediation_id)

    @app.post("/api/remediations/{remediation_id}/revise")
    async def revise_remediation(
        remediation_id: str,
        body: RevisionRequest,
        auth_actor: str | None = Depends(require_api_token),
        o: Orchestrator = Depends(get_orch),
        s: Store = Depends(get_store),
    ) -> dict[str, Any]:
        payload = body.model_dump()
        payload["decided_by"] = auth_actor or "local-engineer"
        result = await o.revise_pr(remediation_id, **payload)
        return {**result, "finding": _serialize_finding(s, result["finding"], full=True, orch=o)}

    @app.get("/api/remediations/{remediation_id}/consumers", dependencies=[Depends(require_api_token)])
    async def remediation_consumers(remediation_id: str, o: Orchestrator = Depends(get_orch)) -> dict[str, Any]:
        return await o.get_remediation_consumers(remediation_id)

    @app.post("/api/remediations/{remediation_id}/consumer-approvals")
    async def approve_remediation_consumers(
        remediation_id: str,
        body: ConsumerApprovalsRequest,
        auth_actor: str | None = Depends(require_api_token),
        o: Orchestrator = Depends(get_orch),
    ) -> dict[str, Any]:
        result = await o.approve_consumers(
            remediation_id,
            decided_by=_resolve_actor(auth_actor, body.decided_by),
            rationale=body.rationale,
            expected_head_sha=body.expected_head_sha,
            expected_base_sha=body.expected_base_sha,
            approvals=[item.model_dump() for item in body.approvals],
        )
        return {"remediation": _serialize_remediation(result["remediation"]), "consumers": result["consumers"],
                "message": result["message"]}

    @app.post("/api/remediations/{remediation_id}/reapprove")
    async def reapprove_remediation(
        remediation_id: str,
        body: ReapproveRequest,
        auth_actor: str | None = Depends(require_api_token),
        o: Orchestrator = Depends(get_orch),
        s: Store = Depends(get_store),
    ) -> dict[str, Any]:
        result = await o.reapprove_pr_revision(
            remediation_id,
            decided_by=auth_actor or "local-engineer",
            rationale=body.rationale,
            expected_head_sha=body.expected_head_sha,
            expected_base_sha=body.expected_base_sha,
        )
        finding = result.get("finding")
        return {
            "remediation": _serialize_remediation(result["remediation"]),
            "finding": _serialize_finding(s, finding, full=True, orch=o) if finding else None,
            "message": result["message"],
        }

    @app.post("/api/findings/{finding_id}/remediate/update-iac")
    async def remediate_update_iac(
        finding_id: str,
        body: DecisionRequest,
        auth_actor: str | None = Depends(require_api_token),
        o: Orchestrator = Depends(get_orch),
        s: Store = Depends(get_store),
    ) -> dict[str, Any]:
        f = await o.decide_update_iac(
            finding_id,
            decided_by=auth_actor or "local-engineer",
            rationale=body.rationale,
            expected_fingerprint=body.expected_fingerprint,
            engineer_prompt=body.engineer_prompt,
            extra_instructions=body.extra_instructions,
            adoption_paths=body.adoption_paths,
            approved_companions=body.approved_companions,
            acknowledged_high_risk=body.acknowledged_high_risk,
            request_id=body.request_id,
        )
        return _serialize_finding(s, f, full=True, orch=o)

    @app.post("/api/findings/{finding_id}/remediate/update-terraform")
    async def remediate_update_terraform(
        finding_id: str,
        body: DecisionRequest,
        auth_actor: str | None = Depends(require_api_token),
        o: Orchestrator = Depends(get_orch),
        s: Store = Depends(get_store),
    ) -> dict[str, Any]:
        f = await o.decide_update_terraform(
            finding_id,
            decided_by=auth_actor or "local-engineer",
            rationale=body.rationale,
            expected_fingerprint=body.expected_fingerprint,
            engineer_prompt=body.engineer_prompt,
            extra_instructions=body.extra_instructions,
            adoption_paths=body.adoption_paths,
            approved_companions=body.approved_companions,
            acknowledged_high_risk=body.acknowledged_high_risk,
            request_id=body.request_id,
        )
        return _serialize_finding(s, f, full=True, orch=o)

    @app.get("/api/findings/{finding_id}/patch-operation", dependencies=[Depends(require_api_token)])
    def patch_operation_status(finding_id: str, o: Orchestrator = Depends(get_orch), s: Store = Depends(get_store)):
        from .services.operations import scope, revision
        finding = s.get_finding(finding_id)
        if not finding:
            raise HTTPException(404, "Finding not found.")
        _, document = o.operations.read(scope(finding))
        operation = document.get("operation")
        if not operation:
            return None
        return {"remediation_id": operation["id"], "phase": operation["phase"],
                "stale": document.get("resolved", False) or document.get("conflicted", False) or operation["revision"] != document.get("revision")
                         or revision(finding) != document.get("revision"),
                "branch": operation["remediation"].get("branch_name"), "pr": operation.get("receipt"),
                "error": operation.get("error")}

    @app.post("/api/findings/{finding_id}/reconcile")
    async def reconcile_finding(
        finding_id: str,
        body: ExecuteDecisionSurfaceRequest,
        auth_actor: str | None = Depends(require_api_token),
        o: Orchestrator = Depends(get_orch),
        s: Store = Depends(get_store),
    ) -> dict[str, Any]:
        actor = auth_actor or "local-engineer"
        result = await o.execute_decision_plan(finding_id, body.model_copy(update={"decided_by": actor}))
        return {**result, "finding": _serialize_finding(s, result["finding"], full=True, orch=o)}

    @app.post("/api/findings/{finding_id}/verify", dependencies=[Depends(require_api_token)])
    async def verify_finding(
        finding_id: str,
        body: VerifyRequest,
        o: Orchestrator = Depends(get_orch),
        s: Store = Depends(get_store),
    ) -> dict[str, Any]:
        f = await o.verify_finding(finding_id, plan=body.plan)
        return _serialize_finding(s, f, full=True, orch=o)

    @app.get("/api/findings/{finding_id}/audit", dependencies=[Depends(require_api_token)])
    def list_audit(finding_id: str, s: Store = Depends(get_store)) -> list[dict[str, Any]]:
        if not s.get_finding(finding_id):
            raise HTTPException(status_code=404, detail="Finding not found")
        return [_serialize_audit(a) for a in s.list_audit(finding_id)]

    # Serve compiled React SPA when frontend/dist exists (used in Docker / AWS deployment)
    frontend_dist = Path(__file__).resolve().parent.parent.parent / "frontend" / "dist"
    if frontend_dist.is_dir():
        assets_dir = frontend_dist / "assets"
        if assets_dir.is_dir():
            app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="assets")

        icon_dir = frontend_dist / "aws-icons"
        if icon_dir.is_dir():
            app.mount("/aws-icons", StaticFiles(directory=str(icon_dir)), name="aws-icons")

        @app.get("/", include_in_schema=False)
        def serve_spa_index():
            return FileResponse(str(frontend_dist / "index.html"))

    return app


app = create_app()


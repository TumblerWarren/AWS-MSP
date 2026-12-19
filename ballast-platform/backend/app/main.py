"""FastAPI application entrypoint for Ballast MVP 1."""

from __future__ import annotations

import asyncio

import hmac
import json
import os
import secrets
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import httpx
from fastapi import BackgroundTasks, Body, Depends, FastAPI, Header, HTTPException, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from .config import BEDROCK_MODELS, PATCHER_MODELS, Settings, get_settings

from .services.github_client import GitHubError
from .models import (
    AuditEvent,
    DecisionRequest,
    DiscoveryRunRequest,
    ExecuteDecisionSurfaceRequest,
    Finding,
    IngestPlanRequest,
    Investigation,
    ModelTrace,
    RevisionRequest,
    Remediation,
    RestoreBatchRequest,
    TriggerScanRequest,
    UnmanagedDecisionRequest,
    UpdateCredentialsRequest,
    UpdateModelsRequest,
    VerifyRequest,
)
from .models import RepositoryDecisionRequest
from .services.a2ui_compiler import compile_decision_surface
from .services.aws_session import aws_credential_mode, has_aws_credentials
from .services import discovery
from .services.orchestrator import Orchestrator
from .services import state_observations as state_obs
from .services.scan_evidence import normalize_typed_evidence
from .store import Store


def _serialize_changes(f: Finding) -> dict[str, Any]:
    """Attribute diffs go in ``changes`` (always a list). Unmanaged-resource evidence goes in ``unmanaged``."""
    try:
        raw = json.loads(f.changes_json or "[]")
    except ValueError:
        raw = []
    if isinstance(raw, dict):
        return {"changes": [], "unmanaged": raw}
    return {"changes": raw if isinstance(raw, list) else []}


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
        "edit_plan": json.loads(rem.edit_plan_json) if rem.edit_plan_json else None,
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
        **_serialize_changes(f),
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
        base["redacted_plan"] = normalize_typed_evidence(plan, trusted_runner=True).to_dict()
        base["changeset"] = normalize_typed_evidence(typed, trusted_runner=True).to_dict() if typed else {}
        base["change_attribution"] = json.loads(f.change_attribution_json) if f.change_attribution_json else None
        base["investigations"] = [_serialize_investigation(i) for i in invs]
        base["remediations"] = [_serialize_remediation(r) for r in rems]
        base["audit_events"] = [_serialize_audit(a) for a in store.list_audit(f.id)]
        target = orch._verified_target_for(f) if orch else store.find_verified_target(target_id=f.target_id, repo=f.repo, root_dir=f.root_dir, workspace=f.workspace)
        providers = (target or {}).get("provider_roles") or ((target or {}).get("engine_config") or {}).get("provider_roles") or {}
        base["restore_unavailable_reason"] = ("Set the apply role your repository's pipeline uses to enable Restore AWS"
            if target and (not target.get("apply_role_arn") or any(not r.get("apply_role_arn") for r in providers.values())) else "")
        base["decision_surface"] = compile_decision_surface(f, report_payload)
        # A notice, never a finding: it explains why this target's state moved and has no decision of its own.
        base["state_notice"] = state_obs.notice_for(
            store.latest_state_observation(f.target_id or f"{f.repo.lower()}:{f.root_dir}:{f.workspace}")
        )
    return base


class LoginRequest(BaseModel):
    username: str
    password: str


def create_app(settings: Settings | None = None) -> FastAPI:
    cfg = settings or get_settings()
    store = Store(cfg.database_url)
    orch = Orchestrator(store, cfg)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        if not cfg.api_token.strip() and not cfg.allow_insecure_local:
            raise RuntimeError(
                "BALLAST_API_TOKEN must be configured before starting Ballast "
                "(or set BALLAST_ALLOW_INSECURE_LOCAL=true for local development)."
            )
        if cfg.agent_token.strip() and hmac.compare_digest(cfg.agent_token.strip().encode(), cfg.api_token.strip().encode()):
            raise RuntimeError("BALLAST_AGENT_TOKEN must be distinct from BALLAST_API_TOKEN.")
        store.init_db()
        from .services.repository_decisions import RepositoryDecisions
        from .services.onboarding_verification import VerificationReconciler
        watchers = [asyncio.create_task(RepositoryDecisions(orch).watch()),
                    asyncio.create_task(VerificationReconciler(cfg, store).watch())]
        try:
            yield
        finally:
            for watcher in watchers:
                watcher.cancel()
            for watcher in watchers:
                try:
                    await watcher
                except asyncio.CancelledError:
                    pass

    app = FastAPI(title="Ballast Drift Investigation & Reconciliation API", version="0.1.0", lifespan=lifespan)
    # Opens the read-only AWS session of an account and region for discovery. None: ``readonly_session``. Tests set a stub.
    app.state.discovery_session_factory = None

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

    def require_idle_repository(finding_id: str) -> None:
        finding = store.get_finding(finding_id)
        if finding:
            active = next((b for b in store.list_repository_batches(finding.repo) if b.active_repo), None)
            if active:
                raise HTTPException(409, {"message": "Repository fix already running or waiting", "batch_id": active.id})

    session_cookie = "ballast_session"
    session_lifetime = 12 * 60 * 60

    def sign_session(payload: str) -> str:
        message = f"ballast-ui-session:{cfg.login_username}:{payload}".encode()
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
            raise HTTPException(status_code=403, detail="Open Ballast directly to sign in or change settings.")

    def require_api_token(
        request: Request,
        authorization: str | None = Header(default=None),
        x_ballast_token: str | None = Header(default=None),
    ) -> str | None:
        expected = cfg.api_token.strip()
        if not expected:
            if cfg.allow_insecure_local:
                return None
            raise HTTPException(
                status_code=503,
                detail="Configure BALLAST_API_TOKEN or set BALLAST_ALLOW_INSECURE_LOCAL=true.",
            )
        supplied = ""
        if authorization and authorization.lower().startswith("bearer "):
            supplied = authorization[7:].strip()
        elif x_ballast_token:
            supplied = x_ballast_token.strip()
        if hmac.compare_digest(supplied.encode(), expected.encode()):
            return "api-token"
        if has_session(request):
            if request.method not in ("GET", "HEAD", "OPTIONS"):
                check_browser_origin(request)
            return cfg.login_username
        raise HTTPException(status_code=401, detail="Sign in to Ballast to continue.")

    def engineer_session_actor(request: Request) -> str | None:
        """The signed-in engineer, or None. A bearer token or an unauthenticated local call is not a session.

        Selecting Restore AWS writes the authorization that lets the runner apply. Only a signed-in session
        can produce it. The agent token never reaches this code: it is not accepted by ``require_api_token``.
        """
        return cfg.login_username if cfg.api_token.strip() and has_session(request) else None

    def require_agent_token(authorization: str | None = Header(default=None)) -> None:
        expected = cfg.agent_token.strip()
        if not expected or hmac.compare_digest(expected.encode(), cfg.api_token.strip().encode()):
            if cfg.allow_insecure_local and not expected and not cfg.api_token.strip():
                return
            raise HTTPException(403, "Configure a distinct BALLAST_AGENT_TOKEN for invocation access. Approvals require an engineer.")
        supplied = authorization[7:].strip() if authorization and authorization.lower().startswith("bearer ") else ""
        if not hmac.compare_digest(supplied.encode(), expected.encode()):
            raise HTTPException(401, "A valid BALLAST_AGENT_TOKEN bearer credential is required.")

    from .services import onboarding, onboarding_checklist, onboarding_prerequisites, onboarding_verification

    def require_onboarding_auth(request: Request, _: None = Depends(require_api_token)) -> None:
        if not cfg.api_token.strip():
            raise HTTPException(403, "Configure Ballast authentication before onboarding repositories.")

    def require_prerequisites_auth(request: Request) -> None:
        if cfg.api_token.strip():
            require_api_token(request, request.headers.get("authorization"), request.headers.get("x-ballast-token"))

    app.include_router(
        onboarding_prerequisites.router(cfg, store), dependencies=[Depends(require_prerequisites_auth)],
    )

    for registry_router in (onboarding.router, onboarding_verification.router, onboarding_checklist.router):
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
        if action in ("update_terraform", "update_iac", "restore", "approve", "reconcile"):
            raise HTTPException(403, "Selecting Restore AWS, Update IaC or Defer requires an authenticated engineer.")
        if action == "ingest_and_investigate":
            if not cfg.allow_insecure_local or cfg.api_token.strip() or cfg.agent_token.strip():
                raise HTTPException(403, "Use authenticated scan ingestion before requesting investigation.")
            findings = o.ingest_plan(payload.get("plan") or {}, payload.get("meta") or {})
            results = []
            for finding in findings:
                finding = await o.run_investigation(finding.id)
                results.append(result(finding))
            return {"action": action, "count": len(results), "findings": results}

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
                    detail="Cannot change github_repo when BALLAST_CENTRAL_RUNNER_REPO is unset.",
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
        from .services.repository_decisions import RepositoryDecisions
        await RepositoryDecisions(o).advance()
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
        await o.retry_attributions()  # CloudTrail lags: attribute again what came back empty (capped, never raises)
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

    @app.post("/api/findings/{finding_id}/attribution", dependencies=[Depends(require_api_token)])
    async def refresh_attribution(
        finding_id: str,
        o: Orchestrator = Depends(get_orch),
        s: Store = Depends(get_store),
    ) -> dict[str, Any]:
        f = await o.refresh_attribution(finding_id)
        return _serialize_finding(s, f, full=True, orch=o)

    @app.post("/api/findings/{finding_id}/remediate/restore")
    async def remediate_restore(
        finding_id: str,
        body: DecisionRequest,
        request: Request,
        auth_actor: str | None = Depends(require_api_token),
        o: Orchestrator = Depends(get_orch),
        s: Store = Depends(get_store),
    ) -> dict[str, Any]:
        require_idle_repository(finding_id)
        f = await o.decide_restore(
            finding_id,
            decided_by=auth_actor or "local-engineer",
            rationale=body.rationale,
            expected_fingerprint=body.expected_fingerprint,
            authorized_by=engineer_session_actor(request),
        )
        return _serialize_finding(s, f, full=True, orch=o)

    @app.get("/api/remediations/history", dependencies=[Depends(require_api_token)])
    def remediation_history(s: Store = Depends(get_store)):
        return s.remediation_history()

    @app.post("/api/remediations/restore-workspace")
    async def restore_workspace(
        body: RestoreBatchRequest,
        request: Request,
        auth_actor: str | None = Depends(require_api_token),
        o: Orchestrator = Depends(get_orch),
    ) -> dict[str, Any]:
        for selection in body.selections:
            require_idle_repository(selection.finding_id)
        findings, remediation = await o.restore_workspace(
            body.selections,
            body.rationale,
            decided_by=auth_actor or "local-engineer",
            targeted=body.targeted,
            authorized_by=engineer_session_actor(request),
        )
        return {"finding_ids": [finding.id for finding in findings], "remediation": _serialize_remediation(remediation)}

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

    @app.post("/api/remediations/{remediation_id}/rerun-gate")
    async def rerun_remediation_gate(
        remediation_id: str,
        auth_actor: str | None = Depends(require_api_token),
        o: Orchestrator = Depends(get_orch),
        s: Store = Depends(get_store),
    ) -> dict[str, Any]:
        """Run the policy gate again for the live PR head and base. This is not an approval."""
        result = await o.rerun_pr_gate(remediation_id, decided_by=auth_actor or "local-engineer")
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
        require_idle_repository(finding_id)
        f = await o.decide_update_iac(
            finding_id,
            decided_by=auth_actor or "local-engineer",
            rationale=body.rationale,
            expected_fingerprint=body.expected_fingerprint,
            engineer_prompt=body.engineer_prompt,
            extra_instructions=body.extra_instructions,
            adoption_paths=body.adoption_paths,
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
        require_idle_repository(finding_id)
        f = await o.decide_update_terraform(
            finding_id,
            decided_by=auth_actor or "local-engineer",
            rationale=body.rationale,
            expected_fingerprint=body.expected_fingerprint,
            engineer_prompt=body.engineer_prompt,
            extra_instructions=body.extra_instructions,
            adoption_paths=body.adoption_paths,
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

    @app.get("/api/repositories/{owner}/{repo}/decisions", dependencies=[Depends(require_api_token)])
    def repository_decisions(owner: str, repo: str, o: Orchestrator = Depends(get_orch)):
        from .services.repository_decisions import RepositoryDecisions
        return RepositoryDecisions(o).view(f"{owner}/{repo}")

    @app.post("/api/repositories/{owner}/{repo}/decisions")
    async def submit_repository_decisions(owner: str, repo: str, request: Request,
        body: RepositoryDecisionRequest, auth_actor: str | None = Depends(require_api_token),
        o: Orchestrator = Depends(get_orch)):
        from .services.repository_decisions import RepositoryDecisions
        return await RepositoryDecisions(o).submit(f"{owner}/{repo}", body,
            auth_actor or "local-engineer", engineer_session_actor(request))

    @app.post("/api/repositories/{owner}/{repo}/decisions/{batch_id}/cancel")
    async def cancel_repository_decisions(owner: str, repo: str, batch_id: str,
        auth_actor: str | None = Depends(require_api_token), o: Orchestrator = Depends(get_orch)):
        from .services.repository_decisions import RepositoryDecisions
        return RepositoryDecisions(o).cancel(f"{owner}/{repo}", batch_id, auth_actor or "local-engineer")

    @app.post("/api/findings/{finding_id}/reconcile")
    async def reconcile_finding(
        finding_id: str,
        body: ExecuteDecisionSurfaceRequest,
        request: Request,
        auth_actor: str | None = Depends(require_api_token),
        o: Orchestrator = Depends(get_orch),
        s: Store = Depends(get_store),
    ) -> dict[str, Any]:
        actor = auth_actor or "local-engineer"
        result = await o.execute_decision_plan(
            finding_id, body.model_copy(update={"decided_by": actor}), authorized_by=engineer_session_actor(request),
        )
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

    @app.get("/api/targets/{target_id}/state-history", dependencies=[Depends(require_api_token)])
    def target_state_history(target_id: str, limit: int = 50, s: Store = Depends(get_store)) -> dict[str, Any]:
        history = s.list_state_observations(target_id, limit=max(1, min(limit, 500)))
        if not history and not s.get_target(target_id):
            raise HTTPException(status_code=404, detail="Target not found")
        return {
            "target_id": target_id,
            "notice": state_obs.notice_for(history[0] if history else None),
            "history": [state_obs.serialize(row) for row in history],
        }

    # --- Unmanaged-resource discovery ---
    def cleanup_adopted_import(finding: Finding) -> None:
        """Runs in the discovery worker thread when a run resolves a finding as adopted. The method never raises."""
        asyncio.run(orch.cleanup_adopted_import(finding.id))

    @app.post("/api/discovery/run", dependencies=[Depends(require_api_token)])
    def start_discovery(
        background: BackgroundTasks, body: DiscoveryRunRequest | None = None, s: Store = Depends(get_store),
    ) -> dict[str, Any]:
        scope = (body or DiscoveryRunRequest()).model_dump()
        if (scope["account_id"] or scope["region"]) and not discovery.resolve_scopes(
            cfg, discovery.active_targets(s), scope["account_id"], scope["region"]
        ):
            raise HTTPException(422, "No active target deploys into that account and region.")
        run = discovery.start_run(s, scope)
        if run is None:
            active = s.get_active_discovery_run()
            raise HTTPException(409, {"message": "A discovery run is already active", "run_id": active.id if active else None})
        background.add_task(
            discovery.execute_run, s, cfg, run.id, scope, session_factory=app.state.discovery_session_factory,
            on_adopted=cleanup_adopted_import,
        )
        return {"run_id": run.id}

    @app.get("/api/discovery/runs", dependencies=[Depends(require_api_token)])
    def list_discovery_runs(s: Store = Depends(get_store)) -> list[dict[str, Any]]:
        return [discovery.serialize_run(run) for run in s.list_discovery_runs()]

    @app.get("/api/discovery/runs/{run_id}", dependencies=[Depends(require_api_token)])
    def get_discovery_run(run_id: str, s: Store = Depends(get_store)) -> dict[str, Any]:
        run = s.get_discovery_run(run_id)
        if not run:
            raise HTTPException(404, "Discovery run not found")
        return discovery.serialize_run(run)

    @app.get("/api/discovery/ignores", dependencies=[Depends(require_api_token)])
    def list_discovery_ignores(include_expired: bool = False, s: Store = Depends(get_store)) -> list[dict[str, Any]]:
        return [discovery.serialize_ignore(i) for i in s.list_discovery_ignores(include_expired=include_expired)]

    @app.delete("/api/discovery/ignores/{ignore_id}", dependencies=[Depends(require_api_token)])
    def delete_discovery_ignore(ignore_id: str, s: Store = Depends(get_store)) -> dict[str, Any]:
        if not s.delete_discovery_ignore(ignore_id):
            raise HTTPException(404, "Discovery ignore not found")
        return {"deleted": ignore_id}

    async def ignore_unmanaged(finding: Finding, body: UnmanagedDecisionRequest, actor: str) -> dict[str, Any]:
        if finding.status == "resolved":
            prior = discovery.prior_ignore(store, finding, body.request_id)
            if not prior:
                raise HTTPException(409, "This finding is already resolved.")
            ignore = prior
        else:
            try:
                ignore = discovery.ignore_finding(
                    store, finding, actor=actor, reason=body.reason, expires_at=body.expires_at, request_id=body.request_id,
                )
            except ValueError as exc:
                raise HTTPException(422, str(exc)) from None
        return {"finding": _serialize_finding(store, store.get_finding(finding.id) or finding, full=True, orch=orch),
                "ignore": discovery.serialize_ignore(ignore)}

    async def adopt_unmanaged(finding: Finding, body: UnmanagedDecisionRequest, actor: str) -> dict[str, Any]:
        if not body.target_id or not body.address:
            raise HTTPException(422, "Adopt needs a target_id and a Terraform address.")
        result = await orch.adopt_unmanaged(
            finding.id, target_id=body.target_id, address=body.address, request_id=body.request_id, actor=actor,
        )
        latest = store.get_finding(finding.id) or finding
        return {**result, "finding": _serialize_finding(store, latest, full=True, orch=orch)}

    #: One handler per decision, each ``(finding, body, actor) -> response``. Adopt plugs in here.
    unmanaged_decisions = {"ignore": ignore_unmanaged, "adopt": adopt_unmanaged}

    @app.post("/api/findings/{finding_id}/unmanaged-decision")
    async def unmanaged_decision(
        finding_id: str, body: UnmanagedDecisionRequest, auth_actor: str | None = Depends(require_api_token),
        s: Store = Depends(get_store),
    ) -> dict[str, Any]:
        finding = s.get_finding(finding_id)
        if not finding:
            raise HTTPException(404, "Finding not found")
        if finding.drift_kind != discovery.DRIFT_KIND:
            raise HTTPException(409, "Only findings of unmanaged resources take this decision.")
        return await unmanaged_decisions[body.decision](finding, body, auth_actor or "local-engineer")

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

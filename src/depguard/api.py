"""DepGuard FastAPI entrypoint with Sentry SDK 3.x distributed Agent Tracing."""

from __future__ import annotations

import os
import uuid
from typing import Any

import sentry_sdk
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from depguard.agents import UpgradePlan, run_depguard_followup, run_depguard_turn1
from depguard.telemetry import init_telemetry

init_telemetry()

app = FastAPI(
    title="DepGuard",
    version="0.1.0",
    description="Multi-agent Python dependency upgrade planner instrumented with Sentry Agent Tracing",
)



@app.exception_handler(Exception)
async def unhandled_error(request: Request, exc: Exception) -> JSONResponse:
    """Expose the failure type to API clients; Starlette re-raises afterwards, so Sentry still captures it."""
    return JSONResponse(status_code=500, content={"error_type": type(exc).__name__, "message": str(exc)[:500]})


# In-memory multi-turn conversation history store keyed by conversation_id
_CONVERSATION_HISTORIES: dict[str, dict[str, Any]] = {}


class PlanRequest(BaseModel):
    manifest: str = Field(..., min_length=1, description="requirements.txt style dependency manifest")
    python_version: str = Field(default="3.11", description="Target Python runtime version, e.g. '3.11'")
    goal: str = Field(default="Audit vulnerabilities and plan a safe upgrade.")
    model: str = Field(default="gpt-oss:20b")
    conversation_id: str | None = None
    user_id: str = Field(default="dev_01")
    username: str = Field(default="depguard-user")


class PlanResponse(BaseModel):
    conversation_id: str
    trace_id: str
    model: str
    evidence_brief: str
    plan: UpgradePlan


class FollowupRequest(BaseModel):
    conversation_id: str
    question: str = Field(..., min_length=1)
    model: str | None = None
    user_id: str = Field(default="dev_01")
    username: str = Field(default="depguard-user")


class FollowupResponse(BaseModel):
    conversation_id: str
    trace_id: str
    model: str
    answer: str


@app.get("/health")
async def health() -> dict[str, str]:
    sentry_sdk.logger.info("DepGuard health check requested")
    return {"status": "ok", "service": "depguard", "version": app.version}


@app.post("/api/plan", response_model=PlanResponse)
async def create_upgrade_plan(req: PlanRequest) -> PlanResponse:
    mcp_url = os.environ.get("DEPGUARD_MCP_URL", "http://127.0.0.1:8765/mcp").strip()
    conv_id = req.conversation_id or f"conv_{uuid.uuid4().hex[:16]}"

    sentry_sdk.set_user({"id": req.user_id, "username": req.username})
    sentry_sdk.ai.set_conversation_id(conv_id)

    current_span = sentry_sdk.get_current_span()
    trace_id = current_span.trace_id if current_span else ""

    evidence_brief, plan, history = await run_depguard_turn1(
        manifest_text=req.manifest,
        python_version=req.python_version,
        goal=req.goal,
        mcp_url=mcp_url,
        model_name=req.model,
    )

    _CONVERSATION_HISTORIES[conv_id] = {
        "history": history,
        "model": req.model,
    }

    return PlanResponse(
        conversation_id=conv_id,
        trace_id=trace_id,
        model=req.model,
        evidence_brief=evidence_brief,
        plan=plan,
    )


@app.post("/api/followup", response_model=FollowupResponse)
async def plan_followup(req: FollowupRequest) -> FollowupResponse:
    session = _CONVERSATION_HISTORIES.get(req.conversation_id)
    if session is None:
        raise HTTPException(status_code=404, detail=f"Unknown conversation_id: {req.conversation_id}")

    model_name = req.model or session["model"]
    sentry_sdk.set_user({"id": req.user_id, "username": req.username})
    sentry_sdk.ai.set_conversation_id(req.conversation_id)

    current_span = sentry_sdk.get_current_span()
    trace_id = current_span.trace_id if current_span else ""

    answer = await run_depguard_followup(
        followup_question=req.question,
        message_history=session["history"],
        model_name=model_name,
    )

    return FollowupResponse(
        conversation_id=req.conversation_id,
        trace_id=trace_id,
        model=model_name,
        answer=answer,
    )

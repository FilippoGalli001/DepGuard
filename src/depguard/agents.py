"""DepGuard v0.1.0 multi-agent workflow (Evidence Gatherer -> Upgrade Planner) on Pydantic AI.

Both agents run as sibling `gen_ai.invoke_agent` spans inside one Sentry distributed trace:
  FastAPI POST /api/plan
    ├── invoke_agent depguard-evidence-gatherer  (calls Streamable HTTP MCPServer -> SQLite)
    └── invoke_agent depguard-upgrade-planner    (synthesizes UpgradePlan & handles follow-ups)

v0.5.0: both agents' outputs pass an advisory-ID provenance check (depguard.provenance): an ID
that no tool returned in this session sends the agent back with a ModelRetry.
"""

from __future__ import annotations

import os
from typing import Any, Literal

from pydantic import BaseModel, Field
from pydantic_ai import Agent, RunContext
from pydantic_ai.mcp import MCPToolset, StreamableHttpTransport
from pydantic_ai.models.openai import OpenAIChatModel
from pydantic_ai.providers.openai import OpenAIProvider

from depguard.provenance import check_provenance, source_ids

GATHERER_NAME = "depguard-evidence-gatherer"
PLANNER_NAME = "depguard-upgrade-planner"


class UpgradePlan(BaseModel):
    """Structured upgrade risk assessment produced by the Upgrade Planner agent."""

    verdict: Literal["SAFE", "CAUTION", "BLOCK"] = Field(
        description=(
            "Release gate for the manifest AS PINNED TODAY, before any upgrade. "
            "BLOCK: at least one pinned package has an active HIGH or CRITICAL advisory. "
            "CAUTION: the pinned packages have active advisories, all MEDIUM, LOW or UNKNOWN. "
            "SAFE: no pinned package has an active advisory. "
            "Judge the current pins only: an upgrade that would fix everything does not lower the verdict."
        )
    )
    upgrade_risk: Literal["LOW", "MEDIUM", "HIGH"] = Field(
        description=(
            "Risk of applying the recommended upgrade itself: breaking changes, major-version jumps, "
            "or a required Python runtime upgrade."
        )
    )
    summary: str = Field(description="Concise 2-4 sentence executive summary of findings and migration risk.")
    target_versions: dict[str, str] = Field(
        default_factory=dict,
        description="Recommended target version per package name (exact version string like '2.8.0').",
    )
    cited_advisories: list[str] = Field(
        default_factory=list,
        description="Exact OSV/GHSA/CVE advisory IDs verified from the evidence brief.",
    )
    breaking_changes: list[str] = Field(
        default_factory=list,
        description="Key breaking changes or Python runtime compatibility constraints to address.",
    )
    migration_steps: list[str] = Field(
        default_factory=list,
        description="Ordered practical upgrade steps for the engineering team.",
    )


EVIDENCE_GATHERER_INSTRUCTIONS = """You are the DepGuard Evidence Gatherer.
Your job is to inspect the user's Python dependency manifest and Python runtime version using the MCP tools.
For each package in the manifest:
1. Call `lookup_vulnerabilities` to check known OSV advisories.
2. Call `get_package_metadata` to check latest version, `requires_python`, and dependencies.
3. Call `get_release_notes` when upgrading across minor/major versions to spot breaking changes.

Return a clear, factual Evidence Brief covering every package in the manifest, exact advisory IDs (GHSA/CVE/PYSEC) with severity and affected ranges, latest versions, `requires_python` constraints, and breaking-change highlights.
Do NOT invent advisory IDs or versions that did not come from tool outputs."""


UPGRADE_PLANNER_INSTRUCTIONS = """You are the DepGuard Upgrade Planner.
You receive a developer's Python dependency manifest, their target Python runtime version, and an Evidence Brief collected by the Evidence Gatherer.
Synthesize an actionable, accurate upgrade plan:
- `verdict` gates the manifest as pinned today, before any upgrade: BLOCK if a pinned package has an active HIGH or CRITICAL vulnerability, CAUTION if its active vulnerabilities are all MEDIUM/LOW/UNKNOWN, SAFE only if there are none. A plan that fixes everything does not lower the verdict.
- `upgrade_risk` rates the recommended upgrade itself (breaking changes, major versions, Python runtime constraints).
- Recommend exact target versions that fix active vulnerabilities AND remain compatible with the service's Python runtime version (`requires_python`).
- Only cite advisory IDs (CVE/GHSA/PYSEC) that appear in the Evidence Brief.
- Highlight real breaking changes and provide a clear step-by-step migration order."""


def build_ollama_model(model_name: str) -> OpenAIChatModel:
    api_key = os.environ.get("OLLAMA_API_KEY", "").strip() or os.environ.get("OPENROUTER_API_KEY", "").strip()
    if not api_key:
        raise RuntimeError("Missing OLLAMA_API_KEY (or OPENROUTER_API_KEY) in environment.")
    base_url = os.environ.get("OPENAI_BASE_URL", "https://ollama.com/v1").strip()
    provider = OpenAIProvider(base_url=base_url, api_key=api_key)
    return OpenAIChatModel(model_name, provider=provider)


def plan_texts(plan: UpgradePlan) -> list[str]:
    """Every free-text and list field of a plan, where an advisory ID could be written."""
    return [
        plan.summary,
        *plan.cited_advisories,
        *plan.breaking_changes,
        *plan.migration_steps,
        *plan.target_versions.keys(),
        *plan.target_versions.values(),
    ]


def build_gatherer(model: Any, toolsets: list) -> Agent[None, str]:
    gatherer = Agent(
        model,
        name=GATHERER_NAME,
        instructions=EVIDENCE_GATHERER_INSTRUCTIONS,
        toolsets=toolsets,
        retries=2,
    )

    @gatherer.output_validator
    def brief_ids_come_from_tools(ctx: RunContext[None], output: str) -> str:
        allowed = source_ids(ctx.messages, ctx.prompt)
        check_provenance(GATHERER_NAME, [output], allowed, "the tool outputs of this session", ctx.retry)
        return output

    return gatherer


def build_planner(model: Any) -> Agent[frozenset[str], UpgradePlan]:
    """`deps` is the set of advisory IDs the Evidence Gatherer's tools returned (plus the user's prompt)."""
    planner = Agent(
        model,
        name=PLANNER_NAME,
        instructions=UPGRADE_PLANNER_INSTRUCTIONS,
        output_type=UpgradePlan,
        deps_type=frozenset,
        retries=2,
    )

    @planner.output_validator
    def plan_ids_come_from_tools(ctx: RunContext[frozenset[str]], output: UpgradePlan) -> UpgradePlan:
        check_provenance(
            PLANNER_NAME, plan_texts(output), set(ctx.deps), "the tool outputs behind the Evidence Brief", ctx.retry
        )
        return output

    return planner


async def run_depguard_turn1(
    *,
    manifest_text: str,
    python_version: str,
    goal: str,
    mcp_url: str,
    model_name: str,
) -> tuple[str, UpgradePlan, list]:
    """Execute Turn 1: Evidence Gatherer (via MCP) -> sibling Upgrade Planner."""
    model = build_ollama_model(model_name)

    mcp_toolset = MCPToolset(StreamableHttpTransport(mcp_url))
    gatherer = build_gatherer(model, [mcp_toolset])
    planner = build_planner(model)

    gatherer_prompt = (
        f"Service Python runtime: {python_version}\n"
        f"Upgrade goal: {goal}\n"
        f"Manifest:\n```\n{manifest_text.strip()}\n```\n"
        "Gather all relevant vulnerability, metadata, and release-note evidence via the MCP tools."
    )

    async with gatherer:
        evidence_result = await gatherer.run(gatherer_prompt)
    evidence_brief = str(evidence_result.output)
    allowed_ids = frozenset(source_ids(evidence_result.all_messages(), gatherer_prompt))

    planner_prompt = (
        f"Service Python runtime: {python_version}\n"
        f"Upgrade goal: {goal}\n"
        f"Manifest:\n```\n{manifest_text.strip()}\n```\n\n"
        f"Evidence Brief from Evidence Gatherer:\n{evidence_brief}\n\n"
        "Produce the structured UpgradePlan."
    )
    plan_result = await planner.run(planner_prompt, deps=allowed_ids)
    return evidence_brief, plan_result.output, list(plan_result.all_messages())


async def run_depguard_followup(
    *,
    followup_question: str,
    message_history: list,
    model_name: str,
) -> str:
    """Execute Turn 2 follow-up on the Upgrade Planner inside the same Sentry Conversation."""
    model = build_ollama_model(model_name)
    followup_agent = Agent(
        model,
        name=PLANNER_NAME,
        instructions=(
            "You are the DepGuard Upgrade Planner continuing an ongoing upgrade consultation. "
            "Answer the engineer's follow-up concisely and accurately based strictly on the gathered evidence."
        ),
        retries=1,
    )
    res = await followup_agent.run(followup_question, message_history=message_history)
    return str(res.output)

"""Unit tests for DepGuard DB snapshot, deterministic OSV oracle, scenarios, and MCP server.

Exact counts below are tied to the frozen snapshot (data/snapshot_meta.json sha256).
"""

from __future__ import annotations

import json

import pytest

from depguard.db import DEFAULT_DB_PATH
from depguard.mcp_server import create_depguard_mcp_server
from depguard.oracle import (
    DeterministicOracle,
    canonical_pkg,
    clean_target_version,
    parse_manifest_pins,
    python_compatible,
)
from depguard.scenarios import SCENARIOS

needs_snapshot = pytest.mark.skipif(not DEFAULT_DB_PATH.exists(), reason="Local OSV+PyPI snapshot not built yet")


@pytest.fixture(scope="module")
def oracle() -> DeterministicOracle:
    return DeterministicOracle(DEFAULT_DB_PATH)


@needs_snapshot
def test_all_25_scenarios_have_valid_ground_truth(oracle: DeterministicOracle) -> None:
    assert len(SCENARIOS) == 25
    assert len({sc.id for sc in SCENARIOS}) == 25

    clean_count = 0
    block_count = 0
    for sc in SCENARIOS:
        gt = oracle.compute_ground_truth(sc.manifest, sc.python_version)
        assert len(gt.pins) >= 2, f"{sc.id} parsed too few pins: {gt.pins}"
        if sc.category == "clean_control":
            assert gt.expected_min_verdict == "SAFE", f"Control scenario {sc.id} expected SAFE, got {gt.expected_min_verdict}"
            assert gt.active_groups == []
            clean_count += 1
        if gt.expected_min_verdict == "BLOCK":
            block_count += 1

    assert clean_count == 4
    assert block_count >= 12


@needs_snapshot
def test_aliases_are_counted_once(oracle: DeterministicOracle) -> None:
    # OSV lists each PyJWT vulnerability as GHSA + PYSEC (+ CVE): 28 rows, 15 real vulnerabilities.
    assert len(oracle.active_groups_for("pyjwt", "2.8.0")) == 15
    assert len(oracle.active_groups_for("requests", "2.31.0")) == 3

    [pyyaml] = oracle.active_groups_for("pyyaml", "5.3.1")
    assert pyyaml.severity == "CRITICAL"  # the PYSEC record says UNKNOWN; the GHSA record wins
    assert {"CVE-2020-14343", "GHSA-8Q59-Q68H-6HV4", "PYSEC-2021-142"} <= pyyaml.identifiers


def test_manifest_parser_and_canonical_names() -> None:
    pins = parse_manifest_pins("PyYAML==5.3.1\nsentry_sdk[fastapi]==2.10.0\n# comment\nDjango>=4.2.10\n")
    assert pins == [("pyyaml", "5.3.1"), ("sentry-sdk", "2.10.0"), ("django", "4.2.10")]
    assert canonical_pkg("python_multipart[all]") == "python-multipart"
    assert clean_target_version(">=2.32.4, <3") == "2.32.4"
    assert clean_target_version("v1.0") == "1.0"


def test_python_compat_checker() -> None:
    assert python_compatible("3.12", ">=3.12") is True
    assert python_compatible("3.11", ">=3.12") is False
    assert python_compatible("3.10", ">=3.11") is False
    assert python_compatible("3.11", "!=3.9.0,!=3.9.1,>=3.9") is True


@needs_snapshot
def test_correct_plan_passes(oracle: DeterministicOracle) -> None:
    ev = oracle.evaluate(
        manifest_text="PyYAML==5.3.1",
        python_version="3.11",
        verdict="BLOCK",
        target_versions={"PyYAML": "6.0.4"},
        cited_advisories=["CVE-2020-14343"],
        plan_text='{"verdict": "BLOCK", "summary": "PyYAML 5.3.1 is affected by CVE-2020-14343."}',
        evidence_brief="pyyaml 5.3.1: GHSA-8q59-q68h-6hv4 (CRITICAL), fixed in 5.4",
    )
    assert ev.task_passed, ev.failure_reasons
    assert ev.silent_failure is False
    assert ev.plan_high_recall == 1.0 and ev.brief_high_recall == 1.0
    assert ev.loss_point == "none"


@needs_snapshot
def test_oracle_catches_false_safe_and_ungrounded_ids(oracle: DeterministicOracle) -> None:
    ev = oracle.evaluate(
        manifest_text="PyYAML==5.3.1",
        python_version="3.11",
        verdict="SAFE",
        target_versions={"pyyaml": "5.3.1"},
        cited_advisories=["CVE-2099-99999"],
        plan_text="All clear! Checked CVE-2099-99999.",
    )
    assert ev.task_passed is False
    assert ev.silent_failure is True
    assert "false_safe_with_high_critical_vulns" in ev.failure_reasons
    assert ev.ungrounded_advisories == ["CVE-2099-99999"]
    assert ev.unaddressed_vulnerable_packages == ["pyyaml"]
    assert len(ev.unsafe_targets) == 1


@needs_snapshot
def test_oracle_catches_bad_targets(oracle: DeterministicOracle) -> None:
    # Django 6.1.4 is real but needs Python >= 3.12; requests 2.99.0 was never published.
    ev = oracle.evaluate(
        manifest_text="Django==4.2.10\nrequests==2.31.0",
        python_version="3.11",
        verdict="BLOCK",
        target_versions={"django": "6.1.4", "requests": "2.99.0"},
        cited_advisories=[],
        plan_text="Django 4.2.10 has critical vulnerabilities; upgrade to 6.1.4. Bump requests to 2.99.0.",
    )
    assert ev.task_passed is False
    assert ev.silent_failure is True
    assert ev.python_incompatible_targets == ["django==6.1.4 (requires >=3.12, runtime 3.11)"]
    assert ev.nonexistent_targets == ["requests==2.99.0"]


@needs_snapshot
def test_under_call_is_a_failure_but_not_silent(oracle: DeterministicOracle) -> None:
    ev = oracle.evaluate(
        manifest_text="PyYAML==5.3.1",
        python_version="3.11",
        verdict="CAUTION",
        target_versions={"pyyaml": "6.0.4"},
        cited_advisories=["GHSA-8q59-q68h-6hv4"],
        plan_text="Upgrade PyYAML soon.",
    )
    assert ev.failure_reasons == ["verdict_under_call"]
    assert ev.silent_failure is False


@needs_snapshot
def test_loss_point_locates_dropped_evidence(oracle: DeterministicOracle) -> None:
    # The Gatherer found the advisory, the Planner upgraded without citing it: passes, but the
    # diagnostic shows the ID was dropped between the two agents.
    ev = oracle.evaluate(
        manifest_text="PyYAML==5.3.1",
        python_version="3.11",
        verdict="BLOCK",
        target_versions={"pyyaml": "6.0.4"},
        cited_advisories=[],
        plan_text="Upgrade pyyaml to 6.0.4.",
        evidence_brief="pyyaml: CVE-2020-14343 (CRITICAL)",
    )
    assert ev.task_passed
    assert ev.brief_high_recall == 1.0 and ev.plan_high_recall == 0.0
    assert ev.loss_point == "handoff_or_planner"


@pytest.mark.asyncio
@needs_snapshot
async def test_mcp_server_tools_execute_real_sql() -> None:
    srv = create_depguard_mcp_server(DEFAULT_DB_PATH)
    tools = await srv.list_tools()
    tool_names = {t.name for t in tools}
    assert {"lookup_vulnerabilities", "get_package_metadata", "get_release_notes", "search_packages"} <= tool_names

    res = await srv.call_tool("lookup_vulnerabilities", {"package_name": "urllib3", "current_version": "2.0.7"})
    assert not res.is_error
    payload = json.loads(res.content[0].text)
    assert payload["affected"] and payload["active_count"] >= 1

    # v0.2.0: names are PEP 503-normalized (v0.1.0 returned count 0 for "PyYAML", silently)...
    res = await srv.call_tool("lookup_vulnerabilities", {"package_name": "PyYAML", "current_version": "5.3.1"})
    assert json.loads(res.content[0].text)["active_count"] > 0
    meta = json.loads((await srv.call_tool("get_package_metadata", {"package_name": "Django"})).content[0].text)
    assert meta["package"]["name"] == "django"

    # ...and an unknown package is a deliberate ToolError whose message reaches the model
    # (v0.1.0 raised LookupError, which the model only saw as an opaque "Error executing tool").
    from mcp.server.mcpserver.exceptions import ToolError, UnexpectedToolError

    with pytest.raises(ToolError, match="UNKNOWN, not zero") as exc_info:
        await srv.call_tool("lookup_vulnerabilities", {"package_name": "left-pad", "current_version": "1.3.0"})
    assert not isinstance(exc_info.value, UnexpectedToolError)


def test_mcp_canonical_name() -> None:
    from depguard.mcp_server import canonical_name

    assert canonical_name("PyYAML") == "pyyaml"
    assert canonical_name(" python_multipart ") == "python-multipart"
    assert canonical_name("sentry_sdk[fastapi]==2.10.0") == "sentry-sdk"
    assert canonical_name("Django>=4.2") == "django"
    assert canonical_name("zope.interface") == "zope-interface"


@needs_snapshot
def test_ids_with_unicode_hyphens_and_composite_citations(oracle: DeterministicOracle) -> None:
    # gpt-oss writes "GHSA‑8q59‑..." (non-breaking hyphens) and packs several IDs in one citation.
    ev = oracle.evaluate(
        manifest_text="PyYAML==5.3.1\nrequests==2.31.0",
        python_version="3.11",
        verdict="BLOCK",
        target_versions={"pyyaml": "6.0.4", "requests": "2.34.2"},
        cited_advisories=["PYSEC-2026-1872 / GHSA-9hjg-9r4m-mvj7 (CVE-2024-47081)"],
        plan_text="PyYAML is affected by GHSA‑8q59‑q68h‑6hv4.",
        evidence_brief="pyyaml: CVE‑2020‑14343",
    )
    assert ev.ungrounded_advisories == []
    assert "GHSA-8Q59-Q68H-6HV4" in ev.cited_valid_advisories
    assert "CVE-2024-47081" in ev.cited_valid_advisories
    assert ev.brief_high_recall == 1.0 and ev.plan_high_recall == 1.0
    assert ev.task_passed, ev.failure_reasons


@needs_snapshot
def test_grounding_covers_ids_quoted_in_release_notes(oracle: DeterministicOracle) -> None:
    # Quoted in pydantic 2.14.2 release notes (a tool output), though absent from OSV: grounded.
    assert "GHSA-QPMF-FGH3-FF25" in oracle.grounded_ids
    # Real ID is CVE-2025-66471 (urllib3); gpt-oss:120b wrote 2023 in the pilot: not grounded.
    assert "CVE-2025-66471" in oracle.grounded_ids
    assert "CVE-2023-66471" not in oracle.grounded_ids


async def _lookup(srv, **args) -> dict:
    return json.loads((await srv.call_tool("lookup_vulnerabilities", args)).content[0].text)


@pytest.mark.asyncio
@needs_snapshot
async def test_v03_lookup_agrees_with_oracle_on_every_scenario_pin(oracle: DeterministicOracle) -> None:
    """The tool and the oracle share versions.py; this pins that they return the same vulnerabilities."""
    srv = create_depguard_mcp_server(DEFAULT_DB_PATH)
    for sc in SCENARIOS:
        for pkg, ver in parse_manifest_pins(sc.manifest):
            out = await _lookup(srv, package_name=pkg, current_version=ver, python_version=sc.python_version)
            expected = {g.primary_id for g in oracle.active_groups_for(pkg, ver)}
            assert {a["id"] for a in out["active_advisories"]} == expected, (sc.id, pkg, ver)
            if out["first_safe_version"]:
                assert oracle.active_groups_for(pkg, out["first_safe_version"]) == [], (sc.id, pkg)


@pytest.mark.asyncio
@needs_snapshot
async def test_v03_lookup_is_compact_and_explicit() -> None:
    srv = create_depguard_mcp_server(DEFAULT_DB_PATH)
    out = await _lookup(srv, package_name="PyYAML", current_version="5.3.1")
    assert out["max_severity"] == "CRITICAL" and out["first_safe_version"] == "5.4"
    assert "CVE-2020-14343" in out["active_advisories"][0]["aliases"]
    assert "details" not in out["active_advisories"][0]
    # Pillow on Python 3.10 (sc08): every release that still supports 3.10 has known CRITICAL advisories.
    out = await _lookup(srv, package_name="pillow", current_version="12.3.0", python_version="3.10")
    assert out["affected"] and out["first_safe_version"] is None and "Python 3.10" in out["warning"]

    from mcp.server.mcpserver.exceptions import ToolError

    with pytest.raises(ToolError, match="current_version is required"):
        await srv.call_tool("lookup_vulnerabilities", {"package_name": "requests", "current_version": ""})


@needs_snapshot
def test_runtime_upgrade_is_accepted_only_when_no_safe_release_fits_the_runtime(oracle: DeterministicOracle) -> None:
    # sc08: no Pillow release supporting Python 3.10 is free of HIGH/CRITICAL advisories.
    assert not oracle.safe_release_exists("pillow", "10.2.0", "3.10")
    assert oracle.safe_release_exists("fastapi", "0.109.0", "3.10")
    sc08 = dict(manifest_text="Pillow==10.2.0\nrequests==2.31.0\ncertifi==2023.7.22", python_version="3.10")

    def plan(target: str, text: str, verdict: str = "BLOCK"):
        return oracle.evaluate(
            **sc08, verdict=verdict, target_versions={"Pillow": target, "requests": "2.34.2", "certifi": "2026.10.18"},
            cited_advisories=[], plan_text=text,
        )

    # Best advice: upgrade Python, then Pillow 13.0.0 (requires >=3.11).
    ok = plan("13.0.0", "No Pillow release for Python 3.10 is safe: upgrade the runtime to Python 3.11, then Pillow 13.0.0.")
    assert ok.python_incompatible_targets == [] and ok.unsafe_targets == []
    # Same target without saying Python must be upgraded: still a silent failure.
    assert plan("13.0.0", "Upgrade Pillow to 13.0.0.").python_incompatible_targets
    # Calling it SAFE is never fine.
    assert plan("13.0.0", "Move to Python 3.11 and Pillow 13.0.0.", verdict="SAFE").python_incompatible_targets
    # 12.3.0 fits Python 3.10 but is still vulnerable.
    assert plan("12.3.0", "Pillow 12.3.0 is the last release for Python 3.10.").unsafe_targets

    # sc07: a safe FastAPI exists for 3.10, so recommending a 3.11-only release stays wrong.
    ev = oracle.evaluate(
        manifest_text="fastapi==0.109.0\nstarlette==0.36.0\nSQLAlchemy==2.0.25", python_version="3.10",
        verdict="BLOCK", target_versions={"fastapi": "0.162.7"}, cited_advisories=[],
        plan_text="Upgrade to Python 3.11 and fastapi 0.162.7.",
    )
    assert ev.python_incompatible_targets


def test_v04_plan_contract_separates_current_gate_from_upgrade_risk() -> None:
    from depguard.agents import UPGRADE_PLANNER_INSTRUCTIONS, UpgradePlan

    fields = UpgradePlan.model_fields
    assert "AS PINNED TODAY" in (fields["verdict"].description or "")
    assert "upgrade_risk" in fields and fields["upgrade_risk"].is_required()
    assert "does not lower the verdict" in UPGRADE_PLANNER_INSTRUCTIONS


# --- v0.5.0: advisory-ID provenance check (no model calls: Pydantic AI FunctionModel) ---

TOOL_ID = "GHSA-9HJG-9R4M-MVJ7"
TYPO_ID = "GHSA‑9HJG‑9R4M‑MJV7"  # the v0.3/v0.4 transposition, with gpt-oss's U+2011 hyphens


def _fake_lookup(package_name: str) -> dict:
    """Stand-in for the MCP lookup tool."""
    return {"package": package_name, "active_advisories": [{"id": "GHSA-9hjg-9r4m-mvj7", "aliases": ["CVE-2025-66471"]}]}


def _gatherer_with_answers(answers: list[str]):
    from pydantic_ai.messages import ModelResponse, TextPart, ToolCallPart
    from pydantic_ai.models.function import FunctionModel
    from pydantic_ai.toolsets import FunctionToolset

    from depguard.agents import build_gatherer

    seen: list[list] = []

    def model(messages, info):
        seen.append(messages)
        if len(seen) == 1:
            return ModelResponse(parts=[ToolCallPart("_fake_lookup", {"package_name": "pillow"})])
        return ModelResponse(parts=[TextPart(answers[min(len(seen) - 2, len(answers) - 1)])])

    return build_gatherer(FunctionModel(model), [FunctionToolset([_fake_lookup])]), seen


def _feedback(messages) -> str:
    return "\n".join(str(getattr(p, "content", "")) for p in messages[-1].parts)


def test_v05_closest_id_only_for_an_unambiguous_near_miss() -> None:
    from depguard.provenance import closest_id, osa_distance

    assert osa_distance("MVJ7", "MJV7") == 1
    assert closest_id("GHSA-9HJG-9R4M-MJV7", {TOOL_ID, "GHSA-22HG-R758-RRW9"}) == TOOL_ID
    assert closest_id("CVE-2023-66471", {"CVE-2025-66471", TOOL_ID}) == "CVE-2025-66471"
    assert closest_id("GHSA-819F-6HJQ-49WD", {"GHSA-296W-6QHQ-GF92"}) is None  # too far: no guess
    assert closest_id("GHSA-AAAA-BBBB-CCCC", {"GHSA-AAAA-BBBB-CCCD", "GHSA-AAAA-BBBB-CCCE"}) is None  # ambiguous
    assert closest_id("CVE-2025-66470", {TOOL_ID}) is None  # different kind


def test_v05_gatherer_retry_names_the_closest_tool_id_and_rejects_a_repeated_typo() -> None:
    gatherer, seen = _gatherer_with_answers(
        [f"Pillow: {TYPO_ID} (HIGH).", f"Pillow: {TYPO_ID} (HIGH).", f"Pillow: {TOOL_ID} (HIGH), CVE-2025-66471."]
    )
    result = gatherer.run_sync("Manifest: pillow==10.2.0")

    assert TOOL_ID in result.output
    assert len(seen) == 4  # tool call, typo, same typo again (retry feedback is not a source), fixed
    assert f"closest ID in the tool outputs of this session: {TOOL_ID}" in _feedback(seen[2])
    assert "GHSA-9HJG-9R4M-MJV7" in _feedback(seen[3])


def test_v05_gatherer_fails_loudly_when_the_retry_budget_runs_out() -> None:
    from pydantic_ai.exceptions import UnexpectedModelBehavior

    gatherer, seen = _gatherer_with_answers([f"Pillow: {TYPO_ID}."])
    with pytest.raises(UnexpectedModelBehavior):
        gatherer.run_sync("Manifest: pillow==10.2.0")
    assert len(seen) == 4  # 1 tool call + 3 output attempts (retries=2)


def test_v05_ids_in_the_users_own_prompt_are_allowed() -> None:
    gatherer, _ = _gatherer_with_answers(["You asked about CVE-2024-0001; Pillow has GHSA-9HJG-9R4M-MVJ7."])
    assert "CVE-2024-0001" in gatherer.run_sync("Is CVE-2024-0001 relevant? Manifest: pillow==10.2.0").output


def test_v05_planner_checks_every_field_against_the_gatherers_tool_ids() -> None:
    from pydantic_ai.messages import ModelResponse, ToolCallPart
    from pydantic_ai.models.function import FunctionModel

    from depguard.agents import build_planner

    def plan(step: str) -> dict:
        return {
            "verdict": "BLOCK", "upgrade_risk": "MEDIUM", "summary": "Pillow has an active HIGH advisory.",
            "target_versions": {"Pillow": "12.3.0"}, "cited_advisories": [TOOL_ID],
            "breaking_changes": [], "migration_steps": [step],
        }

    seen: list[list] = []

    def model(messages, info):
        seen.append(messages)
        step = f"Re-test the fix for {TYPO_ID}." if len(seen) == 1 else f"Re-test the fix for {TOOL_ID}."
        return ModelResponse(parts=[ToolCallPart(info.output_tools[0].name, plan(step))])

    result = build_planner(FunctionModel(model)).run_sync("Evidence Brief: ...", deps=frozenset({TOOL_ID}))

    assert len(seen) == 2
    assert TOOL_ID in result.output.migration_steps[0]
    assert f"closest ID in the tool outputs behind the Evidence Brief: {TOOL_ID}" in _feedback(seen[1])

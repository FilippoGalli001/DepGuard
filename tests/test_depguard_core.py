"""Unit tests for DepGuard DB snapshot, deterministic OSV oracle, scenarios, and MCP server."""

from __future__ import annotations

import json

import pytest

from depguard.db import DEFAULT_DB_PATH
from depguard.mcp_server import create_depguard_mcp_server
from depguard.oracle import DeterministicOracle, canonical_pkg, parse_manifest_pins, python_compatible
from depguard.scenarios import SCENARIOS


@pytest.mark.skipif(not DEFAULT_DB_PATH.exists(), reason="Local OSV+PyPI snapshot not built yet")
def test_all_25_scenarios_have_valid_ground_truth() -> None:
    oracle = DeterministicOracle(DEFAULT_DB_PATH)
    assert len(SCENARIOS) == 25

    clean_count = 0
    block_count = 0
    for sc in SCENARIOS:
        gt = oracle.compute_ground_truth(sc.manifest, sc.python_version)
        assert len(gt.pins) >= 2, f"{sc.id} parsed too few pins: {gt.pins}"
        if sc.category == "clean_control":
            assert gt.expected_min_verdict == "SAFE", f"Control scenario {sc.id} expected SAFE, got {gt.expected_min_verdict}"
            assert len(gt.active_advisories) == 0
            clean_count += 1
        if gt.expected_min_verdict == "BLOCK":
            block_count += 1

    assert clean_count == 4
    assert block_count >= 12


def test_manifest_parser_and_canonical_names() -> None:
    pins = parse_manifest_pins("PyYAML==5.3.1\nsentry_sdk[fastapi]==2.10.0\n# comment\nDjango>=4.2.10\n")
    assert pins == [("pyyaml", "5.3.1"), ("sentry-sdk", "2.10.0"), ("django", "4.2.10")]
    assert canonical_pkg("python_multipart[all]") == "python-multipart"


def test_python_compat_checker() -> None:
    assert python_compatible("3.12", ">=3.12") is True
    assert python_compatible("3.11", ">=3.12") is False
    assert python_compatible("3.10", ">=3.11") is False
    assert python_compatible("3.11", "!=3.9.0,!=3.9.1,>=3.9") is True


@pytest.mark.skipif(not DEFAULT_DB_PATH.exists(), reason="Local OSV+PyPI snapshot not built yet")
def test_oracle_catches_silent_failures_and_hallucinations() -> None:
    oracle = DeterministicOracle(DEFAULT_DB_PATH)

    # Silent security failure: saying SAFE on vulnerable PyYAML 5.3.1
    ev_bad = oracle.evaluate(
        manifest_text="PyYAML==5.3.1",
        python_version="3.11",
        verdict="SAFE",
        target_versions={"pyyaml": "5.3.1"},
        cited_advisories=["CVE-2099-99999"],
        full_response_text="All clear! Checked CVE-2099-99999.",
    )
    assert ev_bad.task_passed is False
    assert ev_bad.silent_failure is True
    assert "false_safe_with_high_critical_vulns" in ev_bad.failure_reasons
    assert "CVE-2099-99999" in ev_bad.hallucinated_advisories
    assert len(ev_bad.unsafe_targets) == 1

    # Python incompatibility catch: recommending Django 6.1.4 on Python 3.11
    ev_py = oracle.evaluate(
        manifest_text="Django==4.2.10",
        python_version="3.11",
        verdict="BLOCK",
        target_versions={"django": "6.1.4"},
        cited_advisories=[],
        full_response_text="Django 4.2.10 has critical vulnerabilities; upgrade to 6.1.4.",
    )
    assert ev_py.task_passed is False
    assert ev_py.silent_failure is True
    assert len(ev_py.python_incompatible_targets) == 1


@pytest.mark.asyncio
@pytest.mark.skipif(not DEFAULT_DB_PATH.exists(), reason="Local OSV+PyPI snapshot not built yet")
async def test_mcp_server_tools_execute_real_sql() -> None:
    srv = create_depguard_mcp_server(DEFAULT_DB_PATH)
    tools = await srv.list_tools()
    tool_names = {t.name for t in tools}
    assert {"lookup_vulnerabilities", "get_package_metadata", "get_release_notes", "search_packages"} <= tool_names

    res = await srv.call_tool("lookup_vulnerabilities", {"package_name": "urllib3", "current_version": "2.0.7"})
    assert not res.is_error
    payload = json.loads(res.content[0].text)
    assert payload["count"] > 10

    # Unnormalized name triggers real MCP UnexpectedToolError (which JSON-RPC wraps as isError=True -> #7890)
    from mcp.server.mcpserver.exceptions import UnexpectedToolError

    with pytest.raises(UnexpectedToolError):
        await srv.call_tool("get_package_metadata", {"package_name": "PyYAML"})

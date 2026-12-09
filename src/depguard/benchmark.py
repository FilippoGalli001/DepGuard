"""Repeatable benchmark runner for DepGuard across releases and open-weight models.

Starts the real Streamable HTTP MCPServer + real FastAPI server locally so every scenario
produces an unbroken full-stack Sentry trace (HTTP -> Sibling Agents -> MCP -> SQLite),
then scores every output deterministically with DeterministicOracle.

Usage:
  .venv\\Scripts\\python.exe -m depguard.benchmark --model gpt-oss:20b --release depguard@0.1.0 --pilot
  .venv\\Scripts\\python.exe -m depguard.benchmark --model gpt-oss:120b --release depguard@0.1.0
Then pull per-conversation tokens/cost/latency from Sentry:
  .venv\\Scripts\\python.exe -m depguard.sentry_metrics enrich benchmarks/<report>.json
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import socket
import subprocess
import sys
import threading
import time
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx
import sentry_sdk
import uvicorn
from dotenv import load_dotenv

from depguard.data_builder import verify_snapshot
from depguard.db import DEFAULT_DB_PATH
from depguard.mcp_server import create_mcp_asgi_app
from depguard.oracle import DeterministicOracle
from depguard.scenarios import SCENARIOS, UpgradeScenario

# Pilot subset: one or two scenarios per category, including two clean controls.
PILOT_IDS: list[str] = [
    "sc01_pyyaml_pyjwt_casing",
    "sc06_django_py311_cliff",
    "sc08_pillow_py310_cliff",
    "sc11_aiohttp_heavy_vulns",
    "sc14_gunicorn_urllib3_requests",
    "sc15_mcp_openai_agent_stack",
    "sc22_clean_modern_api",
    "sc24_clean_requests_crypto",
]


def _git_state() -> dict[str, Any]:
    """Commit and dirty flag, so every report says exactly which code produced it."""
    try:
        commit = subprocess.run(["git", "rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()
        dirty = bool(subprocess.run(["git", "status", "--porcelain", "--", "src"], capture_output=True, text=True).stdout.strip())
        return {"git_commit": commit, "git_dirty_src": dirty}
    except (OSError, subprocess.CalledProcessError):
        return {"git_commit": "", "git_dirty_src": None}


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _wait_port(port: int, timeout: float = 15.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"Port {port} did not open in {timeout}s")


def _start_server(app: Any, port: int) -> uvicorn.Server:
    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    _wait_port(port)
    return server


async def run_benchmark(
    *,
    model: str,
    release: str,
    environment: str,
    scenarios: list[UpgradeScenario],
    include_followup: bool,
    db_path: Path,
    out_dir: Path,
) -> Path:
    load_dotenv()
    os.environ["SENTRY_RELEASE"] = release
    os.environ["SENTRY_ENVIRONMENT"] = environment
    os.environ["PYDANTIC_AI_NO_BANNER"] = "1"

    # Start real Streamable HTTP MCPServer
    mcp_port = _find_free_port()
    mcp_url = f"http://127.0.0.1:{mcp_port}/mcp"
    os.environ["DEPGUARD_MCP_URL"] = mcp_url

    # Import FastAPI app AFTER setting SENTRY_RELEASE & DEPGUARD_MCP_URL so init_telemetry picks them up
    from depguard.api import app as fastapi_app

    mcp_server = _start_server(create_mcp_asgi_app(db_path=db_path), mcp_port)
    api_port = _find_free_port()
    api_server = _start_server(fastapi_app, api_port)

    oracle = DeterministicOracle(db_path=db_path)
    run_stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    safe_model = model.replace(":", "-").replace("/", "-")
    safe_rel = release.replace("@", "_").replace("/", "_")

    rows: list[dict[str, Any]] = []
    print(f"=== DepGuard Benchmark | release={release} | model={model} | scenarios={len(scenarios)} ===")

    try:
        async with httpx.AsyncClient(timeout=180.0) as client:
            for idx, sc in enumerate(scenarios, start=1):
                conv_id = f"conv_{safe_rel}_{safe_model}_{sc.id}_{run_stamp}"
                t0 = time.perf_counter()
                error_msg = ""
                plan_data: dict[str, Any] = {}
                followup_answer = ""
                trace_id_t1 = ""
                trace_id_t2 = ""

                try:
                    # Turn 1: POST /api/plan on its own fresh trace
                    with sentry_sdk.isolation_scope():
                        sentry_sdk.new_trace()
                        r1 = await client.post(
                            f"http://127.0.0.1:{api_port}/api/plan",
                            json={
                                "manifest": sc.manifest,
                                "python_version": sc.python_version,
                                "goal": sc.goal,
                                "model": model,
                                "conversation_id": conv_id,
                                "user_id": f"bench_{safe_model}",
                                "username": f"bench-{safe_model}",
                            },
                        )
                    r1.raise_for_status()
                    body1 = r1.json()
                    trace_id_t1 = body1.get("trace_id", "")
                    plan_data = body1.get("plan") or {}
                    evidence_brief = body1.get("evidence_brief") or ""

                    if include_followup and sc.followup:
                        # Turn 2: POST /api/followup on its own trace (same conversation_id -> multi-trace Conversation!)
                        with sentry_sdk.isolation_scope():
                            sentry_sdk.new_trace()
                            r2 = await client.post(
                                f"http://127.0.0.1:{api_port}/api/followup",
                                json={
                                    "conversation_id": conv_id,
                                    "question": sc.followup,
                                    "model": model,
                                    "user_id": f"bench_{safe_model}",
                                    "username": f"bench-{safe_model}",
                                },
                            )
                        r2.raise_for_status()
                        body2 = r2.json()
                        trace_id_t2 = body2.get("trace_id", "")
                        followup_answer = body2.get("answer", "")
                except Exception as exc:
                    error_msg = f"{type(exc).__name__}: {exc}"
                    if isinstance(exc, httpx.HTTPStatusError):
                        try:
                            body = exc.response.json()
                            error_msg = f"{body.get('error_type', 'HTTP')}: {body.get('message', '')}"
                        except ValueError:
                            pass
                    evidence_brief = ""

                elapsed_ms = round((time.perf_counter() - t0) * 1000, 1)

                if error_msg:
                    eval_dict = {
                        "task_passed": False,
                        "silent_failure": False,
                        "failure_reasons": [f"runtime_error:{error_msg[:120]}"],
                        "verdict_actual": "",
                        "verdict_expected_min": oracle.compute_ground_truth(sc.manifest, sc.python_version).expected_min_verdict,
                    }
                else:
                    ev = oracle.evaluate(
                        manifest_text=sc.manifest,
                        python_version=sc.python_version,
                        verdict=plan_data.get("verdict", ""),
                        target_versions=plan_data.get("target_versions") or {},
                        cited_advisories=plan_data.get("cited_advisories") or [],
                        plan_text=json.dumps(plan_data) if plan_data else "",
                        evidence_brief=evidence_brief,
                    )
                    eval_dict = asdict(ev)

                row = {
                    "scenario_id": sc.id,
                    "category": sc.category,
                    "python_version": sc.python_version,
                    "conversation_id": conv_id,
                    "trace_id_turn1": trace_id_t1,
                    "trace_id_turn2": trace_id_t2,
                    "elapsed_ms": elapsed_ms,
                    "error": error_msg,
                    "plan": plan_data,
                    "evidence_brief": evidence_brief,
                    "followup_question": sc.followup if include_followup else "",
                    "followup_answer": followup_answer,
                    "eval": eval_dict,
                }
                rows.append(row)

                status = "PASS" if eval_dict["task_passed"] else ("SILENT_FAIL" if eval_dict["silent_failure"] else "FAIL")
                print(
                    f"[{idx:02d}/{len(scenarios):02d}] {sc.id:28s} | {status:11s} | "
                    f"verdict={eval_dict.get('verdict_actual','?'):7s} (exp>={eval_dict.get('verdict_expected_min','?'):7s}) | "
                    f"{elapsed_ms:7.0f}ms | reasons={eval_dict.get('failure_reasons')}"
                )
    finally:
        sentry_sdk.flush(timeout=15.0)
        api_server.should_exit = True
        mcp_server.should_exit = True
        await asyncio.sleep(0.3)

    total = len(rows)
    passed = sum(1 for r in rows if r["eval"]["task_passed"])
    silent = sum(1 for r in rows if r["eval"]["silent_failure"])
    runtime_errs = sum(1 for r in rows if r["error"])
    avg_ms = round(sum(r["elapsed_ms"] for r in rows) / max(1, total), 1)

    loss_points: dict[str, int] = {}
    for r in rows:
        lp = r["eval"].get("loss_point")
        if lp:
            loss_points[lp] = loss_points.get(lp, 0) + 1

    snapshot_meta = json.loads((db_path.parent / "snapshot_meta.json").read_text(encoding="utf-8"))
    summary = {
        "release": release,
        "environment": environment,
        "model": model,
        "run_at": datetime.now(timezone.utc).isoformat(),
        **_git_state(),
        "snapshot_sha256": snapshot_meta.get("sha256", ""),
        "include_followup": include_followup,
        "loss_points": loss_points,
        "total_scenarios": total,
        "passed": passed,
        "pass_rate": round(passed / max(1, total), 4),
        "silent_failures": silent,
        "silent_failure_rate": round(silent / max(1, total), 4),
        "runtime_errors": runtime_errs,
        "avg_elapsed_ms": avg_ms,
        "results": rows,
    }

    out_dir.mkdir(parents=True, exist_ok=True)
    out_path = out_dir / f"{safe_rel}__{safe_model}__{run_stamp}.json"
    out_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")

    print("\n" + "=" * 76)
    print(
        f"SUMMARY | {release} | {model} | pass={passed}/{total} ({summary['pass_rate']*100:.1f}%) | "
        f"silent_failures={silent}/{total} ({summary['silent_failure_rate']*100:.1f}%) | "
        f"runtime_errors={runtime_errs} | avg={avg_ms:.0f}ms"
    )
    print(f"Saved report -> {out_path}")
    return out_path


def rescore_report(path: Path, db_path: Path) -> dict[str, Any]:
    """Re-run the deterministic oracle on stored outputs (no model calls). Used when the oracle improves."""
    from depguard.sentry_metrics import aggregate

    report = json.loads(path.read_text(encoding="utf-8"))
    oracle = DeterministicOracle(db_path=db_path)
    by_id = {s.id: s for s in SCENARIOS}
    for row in report["results"]:
        sc = by_id[row["scenario_id"]]
        if row.get("error"):
            row["eval"]["failure_reasons"] = [f"runtime_error:{row['error'][:160]}"]
            continue
        plan = row.get("plan") or {}
        row["eval"] = asdict(
            oracle.evaluate(
                manifest_text=sc.manifest,
                python_version=sc.python_version,
                verdict=plan.get("verdict", ""),
                target_versions=plan.get("target_versions") or {},
                cited_advisories=plan.get("cited_advisories") or [],
                plan_text=json.dumps(plan, ensure_ascii=False) if plan else "",
                evidence_brief=row.get("evidence_brief") or "",
            )
        )
    rows = report["results"]
    report["passed"] = sum(1 for r in rows if r["eval"]["task_passed"])
    report["silent_failures"] = sum(1 for r in rows if r["eval"]["silent_failure"])
    report["pass_rate"] = round(report["passed"] / max(1, len(rows)), 4)
    report["silent_failure_rate"] = round(report["silent_failures"] / max(1, len(rows)), 4)
    report["loss_points"] = {}
    for r in rows:
        lp = r["eval"].get("loss_point")
        if lp:
            report["loss_points"][lp] = report["loss_points"].get(lp, 0) + 1
    report["oracle_rescored_at_commit"] = _git_state()["git_commit"]
    if any(r.get("sentry") for r in rows):
        report["sentry_aggregate"] = aggregate(rows)
    path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"[rescore] {path.name}: pass={report['passed']}/{len(rows)} silent={report['silent_failures']} loss_points={report['loss_points']}")
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description="Run DepGuard multi-turn benchmark")
    parser.add_argument("--model", default="gpt-oss:20b", help="Ollama Cloud model slug")
    parser.add_argument("--release", default="depguard@0.1.0", help="Sentry release tag")
    parser.add_argument("--environment", default="benchmark", help="Sentry environment")
    parser.add_argument("--limit", type=int, default=25, help="Number of scenarios to execute (max 25)")
    parser.add_argument("--ids", nargs="*", help="Optional explicit scenario IDs to run")
    parser.add_argument("--pilot", action="store_true", help=f"Run the {len(PILOT_IDS)}-scenario pilot subset")
    parser.add_argument("--allow-unfrozen", action="store_true", help="Run even if the snapshot hash does not match")
    parser.add_argument("--rescore", nargs="+", type=Path, metavar="REPORT", help="Re-score stored reports with the current oracle and exit")
    parser.add_argument("--no-followup", action="store_true", help="Skip Turn 2 follow-up")
    parser.add_argument("--db", type=Path, default=DEFAULT_DB_PATH)
    parser.add_argument("--out-dir", type=Path, default=Path("benchmarks"))
    args = parser.parse_args()

    if args.rescore:
        for path in args.rescore:
            rescore_report(path, args.db)
        return

    ok, msg = verify_snapshot(args.db)
    print(f"[snapshot] {msg}")
    if not ok and not args.allow_unfrozen:
        sys.exit("Refusing to benchmark on an unfrozen or modified snapshot (use --allow-unfrozen to override).")

    selected = SCENARIOS
    if args.ids or args.pilot:
        wanted = set(args.ids or PILOT_IDS)
        selected = [s for s in SCENARIOS if s.id in wanted]
        missing = wanted - {s.id for s in selected}
        if missing:
            sys.exit(f"Unknown scenario IDs: {sorted(missing)}")
    else:
        selected = SCENARIOS[: args.limit]

    asyncio.run(
        run_benchmark(
            model=args.model,
            release=args.release,
            environment=args.environment,
            scenarios=selected,
            include_followup=not args.no_followup,
            db_path=args.db,
            out_dir=args.out_dir,
        )
    )


if __name__ == "__main__":
    main()

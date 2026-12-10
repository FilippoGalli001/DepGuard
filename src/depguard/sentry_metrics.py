"""Join benchmark verdicts with Sentry's own numbers for each conversation.

Sentry is the measurement system here: tokens, estimated cost, latency, LLM calls and tool
errors come from `sentry agent-conversation view --json` (Sentry CLI), not from local counters.
The deterministic oracle supplies the other half: whether the run's answer was correct.

Usage:
  .venv\\Scripts\\python.exe -m depguard.sentry_metrics enrich benchmarks/<report>.json [--org my-org]
  .venv\\Scripts\\python.exe -m depguard.sentry_metrics table benchmarks/*.json [--detail]
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import statistics
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from dotenv import load_dotenv


def _cli_path() -> str:
    cli = os.environ.get("SENTRY_CLI") or shutil.which("sentry")
    if not cli:
        sys.exit("Sentry CLI not found: install it (https://cli.sentry.dev) or set SENTRY_CLI.")
    return cli


def fetch_conversation(conv_id: str, org: str, cli: str) -> dict[str, Any] | None:
    target = f"{org}/{conv_id}" if org else conv_id
    try:
        proc = subprocess.run(
            [cli, "agent-conversation", "view", target, "--json", "--fresh"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=120,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0:
        return None
    try:
        return json.loads(proc.stdout)
    except json.JSONDecodeError:
        return None


def conversation_metrics(conv: dict[str, Any], org: str) -> dict[str, Any]:
    turns = conv.get("turns") or []
    by_agent: dict[str, dict[str, int]] = {}
    for t in turns:
        entry = by_agent.setdefault(
            t.get("agentName") or "unknown", {"llm_calls": 0, "tokens": 0, "tool_calls": 0, "tool_errors": 0}
        )
        entry["llm_calls"] += 1
        entry["tokens"] += int(t.get("totalTokens") or 0)
        for tc in t.get("toolCalls") or []:
            entry["tool_calls"] += 1
            if (tc.get("status") or "ok") != "ok":
                entry["tool_errors"] += 1

    start, end = conv.get("startTimestamp"), conv.get("endTimestamp")
    conv_id = conv.get("conversationId", "")
    return {
        "llm_calls": conv.get("llmCalls"),
        "tool_calls": conv.get("toolCalls"),
        "tool_errors": conv.get("toolErrors"),
        "error_spans": conv.get("errors"),
        "total_tokens": conv.get("totalTokens"),
        "total_cost_usd": conv.get("totalCost"),
        "duration_s": round(float(end) - float(start), 2) if start and end else None,
        # Largest single LLM call: how big the context got before the run ended.
        "peak_call_tokens": max((int(t.get("totalTokens") or 0) for t in turns), default=0),
        "trace_count": len(conv.get("traceIds") or []),
        "span_count": conv.get("spanCount"),
        "by_agent": by_agent,
        "truncated": conv.get("truncated"),
        "web_url": f"https://{org}.sentry.io/explore/agents/conversations/{conv_id}/" if org and conv_id else "",
    }


def enrich_report(path: Path, org: str, attempts: int, delay_s: float) -> dict[str, Any]:
    cli = _cli_path()
    report = json.loads(path.read_text(encoding="utf-8"))
    for row in report["results"]:
        expected_traces = 2 if row.get("trace_id_turn2") else 1
        metrics = None
        for attempt in range(1, attempts + 1):
            conv = fetch_conversation(row["conversation_id"], org, cli)
            if conv and (conv.get("llmCalls") or 0) > 0 and len(conv.get("traceIds") or []) >= expected_traces:
                metrics = conversation_metrics(conv, org)
                break
            if attempt < attempts:
                time.sleep(delay_s)  # spans may still be ingesting
        row["sentry"] = metrics
        status = "ok" if metrics else "NOT FOUND"
        print(f"  {row['scenario_id']:32s} sentry={status}")
    report["sentry_aggregate"] = aggregate(report["results"])
    path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return report


def _median(xs: list[float]) -> float | None:
    return statistics.median(xs) if xs else None


def aggregate(rows: list[dict[str, Any]]) -> dict[str, Any]:
    n = len(rows)
    passed = sum(1 for r in rows if r["eval"]["task_passed"])
    silent = sum(1 for r in rows if r["eval"]["silent_failure"])
    m = [r["sentry"] for r in rows if r.get("sentry")]
    tokens = [x["total_tokens"] for x in m if x["total_tokens"] is not None]
    # Sentry prices tokens at ingestion from a model price list. A conversation with tokens but a
    # cost of exactly 0 was not priced (seen for gpt-oss:120b from 2026-12-10 ~16:59 UTC): treat it
    # as missing, never as free.
    unpriced = [x for x in m if not x["total_cost_usd"] and (x["total_tokens"] or 0) > 0]
    costs = [x["total_cost_usd"] for x in m if x["total_cost_usd"] and x not in unpriced]
    durations = [x["duration_s"] for x in m if x["duration_s"] is not None]
    tool_calls = sum(x["tool_calls"] or 0 for x in m)
    tool_errors = sum(x["tool_errors"] or 0 for x in m)
    total_cost = sum(costs)
    return {
        "runs": n,
        "runs_with_sentry_data": len(m),
        "passed": passed,
        "silent_failures": silent,
        "runtime_errors": sum(1 for r in rows if r.get("error")),
        "median_tokens": _median(tokens),
        "total_tokens": sum(tokens),
        "median_duration_s": _median(durations),
        "max_duration_s": max(durations) if durations else None,
        "mean_llm_calls": round(sum(x["llm_calls"] or 0 for x in m) / len(m), 2) if m else None,
        "tool_calls": tool_calls,
        "tool_errors": tool_errors,
        "tool_error_rate": round(tool_errors / tool_calls, 4) if tool_calls else None,
        "unpriced_runs": len(unpriced),
        # Cost figures are only reported when every run has Sentry data and a Sentry price.
        "total_cost_usd": round(total_cost, 6) if len(m) == n and not unpriced else None,
        "cost_per_passed_run_usd": round(total_cost / passed, 6) if passed and len(m) == n and not unpriced else None,
    }


def _fmt(v: Any, kind: str = "") -> str:
    if v is None:
        return "–"
    if kind == "usd":
        return f"${v:.4f}"
    if kind == "pct":
        return f"{v * 100:.0f}%"
    if kind == "int":
        return f"{int(v):,}"
    if kind == "s":
        return f"{v:.1f}s"
    return str(v)


def print_table(paths: list[Path], detail: bool) -> None:
    print(
        "| release | model | runs | passed | silent failures | median tokens | median latency "
        "| tool errors | est. cost | cost / passed run |"
    )
    print("|---|---|---|---|---|---|---|---|---|---|")
    reports = [json.loads(p.read_text(encoding="utf-8")) for p in paths]
    for rep in reports:
        agg = rep.get("sentry_aggregate") or aggregate(rep["results"])
        print(
            f"| {rep['release']} | {rep['model']} | {agg['runs']} | {agg['passed']} | {agg['silent_failures']} "
            f"| {_fmt(agg['median_tokens'], 'int')} | {_fmt(agg['median_duration_s'], 's')} "
            f"| {agg['tool_errors']}/{agg['tool_calls']} | {_fmt(agg['total_cost_usd'], 'usd')} "
            f"| {_fmt(agg['cost_per_passed_run_usd'], 'usd')} |"
        )
    if not detail:
        return
    for rep in reports:
        print(f"\n### {rep['release']} · {rep['model']}\n")
        print("| scenario | result | reasons | loss point | tokens | LLM calls | tool errors | latency | cost |")
        print("|---|---|---|---|---|---|---|---|---|")
        for r in rep["results"]:
            ev, s = r["eval"], r.get("sentry") or {}
            result = "PASS" if ev["task_passed"] else ("SILENT FAIL" if ev["silent_failure"] else "FAIL")
            print(
                f"| {r['scenario_id']} | {result} | {', '.join(ev['failure_reasons']) or '–'} "
                f"| {ev.get('loss_point', '–')} | {_fmt(s.get('total_tokens'), 'int')} | {_fmt(s.get('llm_calls'))} "
                f"| {_fmt(s.get('tool_errors'))} | {_fmt(s.get('duration_s'), 's')} | {_fmt(s.get('total_cost_usd'), 'usd')} |"
            )


def main() -> None:
    load_dotenv()
    parser = argparse.ArgumentParser(description="Join DepGuard benchmark reports with Sentry conversation data")
    sub = parser.add_subparsers(dest="cmd", required=True)
    p_enrich = sub.add_parser("enrich", help="Fetch Sentry metrics for every conversation in the reports")
    p_enrich.add_argument("reports", nargs="+", type=Path)
    p_enrich.add_argument("--org", default=os.environ.get("SENTRY_ORG", ""), help="Sentry org slug (or SENTRY_ORG)")
    p_enrich.add_argument("--attempts", type=int, default=6)
    p_enrich.add_argument("--delay", type=float, default=20.0, help="Seconds between attempts while spans ingest")
    p_table = sub.add_parser("table", help="Print a Markdown comparison table")
    p_table.add_argument("reports", nargs="+", type=Path)
    p_table.add_argument("--detail", action="store_true", help="Also print one row per scenario")
    args = parser.parse_args()

    if args.cmd == "enrich":
        for path in args.reports:
            print(f"[enrich] {path}")
            enrich_report(path, args.org, args.attempts, args.delay)
        print_table(args.reports, detail=False)
    else:
        print_table(args.reports, detail=args.detail)


if __name__ == "__main__":
    main()

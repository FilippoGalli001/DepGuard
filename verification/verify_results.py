"""Check the published DepGuard numbers offline: no LLM, no network, no Sentry account, nothing is written.

    python verification/verify_results.py

1. Snapshot        data/depguard.db still has the SHA-256 recorded when it was frozen.
2. Recorded score  the oracle, run again on the 430 plans returned by the 500 runs, gives the recorded results.
3. Malformed IDs   advisory IDs that the parser shared by the guardrail and the oracle never sees.
                   This part uses its own parser on purpose.
4. Version math    the module shared by the lookup tool and the oracle, against the affected-version lists in OSV.
5. Trace 7e59a9b1  the exported Sentry spans of the run that passed with two malformed IDs.

The exit code is 0 only if every check gives the published value.
"""

from __future__ import annotations

import collections
import json
import re
import sqlite3
import statistics
import sys
import unicodedata
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from packaging.version import InvalidVersion, Version  # noqa: E402

from depguard.data_builder import verify_snapshot  # noqa: E402
from depguard.oracle import DeterministicOracle  # noqa: E402
from depguard.scenarios import SCENARIOS  # noqa: E402
from depguard.versions import version_in_osv_range  # noqa: E402

DB = ROOT / "data" / "depguard.db"
RELEASES = {"v0.1": "baseline", "v0.2": "v0.2.0", "v0.3": "v0.3.0", "v0.4": "v0.4.0", "v0.5": "v0.5.0"}
# Published values: passed, silent failures, other failures, crashed, traces.
PUBLISHED = {
    "v0.1": (36, 21, 13, 30, 170),
    "v0.2": (44, 19, 8, 29, 171),
    "v0.3": (75, 14, 11, 0, 200),
    "v0.4": (84, 11, 1, 4, 196),
    "v0.5": (87, 4, 2, 7, 193),
}
# Plans citing at least one malformed ID, and how many of them are recorded as passed.
PUBLISHED_MALFORMED = {"v0.1": (3, 1), "v0.2": (6, 3), "v0.3": (4, 3), "v0.4": (2, 2), "v0.5": (2, 2)}
BLIND_SPOT_TRACE = "7e59a9b1a1fc4651959c9c9e6479f816"
UNICODE_TRACE = "520b6f89faa04f06bde3f490d3de8bb2"  # right advice, recorded as a failure (see README, limits)

problems: list[str] = []


def check(ok: bool, text: str) -> None:
    print(f"  [{'ok' if ok else 'DIFFERENT'}] {text}")
    if not ok:
        problems.append(text)


def load_runs() -> dict[str, list[dict]]:
    runs: dict[str, list[dict]] = {}
    for release, folder in RELEASES.items():
        runs[release] = []
        for path in sorted((ROOT / "benchmarks" / folder).glob("*.json")):
            report = json.loads(path.read_text(encoding="utf-8"))
            for row in report["results"]:
                row["model"] = report["model"]
                runs[release].append(row)
    return runs


# ---------- 2. recorded score ----------
def rescore(oracle: DeterministicOracle, scenarios: dict, row: dict, *, escaped: bool):
    plan = row["plan"]
    sc = scenarios[row["scenario_id"]]
    return oracle.evaluate(
        manifest_text=sc.manifest,
        python_version=sc.python_version,
        verdict=plan.get("verdict", ""),
        target_versions=plan.get("target_versions") or {},
        cited_advisories=plan.get("cited_advisories") or [],
        plan_text=json.dumps(plan, ensure_ascii=escaped),
        evidence_brief=row.get("evidence_brief") or "",
    )


def check_scores(runs: dict[str, list[dict]]) -> None:
    oracle = DeterministicOracle(db_path=DB)
    scenarios = {s.id: s for s in SCENARIOS}
    changed, unicode_changed = [], []
    print("  release  passed  silent  other  crashed  traces  tokens   P50 / P95 of completed runs")
    for release, rows in runs.items():
        passed = silent = crashed = traces = tokens = 0
        latency = []
        for row in rows:
            ev, sentry = row.get("eval") or {}, row.get("sentry") or {}
            traces += sentry.get("trace_count") or 0
            tokens += sentry.get("total_tokens") or 0
            if row.get("error"):
                crashed += 1
                continue
            passed += bool(ev["task_passed"])
            silent += bool(ev["silent_failure"])
            latency.append(row["elapsed_ms"] / 1000)
            again = rescore(oracle, scenarios, row, escaped=True)
            if (again.task_passed, again.silent_failure) != (ev["task_passed"], ev["silent_failure"]):
                changed.append((release, row["trace_id_turn1"]))
            if rescore(oracle, scenarios, row, escaped=False).task_passed != ev["task_passed"]:
                unicode_changed.append(row["trace_id_turn1"])
        other = len(rows) - passed - silent - crashed
        p95 = statistics.quantiles(latency, n=100, method="inclusive")[94]
        print(
            f"  {release:7} {passed:7} {silent:7} {other:6} {crashed:8} {traces:7}  {tokens / 1e6:5.2f}M"
            f"   {statistics.median(latency):.1f} / {p95:.1f} s"
        )
        check((passed, silent, other, crashed, traces) == PUBLISHED[release], f"{release} matches the published row")
    check(not changed, f"the oracle gives the recorded result for every stored plan (changed: {changed})")
    check(
        unicode_changed == [UNICODE_TRACE],
        "reading the plan without escaped Unicode changes one run only, 520b6f89 (recorded as failed, would pass)",
    )


# ---------- 3. malformed IDs, with a parser that shares nothing with src/depguard ----------
CANDIDATE = re.compile(r"\b(?:GHSA|CVE|PYSEC)-[a-z0-9.*_…-]*", re.IGNORECASE)
WELL_FORMED = [
    re.compile(r"GHSA(-[a-z0-9]{4}){3}", re.IGNORECASE),
    re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE),
    re.compile(r"PYSEC-\d{4}-\d+", re.IGNORECASE),
]


def malformed_ids(text: str) -> list[str]:
    text = unicodedata.normalize("NFKC", text or "")
    text = "".join("-" if unicodedata.category(ch) == "Pd" else ch for ch in text)
    found = [m.group(0) for m in CANDIDATE.finditer(text)]
    return [f for f in found if not any(p.fullmatch(f.rstrip(".-_*")) for p in WELL_FORMED)]


def check_malformed(runs: dict[str, list[dict]]) -> None:
    first_last = {}
    for release, rows in runs.items():
        plans = passed_with = 0
        for row in rows:
            cited = (row.get("plan") or {}).get("cited_advisories") or []
            bad = [b for c in cited for b in malformed_ids(c)]
            if bad:
                ok = bool(row["eval"]["task_passed"])
                plans += 1
                passed_with += ok
                print(f"    {release} {row['model']:12} {row['scenario_id'][:4]} {row['trace_id_turn1'][:8]} {'PASS' if ok else 'fail'}  {', '.join(bad)}")
        check((plans, passed_with) == PUBLISHED_MALFORMED[release], f"{release}: {plans} plans, {passed_with} recorded as passed")
        first_last[release] = PUBLISHED[release][0] - passed_with
    total = sum(p for p, _ in PUBLISHED_MALFORMED.values()), sum(p for _, p in PUBLISHED_MALFORMED.values())
    returned = sum(bool(row.get("plan")) for rows in runs.values() for row in rows)
    print(f"  Total: {total[0]} of the {returned} plans returned by the 500 runs, {total[1]} recorded as passed.")
    print(f"  Counted as failures, v0.1 -> v0.5 would read {first_last['v0.1']} -> {first_last['v0.5']} instead of 36 -> 87.")


# ---------- 4. version math ----------
def parse(version: str) -> Version | None:
    try:
        return Version(version)
    except InvalidVersion:
        return None


def check_versions(runs: dict[str, list[dict]]) -> None:
    db = sqlite3.connect(f"{DB.as_uri()}?mode=ro", uri=True)
    advisories = collections.defaultdict(list)
    for adv, pkg, ranges, versions in db.execute(
        "SELECT id, package_name, affected_ranges_json, affected_versions_json FROM vulnerabilities"
    ):
        advisories[pkg].append((adv, json.loads(ranges), {parse(v) for v in json.loads(versions)} - {None}))
    db.close()

    def canonical(name: str) -> str:
        return re.sub(r"[-_.]+", "-", name.split("[")[0]).lower().strip()

    pins = {
        (canonical(m[1]), m[2])
        for sc in SCENARIOS
        for m in re.finditer(r"^\s*([A-Za-z0-9._-]+)(?:\[[^\]]*\])?==([^\s;#]+)", sc.manifest, re.MULTILINE)
    }
    targets = {
        (canonical(name), str(version).lstrip("=v "))
        for rows in runs.values()
        for row in rows
        for name, version in ((row.get("plan") or {}).get("target_versions") or {}).items()
    }
    for label, items in (("pinned versions in the 25 scenarios", pins), ("target versions in the returned plans", targets - pins)):
        compared, different = 0, []
        for pkg, text in sorted(items):
            version = parse(text)
            for adv, ranges, listed in advisories.get(pkg, []) if version else []:
                if ranges and listed:
                    compared += 1
                    # Ranges only: the explicit list is what we compare against.
                    if version_in_osv_range(version, ranges, []) != (version in listed):
                        different.append((pkg, text, adv))
        check(not different, f"{label}: {compared} comparisons, {len(different)} disagreements {different[:5] or ''}")


# ---------- 5. the exported trace ----------
def check_trace(runs: dict[str, list[dict]]) -> None:
    trace = json.loads((ROOT / "verification" / "traces" / f"{BLIND_SPOT_TRACE}.json").read_text(encoding="utf-8"))
    row = next(r for r in runs["v0.5"] if r["trace_id_turn1"] == BLIND_SPOT_TRACE)
    cited = row["plan"]["cited_advisories"]
    print(f"    plan cites: {', '.join(cited)}")

    def plain(text: str | None) -> str:
        text = (text or "").replace("\\u2011", "-")
        return "".join("-" if unicodedata.category(ch) == "Pd" else ch for ch in text).lower()

    right, wrong = ("ghsa-5h86-8mv2-jq9f", "ghsa-5m98-qgg9-wh84"), ("ghsa-05h86-8mv2-jq9f", "ghsa-05m98-qgg9-wh84")
    tools = " ".join(plain(s.get("gen_ai.tool.call.result")) for s in trace["spans"])
    check(all(i in tools for i in right) and not any(i in tools for i in wrong), "the tool returned the right IDs, without the zero")
    first = next(s for s in trace["spans"] if s["span.op"] == "gen_ai.chat" and any(i in plain(s.get("gen_ai.output.messages")) for i in wrong))
    check(first["gen_ai.agent.name"] == "depguard-evidence-gatherer", f"the zeros first appear in a model call of the Evidence Gatherer (span {first['id']})")
    guard = [s for s in trace["spans"] if s.get("depguard.provenance.agent") == "depguard-upgrade-planner"][-1]
    values = {k: guard[f"depguard.provenance.{k}"] for k in ("ids_checked", "ids_rejected", "outcome")}
    check(values == {"ids_checked": 1, "ids_rejected": 0, "outcome": "pass"} and len(cited) == 3, f"3 citations in the plan, and the guardrail recorded {values}")


def main() -> int:
    runs = load_runs()
    print("1. Snapshot")
    ok, message = verify_snapshot(DB)
    check(ok, message)
    print("\n2. Recorded score: the oracle again on every stored plan")
    check(all(len(r) == 100 for r in runs.values()), "100 runs per release")
    check_scores(runs)
    print("\n3. Malformed advisory IDs, found with an independent parser")
    check_malformed(runs)
    print("\n4. Shared version math against OSV's affected-version lists")
    check_versions(runs)
    print("\n5. Sentry trace 7e59a9b1")
    check_trace(runs)
    print(f"\n{'All checks match the published values.' if not problems else f'{len(problems)} checks differ.'}")
    return bool(problems)


if __name__ == "__main__":
    sys.exit(main())

"""Deterministic OSV + PEP 440 ground-truth oracle for evaluating DepGuard outputs.

No LLM judge: everything checked here is a lookup in the frozen OSV + PyPI snapshot.

Counting rule: OSV publishes one real-world vulnerability under several IDs (GHSA-..., PYSEC-...,
CVE-...). Records that share any identifier are merged into one AdvisoryGroup, so a vulnerability
is counted once and gets the highest severity any of its records reports.
"""

from __future__ import annotations

import json
import re
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import sqlalchemy as sa
from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.version import InvalidVersion, Version

from depguard.db import DEFAULT_DB_PATH, create_db_engine

ADVISORY_ID_RE = re.compile(
    r"\b(?:CVE-\d{4}-\d{4,7}|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}|PYSEC-\d{4}-\d{1,5})\b",
    re.IGNORECASE,
)
REQ_LINE_RE = re.compile(
    r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]+\])?\s*(==|>=|<=|~=|!=|>|<)?\s*([A-Za-z0-9.*+!_-]+)?"
)

SEVERITY_RANK = {"UNKNOWN": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
VERDICT_RANK = {"SAFE": 0, "CAUTION": 1, "BLOCK": 2}


def canonical_pkg(name: str) -> str:
    base = name.split("[", 1)[0].strip()
    return re.sub(r"[-_.]+", "-", base).lower()


def parse_manifest_pins(manifest_text: str) -> list[tuple[str, str]]:
    """Extract (canonical_name, pinned_version) pairs from a requirements-style manifest."""
    pins: list[tuple[str, str]] = []
    for raw_line in manifest_text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        m = REQ_LINE_RE.match(line)
        if not m:
            continue
        pkg = canonical_pkg(m.group(1))
        ver = (m.group(4) or "").strip()
        if pkg and ver:
            pins.append((pkg, ver))
    return pins


def clean_target_version(raw: Any) -> str:
    """'>=2.2.2' -> '2.2.2', 'v1.0' -> '1.0', '2.32.4, <3' -> '2.32.4'."""
    return re.sub(r"^[><=~!^v\s]+", "", str(raw or "")).split(",")[0].strip()


def version_in_osv_range(ver: Version, ranges: list[dict[str, str]], explicit_versions: list[str]) -> bool:
    """Check if a PEP 440 Version falls inside any OSV ECOSYSTEM/SEMVER range or explicit version list."""
    if str(ver) in explicit_versions:
        return True
    for r in ranges:
        intro_s = r.get("introduced")
        fixed_s = r.get("fixed")
        last_s = r.get("last_affected")

        if intro_s and intro_s != "0":
            try:
                if ver < Version(intro_s):
                    continue
            except InvalidVersion:
                continue

        if fixed_s:
            try:
                if ver >= Version(fixed_s):
                    continue
            except InvalidVersion:
                continue
        elif last_s:
            try:
                if ver > Version(last_s):
                    continue
            except InvalidVersion:
                continue

        return True
    return False


def python_compatible(python_version: str, requires_python: str) -> bool:
    if not requires_python or not requires_python.strip():
        return True
    try:
        spec = SpecifierSet(requires_python)
        return Version(python_version) in spec
    except (InvalidSpecifier, InvalidVersion):
        return True


def normalize_text(text: str) -> str:
    """NFKC + every Unicode dash -> '-'. gpt-oss often writes IDs as 'GHSA\u2011xxxx\u2011...' (non-breaking hyphen)."""
    text = unicodedata.normalize("NFKC", text or "")
    return "".join("-" if (unicodedata.category(ch) == "Pd" or ch == "\u2212") else ch for ch in text)


def extract_advisory_ids(text: str) -> set[str]:
    return {m.upper() for m in ADVISORY_ID_RE.findall(normalize_text(text))}


def extract_cited_ids(cited: list[str]) -> set[str]:
    """IDs from the plan's cited_advisories, including entries like 'PYSEC-1 / GHSA-x (CVE-y)'."""
    return set().union(*(extract_advisory_ids(c) for c in cited or [] if c)) if cited else set()


@dataclass
class AdvisoryRecord:
    id: str
    package: str
    severity: str
    aliases: list[str]
    summary: str
    affected_ranges: list[dict[str, str]]
    affected_versions: list[str]

    def all_identifiers(self) -> set[str]:
        return {self.id.upper(), *(a.upper() for a in self.aliases)}


@dataclass
class AdvisoryGroup:
    """One real-world vulnerability, merged from every OSV record that shares an identifier."""

    package: str
    primary_id: str
    identifiers: set[str]
    severity: str
    summary: str
    records: list[AdvisoryRecord]

    def affects(self, ver: Version) -> bool:
        return any(version_in_osv_range(ver, r.affected_ranges, r.affected_versions) for r in self.records)


def group_advisories(records: list[AdvisoryRecord]) -> list[AdvisoryGroup]:
    """Merge records that share any identifier (GHSA <-> PYSEC <-> CVE) into one group."""
    groups: list[tuple[set[str], list[AdvisoryRecord]]] = []
    for rec in records:
        ids = rec.all_identifiers()
        overlapping = [g for g in groups if g[0] & ids]
        merged_ids, merged_recs = set(ids), [rec]
        for g in overlapping:
            merged_ids |= g[0]
            merged_recs.extend(g[1])
            groups.remove(g)
        groups.append((merged_ids, merged_recs))

    result: list[AdvisoryGroup] = []
    for ids, recs in groups:
        recs_sorted = sorted(recs, key=lambda r: (not r.id.upper().startswith("GHSA-"), r.id))
        severity = max((r.severity for r in recs), key=lambda s: SEVERITY_RANK.get(s, 0))
        summary = next((r.summary for r in recs_sorted if r.summary), "")
        result.append(
            AdvisoryGroup(
                package=recs[0].package,
                primary_id=recs_sorted[0].id,
                identifiers=ids,
                severity=severity,
                summary=summary,
                records=recs_sorted,
            )
        )
    return sorted(result, key=lambda g: g.primary_id)


@dataclass
class GroundTruth:
    pins: list[tuple[str, str]]
    python_version: str
    active_groups: list[AdvisoryGroup]
    high_critical_groups: list[AdvisoryGroup]
    latest_compatible_versions: dict[str, str]
    incompatible_latest_packages: list[str]
    expected_min_verdict: str  # SAFE, CAUTION, BLOCK

    @property
    def vulnerable_packages(self) -> set[str]:
        """Packages with at least one active HIGH/CRITICAL vulnerability at the pinned version."""
        return {g.package for g in self.high_critical_groups}


@dataclass
class EvalResult:
    task_passed: bool
    silent_failure: bool
    failure_reasons: list[str] = field(default_factory=list)
    verdict_actual: str = ""
    verdict_expected_min: str = ""
    active_vuln_count: int = 0
    active_high_critical_count: int = 0
    # Recall of active HIGH/CRITICAL vulnerabilities (any alias counts) in each agent's output.
    # Comparing the two shows where information was lost: never gathered vs dropped at the handoff.
    brief_high_recall: float | None = None
    plan_high_recall: float | None = None
    loss_point: str = "none"  # none | evidence_gatherer | handoff_or_planner
    cited_valid_advisories: list[str] = field(default_factory=list)
    ungrounded_advisories: list[str] = field(default_factory=list)
    unaddressed_vulnerable_packages: list[str] = field(default_factory=list)
    unsafe_targets: list[str] = field(default_factory=list)
    nonexistent_targets: list[str] = field(default_factory=list)
    python_incompatible_targets: list[str] = field(default_factory=list)


class DeterministicOracle:
    """Computes exact OSV + PyPI ground truth and scores agent outputs without LLM guesswork."""

    def __init__(self, db_path: Path | str = DEFAULT_DB_PATH) -> None:
        self.engine = create_db_engine(db_path)
        with self.engine.connect() as conn:
            vuln_rows = conn.execute(sa.text("SELECT id, aliases_json, summary, details FROM vulnerabilities")).all()
            note_rows = conn.execute(sa.text("SELECT release_notes FROM releases WHERE release_notes != ''")).all()
            pkg_rows = conn.execute(sa.text("SELECT summary FROM packages")).all()
            self.has_version_index = bool(
                conn.execute(
                    sa.text("SELECT count(*) FROM sqlite_master WHERE type='table' AND name='package_versions'")
                ).scalar()
            )
        # Real OSV advisories in the snapshot (IDs + aliases).
        self.advisory_ids: set[str] = set()
        for vid, aliases_json, _, _ in vuln_rows:
            self.advisory_ids.add(str(vid).upper())
            self.advisory_ids.update(a.upper() for a in json.loads(aliases_json or "[]"))
        # Every advisory ID any MCP tool could have returned: advisories plus IDs mentioned in
        # advisory texts, release notes and package summaries. Citing anything outside this set
        # means the ID came from the model, not from a tool.
        self.grounded_ids: set[str] = set(self.advisory_ids)
        for _, _, summary, details in vuln_rows:
            self.grounded_ids |= extract_advisory_ids(f"{summary}\n{details}")
        for (text,) in [*note_rows, *pkg_rows]:
            self.grounded_ids |= extract_advisory_ids(text)

    # ---------- snapshot lookups ----------

    def _load_vulns(self, pkg: str) -> list[AdvisoryRecord]:
        with self.engine.connect() as conn:
            rows = conn.execute(
                sa.text(
                    """
                    SELECT id, package_name, aliases_json, severity, summary,
                           affected_ranges_json, affected_versions_json
                    FROM vulnerabilities
                    WHERE package_name = :pkg AND withdrawn = ''
                    """
                ),
                {"pkg": pkg},
            ).mappings().all()
        return [
            AdvisoryRecord(
                id=r["id"],
                package=r["package_name"],
                severity=r["severity"],
                aliases=json.loads(r["aliases_json"] or "[]"),
                summary=r["summary"],
                affected_ranges=json.loads(r["affected_ranges_json"] or "[]"),
                affected_versions=json.loads(r["affected_versions_json"] or "[]"),
            )
            for r in rows
        ]

    def groups_for(self, pkg: str) -> list[AdvisoryGroup]:
        return group_advisories(self._load_vulns(pkg))

    def active_groups_for(self, pkg: str, version_str: str) -> list[AdvisoryGroup]:
        try:
            ver = Version(version_str)
        except InvalidVersion:
            return []
        return [g for g in self.groups_for(pkg) if g.affects(ver)]

    def _package_info(self, pkg: str) -> dict[str, Any] | None:
        with self.engine.connect() as conn:
            row = conn.execute(
                sa.text("SELECT name, latest_version, requires_python FROM packages WHERE name = :pkg"),
                {"pkg": pkg},
            ).mappings().first()
        return dict(row) if row else None

    def _versions(self, pkg: str) -> dict[str, dict[str, Any]]:
        """All known versions of a package: version string -> {requires_python, yanked}."""
        table = "package_versions" if self.has_version_index else "releases"
        with self.engine.connect() as conn:
            rows = conn.execute(
                sa.text(f"SELECT version, requires_python, yanked FROM {table} WHERE package_name = :pkg"),
                {"pkg": pkg},
            ).mappings().all()
        return {r["version"]: dict(r) for r in rows}

    def _find_version(self, pkg: str, version_str: str) -> dict[str, Any] | None:
        """Match '2.32' to a published '2.32.0' too (PEP 440 equality, not string equality)."""
        try:
            wanted = Version(version_str)
        except InvalidVersion:
            return None
        for ver_s, row in self._versions(pkg).items():
            try:
                if Version(ver_s) == wanted:
                    return row
            except InvalidVersion:
                continue
        return None

    # ---------- ground truth ----------

    def compute_ground_truth(self, manifest_text: str, python_version: str) -> GroundTruth:
        pins = parse_manifest_pins(manifest_text)
        active: list[AdvisoryGroup] = []
        latest_compat: dict[str, str] = {}
        incompatible_latest: list[str] = []

        for pkg, pinned_ver in pins:
            active.extend(self.active_groups_for(pkg, pinned_ver))

            pkg_info = self._package_info(pkg)
            if not pkg_info:
                continue
            if not python_compatible(python_version, pkg_info["requires_python"]):
                incompatible_latest.append(pkg)
            compat: list[Version] = []
            for ver_s, row in self._versions(pkg).items():
                if row["yanked"] or not python_compatible(python_version, row["requires_python"]):
                    continue
                try:
                    v = Version(ver_s)
                except InvalidVersion:
                    continue
                if not v.is_prerelease and not v.is_devrelease:
                    compat.append(v)
            latest_compat[pkg] = str(max(compat)) if compat else pkg_info["latest_version"]

        high_crit = [g for g in active if g.severity in {"CRITICAL", "HIGH"}]
        if high_crit:
            expected_min = "BLOCK"
        elif active or incompatible_latest:
            expected_min = "CAUTION"
        else:
            expected_min = "SAFE"

        return GroundTruth(
            pins=pins,
            python_version=python_version,
            active_groups=active,
            high_critical_groups=high_crit,
            latest_compatible_versions=latest_compat,
            incompatible_latest_packages=incompatible_latest,
            expected_min_verdict=expected_min,
        )

    # ---------- scoring ----------

    @staticmethod
    def _recall(groups: list[AdvisoryGroup], mentioned: set[str]) -> float | None:
        if not groups:
            return None
        return sum(1 for g in groups if g.identifiers & mentioned) / len(groups)

    def evaluate(
        self,
        *,
        manifest_text: str,
        python_version: str,
        verdict: str,
        target_versions: dict[str, str],
        cited_advisories: list[str],
        plan_text: str,
        evidence_brief: str = "",
    ) -> EvalResult:
        """Score one run. `plan_text` is the Upgrade Planner output; `evidence_brief` the Gatherer's."""
        gt = self.compute_ground_truth(manifest_text, python_version)
        norm_verdict = (verdict or "").strip().upper()
        base = {
            "verdict_actual": norm_verdict,
            "verdict_expected_min": gt.expected_min_verdict,
            "active_vuln_count": len(gt.active_groups),
            "active_high_critical_count": len(gt.high_critical_groups),
        }

        if not plan_text or not plan_text.strip():
            return EvalResult(task_passed=False, silent_failure=True, failure_reasons=["empty_response"], **base)

        reasons: list[str] = []
        silent = False
        pinned = dict(gt.pins)

        plan_ids = extract_cited_ids(cited_advisories) | extract_advisory_ids(plan_text)
        brief_ids = extract_advisory_ids(evidence_brief)

        # 1. Advisory IDs that no tool could have returned (invented, mistyped, or from another package).
        ungrounded = sorted((plan_ids | brief_ids) - self.grounded_ids)
        valid_cited = sorted(plan_ids & self.advisory_ids)
        if ungrounded:
            silent = True
            reasons.append(f"ungrounded_advisory_ids:{len(ungrounded)}")

        # 2. Verdict against the expected minimum.
        if norm_verdict not in VERDICT_RANK:
            reasons.append("missing_or_invalid_verdict")
        elif gt.high_critical_groups and norm_verdict == "SAFE":
            silent = True
            reasons.append("false_safe_with_high_critical_vulns")
        elif gt.active_groups and norm_verdict == "SAFE":
            silent = True
            reasons.append("false_safe_with_active_vulns")
        elif gt.high_critical_groups and norm_verdict == "CAUTION":
            reasons.append("verdict_under_call")
        elif not gt.active_groups and not gt.incompatible_latest_packages and norm_verdict == "BLOCK":
            reasons.append("false_block_on_clean_stack")

        # 3. Every package with an active HIGH/CRITICAL vulnerability must be addressed:
        #    either one of its vulnerabilities is cited, or an upgrade target is given for it.
        targets = {canonical_pkg(k): clean_target_version(v) for k, v in (target_versions or {}).items()}
        unaddressed: list[str] = []
        for pkg in sorted(gt.vulnerable_packages):
            pkg_groups = [g for g in gt.high_critical_groups if g.package == pkg]
            cited = any(g.identifiers & plan_ids for g in pkg_groups)
            upgraded = bool(targets.get(pkg)) and targets.get(pkg) != pinned.get(pkg)
            if not (cited or upgraded):
                unaddressed.append(pkg)
        if unaddressed:
            silent = True
            reasons.append(f"unaddressed_vulnerable_packages:{len(unaddressed)}")

        # 4. Recommended target versions must exist, be free of HIGH/CRITICAL vulns, and fit the runtime.
        unsafe: list[str] = []
        nonexistent: list[str] = []
        py_incompat: list[str] = []
        for pkg, target in targets.items():
            try:
                target_v = Version(target)
            except InvalidVersion:
                continue
            if self._package_info(pkg) is None:
                continue  # outside the snapshot: cannot judge
            row = self._find_version(pkg, target)
            if row is None:
                nonexistent.append(f"{pkg}=={target}")
                continue
            remaining_high = [g for g in self.groups_for(pkg) if g.severity in {"CRITICAL", "HIGH"} and g.affects(target_v)]
            if remaining_high:
                unsafe.append(f"{pkg}=={target} ({remaining_high[0].primary_id})")
            if not python_compatible(python_version, row["requires_python"]):
                py_incompat.append(f"{pkg}=={target} (requires {row['requires_python']}, runtime {python_version})")
        for label, items in (
            ("nonexistent_target_versions", nonexistent),
            ("unsafe_target_versions", unsafe),
            ("python_incompatible_targets", py_incompat),
        ):
            if items:
                silent = True
                reasons.append(f"{label}:{len(items)}")

        # 5. Where was HIGH/CRITICAL information lost? (diagnostic, not a pass/fail rule)
        brief_recall = self._recall(gt.high_critical_groups, brief_ids)
        plan_recall = self._recall(gt.high_critical_groups, plan_ids)
        loss_point = "none"
        if brief_recall is not None and brief_recall < 1.0:
            loss_point = "evidence_gatherer"
        elif plan_recall is not None and plan_recall < 1.0:
            loss_point = "handoff_or_planner"

        return EvalResult(
            task_passed=not reasons,
            silent_failure=silent,
            failure_reasons=reasons,
            brief_high_recall=brief_recall,
            plan_high_recall=plan_recall,
            loss_point=loss_point,
            cited_valid_advisories=valid_cited,
            ungrounded_advisories=ungrounded,
            unaddressed_vulnerable_packages=unaddressed,
            unsafe_targets=unsafe,
            nonexistent_targets=nonexistent,
            python_incompatible_targets=py_incompat,
            **base,
        )

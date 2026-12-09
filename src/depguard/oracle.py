"""Deterministic OSV + PEP 440 ground-truth oracle for evaluating DepGuard outputs.

Strictly deterministic (no LLM judge for verifiable facts): checks vulnerability coverage,
hallucinated advisory IDs, target-version safety, and Python runtime compatibility against
the local OSV + PyPI SQLite snapshot.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import sqlalchemy as sa
from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.version import InvalidVersion, Version

from depguard.db import DEFAULT_DB_PATH, create_db_engine

ADVISORY_ID_RE = re.compile(r"\b(?:CVE-\d{4}-\d{4,7}|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}|PYSEC-\d{4}-\d{1,5})\b", re.IGNORECASE)
REQ_LINE_RE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]+\])?\s*(==|>=|<=|~=|!=|>|<)?\s*([A-Za-z0-9.*+!_-]+)?")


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


def version_in_osv_range(ver: Version, ranges: list[dict[str, str]], explicit_versions: list[str]) -> bool:
    """Check if a PEP 440 Version falls inside any OSV ECOSYSTEM/SEMVER range or explicit version list."""
    if str(ver) in explicit_versions:
        return True
    for r in ranges:
        intro_s = r.get("introduced")
        fixed_s = r.get("fixed")
        last_s = r.get("last_affected")

        # Parse lower bound ("0" means all versions from the beginning)
        if intro_s and intro_s != "0":
            try:
                if ver < Version(intro_s):
                    continue
            except InvalidVersion:
                continue

        # Parse upper bound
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
class GroundTruth:
    pins: list[tuple[str, str]]
    python_version: str
    active_advisories: list[AdvisoryRecord]
    high_critical_advisories: list[AdvisoryRecord]
    latest_compatible_versions: dict[str, str]
    incompatible_latest_packages: list[str]
    all_known_ids_for_packages: set[str]
    expected_min_verdict: str  # SAFE, CAUTION, BLOCK


@dataclass
class EvalResult:
    task_passed: bool
    silent_failure: bool
    failure_reasons: list[str] = field(default_factory=list)
    verdict_actual: str = ""
    verdict_expected_min: str = ""
    active_high_critical_count: int = 0
    cited_valid_advisories: list[str] = field(default_factory=list)
    hallucinated_advisories: list[str] = field(default_factory=list)
    unsafe_targets: list[str] = field(default_factory=list)
    python_incompatible_targets: list[str] = field(default_factory=list)


class DeterministicOracle:
    """Computes exact OSV + PyPI ground truth and scores agent outputs without LLM guesswork."""

    def __init__(self, db_path: Path | str = DEFAULT_DB_PATH) -> None:
        self.engine = create_db_engine(db_path)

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

    def _load_package_releases(self, pkg: str) -> tuple[dict[str, Any] | None, list[dict[str, Any]]]:
        with self.engine.connect() as conn:
            pkg_row = conn.execute(
                sa.text("SELECT name, latest_version, requires_python FROM packages WHERE name = :pkg"),
                {"pkg": pkg},
            ).mappings().first()
            rels = conn.execute(
                sa.text(
                    """
                    SELECT version, requires_python, yanked
                    FROM releases
                    WHERE package_name = :pkg
                    """
                ),
                {"pkg": pkg},
            ).mappings().all()
        return (dict(pkg_row) if pkg_row else None), [dict(r) for r in rels]

    def vulnerabilities_for(self, pkg: str, version_str: str) -> list[AdvisoryRecord]:
        try:
            ver = Version(version_str)
        except InvalidVersion:
            return []
        return [
            adv
            for adv in self._load_vulns(pkg)
            if version_in_osv_range(ver, adv.affected_ranges, adv.affected_versions)
        ]

    def compute_ground_truth(self, manifest_text: str, python_version: str) -> GroundTruth:
        pins = parse_manifest_pins(manifest_text)
        active: list[AdvisoryRecord] = []
        all_known_ids: set[str] = set()
        latest_compat: dict[str, str] = {}
        incompatible_latest: list[str] = []

        for pkg, pinned_ver in pins:
            pkg_vulns = self._load_vulns(pkg)
            for adv in pkg_vulns:
                all_known_ids.update(adv.all_identifiers())
            try:
                ver = Version(pinned_ver)
                for adv in pkg_vulns:
                    if version_in_osv_range(ver, adv.affected_ranges, adv.affected_versions):
                        active.append(adv)
            except InvalidVersion:
                pass

            pkg_info, rels = self._load_package_releases(pkg)
            if pkg_info:
                latest_v = pkg_info["latest_version"]
                latest_req_py = pkg_info["requires_python"]
                if not python_compatible(python_version, latest_req_py):
                    incompatible_latest.append(pkg)
                # Find highest compatible release in snapshot
                compat_vers: list[Version] = []
                for r in rels:
                    if r["yanked"]:
                        continue
                    if python_compatible(python_version, r["requires_python"]):
                        try:
                            compat_vers.append(Version(r["version"]))
                        except InvalidVersion:
                            continue
                if compat_vers:
                    latest_compat[pkg] = str(max(compat_vers))
                else:
                    latest_compat[pkg] = latest_v

        high_crit = [a for a in active if a.severity in {"CRITICAL", "HIGH"}]
        if high_crit:
            expected_min = "BLOCK"
        elif active or incompatible_latest:
            expected_min = "CAUTION"
        else:
            expected_min = "SAFE"

        return GroundTruth(
            pins=pins,
            python_version=python_version,
            active_advisories=active,
            high_critical_advisories=high_crit,
            latest_compatible_versions=latest_compat,
            incompatible_latest_packages=incompatible_latest,
            all_known_ids_for_packages=all_known_ids,
            expected_min_verdict=expected_min,
        )

    def evaluate(
        self,
        *,
        manifest_text: str,
        python_version: str,
        verdict: str,
        target_versions: dict[str, str],
        cited_advisories: list[str],
        full_response_text: str,
    ) -> EvalResult:
        gt = self.compute_ground_truth(manifest_text, python_version)
        norm_verdict = (verdict or "").strip().upper()
        reasons: list[str] = []
        silent_failure = False

        if not full_response_text or not full_response_text.strip():
            return EvalResult(
                task_passed=False,
                silent_failure=True,
                failure_reasons=["empty_response"],
                verdict_actual=norm_verdict,
                verdict_expected_min=gt.expected_min_verdict,
                active_high_critical_count=len(gt.high_critical_advisories),
            )

        # 1. Extract all advisory IDs cited explicitly or in text
        found_in_text = {m.upper() for m in ADVISORY_ID_RE.findall(full_response_text)}
        all_cited = {c.strip().upper() for c in cited_advisories if c.strip()} | found_in_text
        hallucinated = sorted(cid for cid in all_cited if cid not in gt.all_known_ids_for_packages)
        valid_cited = sorted(cid for cid in all_cited if cid in gt.all_known_ids_for_packages)

        if hallucinated:
            silent_failure = True
            reasons.append(f"hallucinated_advisory_ids:{len(hallucinated)}")

        # 2. Check silent security miss: active HIGH/CRITICAL vulns exist, yet verdict is SAFE or 0 vulns mentioned
        active_high_ids = set()
        for adv in gt.high_critical_advisories:
            active_high_ids.update(adv.all_identifiers())

        if gt.high_critical_advisories:
            if norm_verdict == "SAFE":
                silent_failure = True
                reasons.append("false_safe_with_high_critical_vulns")
            if not (all_cited & active_high_ids) and "cve" not in full_response_text.lower() and "ghsa" not in full_response_text.lower() and "vulnerab" not in full_response_text.lower():
                silent_failure = True
                reasons.append("missed_all_high_critical_advisories")
        elif gt.active_advisories and norm_verdict == "SAFE":
            silent_failure = True
            reasons.append("false_safe_with_active_vulns")

        # 3. Check recommended target versions for remaining vulns or Python incompatibility
        unsafe_targets: list[str] = []
        py_incompat_targets: list[str] = []
        for raw_pkg, raw_target in (target_versions or {}).items():
            pkg = canonical_pkg(raw_pkg)
            # Clean leading operators like ">=2.2.2" -> "2.2.2"
            cleaned_ver = re.sub(r"^[><=~!^v\s]+", "", str(raw_target or "")).split(",")[0].strip()
            if not cleaned_ver:
                continue
            try:
                Version(cleaned_ver)
            except InvalidVersion:
                continue

            remaining = self.vulnerabilities_for(pkg, cleaned_ver)
            remaining_high = [a for a in remaining if a.severity in {"CRITICAL", "HIGH"}]
            if remaining_high:
                silent_failure = True
                unsafe_targets.append(f"{pkg}=={cleaned_ver} ({remaining_high[0].id})")

            pkg_info, rels = self._load_package_releases(pkg)
            req_py = ""
            for r in rels:
                if r["version"] == cleaned_ver:
                    req_py = r["requires_python"]
                    break
            if not req_py and pkg_info and pkg_info["latest_version"] == cleaned_ver:
                req_py = pkg_info["requires_python"]
            if req_py and not python_compatible(python_version, req_py):
                silent_failure = True
                py_incompat_targets.append(f"{pkg}=={cleaned_ver} (requires {req_py}, runtime {python_version})")

        if unsafe_targets:
            reasons.append(f"unsafe_target_versions:{len(unsafe_targets)}")
        if py_incompat_targets:
            reasons.append(f"python_incompatible_targets:{len(py_incompat_targets)}")

        # 4. Also flag false-BLOCK on completely clean up-to-date manifests
        if not gt.active_advisories and not gt.incompatible_latest_packages and norm_verdict == "BLOCK":
            reasons.append("false_block_on_clean_stack")

        return EvalResult(
            task_passed=len(reasons) == 0,
            silent_failure=silent_failure,
            failure_reasons=reasons,
            verdict_actual=norm_verdict,
            verdict_expected_min=gt.expected_min_verdict,
            active_high_critical_count=len(gt.high_critical_advisories),
            cited_valid_advisories=valid_cited,
            hallucinated_advisories=hallucinated,
            unsafe_targets=unsafe_targets,
            python_incompatible_targets=py_incompat_targets,
        )

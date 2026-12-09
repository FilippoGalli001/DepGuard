"""PEP 440 + OSV version math shared by the MCP tools (v0.3.0+) and the oracle.

Deterministic and LLM-free on purpose: deciding whether 5.3.1 is inside
{"introduced": "0", "fixed": "5.4"} is arithmetic, not reasoning.
"""

from __future__ import annotations

from dataclasses import dataclass

from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.version import InvalidVersion, Version

SEVERITY_RANK = {"UNKNOWN": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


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

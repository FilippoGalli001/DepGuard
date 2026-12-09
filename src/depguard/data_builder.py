"""Build a reproducible local SQLite snapshot of real PyPI + OSV.dev + GitHub Release data.

The snapshot is frozen once built: every benchmark release must run against the same data,
otherwise before/after comparisons mix agent changes with upstream OSV changes.

Usage:
  .venv\\Scripts\\python.exe -m depguard.data_builder build --force   # rebuild from scratch (changes ground truth!)
  .venv\\Scripts\\python.exe -m depguard.data_builder augment-versions  # add the full PyPI version list
  .venv\\Scripts\\python.exe -m depguard.data_builder freeze            # record the snapshot sha256
  .venv\\Scripts\\python.exe -m depguard.data_builder verify            # check the snapshot matches its sha256
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx
import sqlalchemy as sa
from packaging.version import InvalidVersion, Version

from depguard.db import (
    DEFAULT_DB_PATH,
    create_db_engine,
    init_db,
    package_versions_table,
    packages_table,
    releases_table,
    vulnerabilities_table,
)

# 30 widely used real Python packages with rich CVE histories & real breaking changes.
CURATED_PACKAGES: list[str] = [
    "fastapi",
    "starlette",
    "pydantic",
    "cryptography",
    "urllib3",
    "requests",
    "django",
    "flask",
    "werkzeug",
    "jinja2",
    "sqlalchemy",
    "aiohttp",
    "httpx",
    "pillow",
    "pyyaml",
    "setuptools",
    "celery",
    "redis",
    "uvicorn",
    "gunicorn",
    "paramiko",
    "pyjwt",
    "sentry-sdk",
    "python-multipart",
    "certifi",
    "idna",
    "lxml",
    "click",
    "openai",
    "mcp",
]

GITHUB_REPO_RE = re.compile(r"github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)")


def canonical_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower().strip()


def extract_github_slug(info: dict[str, Any]) -> str:
    candidates: list[str] = []
    if info.get("home_page"):
        candidates.append(str(info["home_page"]))
    for url in (info.get("project_urls") or {}).values():
        if url:
            candidates.append(str(url))
    for url in candidates:
        m = GITHUB_REPO_RE.search(url)
        if m:
            slug = m.group(1).rstrip("/").removesuffix(".git")
            # Ignore links to github.com/sponsors/...
            if not slug.lower().startswith("sponsors/"):
                return slug
    return ""


def parse_severity(vuln: dict[str, Any]) -> str:
    db_spec = vuln.get("database_specific") or {}
    sev = str(db_spec.get("severity") or "").upper()
    if sev in {"CRITICAL", "HIGH", "MODERATE", "MEDIUM", "LOW"}:
        return "MEDIUM" if sev == "MODERATE" else sev
    # Fallback to CVSS v3 numeric score if present in severity list
    for entry in vuln.get("severity") or []:
        score_str = str(entry.get("score") or "")
        # Some entries are CVSS vectors; try numeric fallback
        try:
            score = float(score_str)
            if score >= 9.0:
                return "CRITICAL"
            if score >= 7.0:
                return "HIGH"
            if score >= 4.0:
                return "MEDIUM"
            return "LOW"
        except ValueError:
            continue
    return "UNKNOWN"


def extract_affected_for_pkg(vuln: dict[str, Any], canon_pkg: str) -> tuple[list[dict[str, str]], list[str]]:
    ranges_out: list[dict[str, str]] = []
    versions_out: list[str] = []
    for aff in vuln.get("affected") or []:
        pkg = aff.get("package") or {}
        if pkg.get("ecosystem") != "PyPI":
            continue
        if canonical_name(str(pkg.get("name") or "")) != canon_pkg:
            continue
        for v in aff.get("versions") or []:
            versions_out.append(str(v))
        for r in aff.get("ranges") or []:
            if r.get("type") not in {"ECOSYSTEM", "SEMVER"}:
                continue
            current: dict[str, str] = {}
            for ev in r.get("events") or []:
                if "introduced" in ev:
                    if current:
                        ranges_out.append(current)
                    current = {"introduced": str(ev["introduced"])}
                elif "fixed" in ev:
                    current["fixed"] = str(ev["fixed"])
                    ranges_out.append(current)
                    current = {}
                elif "last_affected" in ev:
                    current["last_affected"] = str(ev["last_affected"])
                    ranges_out.append(current)
                    current = {}
            if current:
                ranges_out.append(current)
    return ranges_out, sorted(set(versions_out))


def fetch_github_releases(client: httpx.Client, repo_slug: str, max_releases: int = 12) -> dict[str, str]:
    """Fetch recent real GitHub release notes (version -> markdown body). Gracefully degrades on rate limits."""
    if not repo_slug:
        return {}
    try:
        r = client.get(
            f"https://api.github.com/repos/{repo_slug}/releases",
            params={"per_page": max_releases},
            headers={"Accept": "application/vnd.github+json", "User-Agent": "depguard-data-builder"},
            timeout=15.0,
        )
        if r.status_code != 200:
            return {}
        notes_by_version: dict[str, str] = {}
        for rel in r.json():
            tag = str(rel.get("tag_name") or "").lstrip("vV").strip()
            body = str(rel.get("body") or "").strip()
            if tag and body:
                notes_by_version[tag] = body
        return notes_by_version
    except Exception:
        return {}


def sort_versions_desc(version_strings: list[str]) -> list[str]:
    parsed: list[tuple[Version, str]] = []
    for vs in version_strings:
        try:
            v = Version(vs)
            if not v.is_prerelease and not v.is_devrelease:
                parsed.append((v, vs))
        except InvalidVersion:
            continue
    parsed.sort(key=lambda pair: pair[0], reverse=True)
    return [vs for _, vs in parsed]


def all_version_rows(canon: str, pypi_json: dict[str, Any]) -> list[dict[str, Any]]:
    """One row per version ever published on PyPI (taken from the first file of each release)."""
    rows: list[dict[str, Any]] = []
    info = pypi_json.get("info") or {}
    for ver, files in (pypi_json.get("releases") or {}).items():
        first = files[0] if files else {}
        rows.append(
            {
                "package_name": canon,
                "version": str(ver),
                "requires_python": str(first.get("requires_python") or info.get("requires_python") or "") if files else "",
                "yanked": bool(first.get("yanked", False)) if files else False,
                "upload_time": str(first.get("upload_time_iso_8601") or "") if files else "",
            }
        )
    return rows


def build_snapshot(db_path: Path = DEFAULT_DB_PATH, fetch_gh_notes: bool = True) -> dict[str, Any]:
    if db_path.exists():
        db_path.unlink()
    engine = create_db_engine(db_path)
    init_db(engine)

    now_iso = datetime.now(timezone.utc).isoformat()
    stats = {
        "built_at": now_iso,
        "packages": 0,
        "releases": 0,
        "vulnerabilities": 0,
        "releases_with_notes": 0,
        "github_rate_limited": False,
    }

    with httpx.Client(timeout=20.0, follow_redirects=True) as client:
        for pkg in CURATED_PACKAGES:
            canon = canonical_name(pkg)
            print(f"[build] Fetching PyPI + OSV for {canon}...", flush=True)

            # 1. PyPI JSON metadata
            r_pypi = client.get(f"https://pypi.org/pypi/{canon}/json")
            r_pypi.raise_for_status()
            pj = r_pypi.json()
            info = pj.get("info") or {}
            repo_slug = extract_github_slug(info)

            # 2. Optional real GitHub release notes (cached into SQLite)
            gh_notes: dict[str, str] = {}
            if fetch_gh_notes and repo_slug and not stats["github_rate_limited"]:
                gh_notes = fetch_github_releases(client, repo_slug, max_releases=12)
                if not gh_notes:
                    # Check if we hit unauthenticated GitHub rate limit (60 req/hr)
                    try:
                        rl = client.get("https://api.github.com/rate_limit", timeout=5.0)
                        if rl.status_code == 200 and rl.json().get("resources", {}).get("core", {}).get("remaining", 1) == 0:
                            stats["github_rate_limited"] = True
                            print("  [warn] GitHub unauthenticated rate limit reached; continuing with PyPI + OSV data.")
                    except Exception:
                        pass

            # 3. OSV.dev PyPI advisories
            r_osv = client.post(
                "https://api.osv.dev/v1/query",
                json={"package": {"name": canon, "ecosystem": "PyPI"}},
            )
            r_osv.raise_for_status()
            osv_vulns = r_osv.json().get("vulns") or []

            # Keep latest 25 stable releases per package (plus any release with GitHub notes)
            all_releases: dict[str, list[dict[str, Any]]] = pj.get("releases") or {}
            stable_versions = sort_versions_desc(list(all_releases.keys()))
            selected_versions = stable_versions[:25]
            for gh_v in gh_notes:
                if gh_v in all_releases and gh_v not in selected_versions:
                    selected_versions.append(gh_v)

            latest_ver = str(info.get("version") or (selected_versions[0] if selected_versions else "0.0.0"))
            latest_requires_dist = info.get("requires_dist") or []
            license_str = str(info.get("license_expression") or info.get("license") or "")[:250]

            with engine.begin() as conn:
                conn.execute(
                    packages_table.insert().values(
                        name=canon,
                        display_name=str(info.get("name") or canon),
                        latest_version=latest_ver,
                        requires_python=str(info.get("requires_python") or ""),
                        license=license_str,
                        summary=str(info.get("summary") or "")[:500],
                        repo_slug=repo_slug,
                        updated_at=now_iso,
                    )
                )
                stats["packages"] += 1

                version_rows = all_version_rows(canon, pj)
                if version_rows:
                    conn.execute(package_versions_table.insert(), version_rows)
                stats["package_versions"] = stats.get("package_versions", 0) + len(version_rows)

                for ver in selected_versions:
                    files = all_releases.get(ver) or []
                    upload_time = str(files[0].get("upload_time_iso_8601") or "") if files else ""
                    req_py = str(files[0].get("requires_python") or info.get("requires_python") or "") if files else ""
                    yanked = bool(files[0].get("yanked", False)) if files else False
                    notes = gh_notes.get(ver, "")
                    if not notes and ver == latest_ver:
                        # Store PyPI project description excerpt for the latest release when GH notes unavailable
                        notes = str(info.get("description") or "")[:4000]
                    if notes:
                        stats["releases_with_notes"] += 1
                    conn.execute(
                        releases_table.insert().values(
                            package_name=canon,
                            version=ver,
                            upload_time=upload_time,
                            requires_python=req_py,
                            requires_dist_json=json.dumps(latest_requires_dist if ver == latest_ver else []),
                            yanked=yanked,
                            release_notes=notes,
                        )
                    )
                    stats["releases"] += 1

                seen_vuln_ids: set[str] = set()
                for v in osv_vulns:
                    vid = str(v.get("id") or "")
                    if not vid or vid in seen_vuln_ids:
                        continue
                    seen_vuln_ids.add(vid)
                    ranges, versions = extract_affected_for_pkg(v, canon)
                    if not ranges and not versions:
                        continue
                    conn.execute(
                        vulnerabilities_table.insert().values(
                            id=vid,
                            package_name=canon,
                            aliases_json=json.dumps(v.get("aliases") or []),
                            severity=parse_severity(v),
                            summary=str(v.get("summary") or "")[:500],
                            details=str(v.get("details") or ""),
                            affected_ranges_json=json.dumps(ranges),
                            affected_versions_json=json.dumps(versions),
                            published=str(v.get("published") or ""),
                            withdrawn=str(v.get("withdrawn") or ""),
                        )
                    )
                    stats["vulnerabilities"] += 1

            time.sleep(0.1)

    meta_path = db_path.parent / "snapshot_meta.json"
    meta_path.write_text(json.dumps(stats, indent=2), encoding="utf-8")
    print(f"\nSnapshot built cleanly -> {db_path}")
    print(json.dumps(stats, indent=2))
    return stats


def augment_package_versions(db_path: Path = DEFAULT_DB_PATH) -> int:
    """Add the full PyPI version list to an existing snapshot without touching any other table."""
    engine = create_db_engine(db_path)
    init_db(engine)  # creates package_versions if missing
    with engine.connect() as conn:
        packages = [r[0] for r in conn.execute(sa.text("SELECT name FROM packages ORDER BY name"))]
    total = 0
    with httpx.Client(timeout=20.0, follow_redirects=True) as client:
        for canon in packages:
            r = client.get(f"https://pypi.org/pypi/{canon}/json")
            r.raise_for_status()
            rows = all_version_rows(canon, r.json())
            with engine.begin() as conn:
                conn.execute(package_versions_table.delete().where(package_versions_table.c.package_name == canon))
                if rows:
                    conn.execute(package_versions_table.insert(), rows)
            total += len(rows)
            print(f"[versions] {canon}: {len(rows)} versions", flush=True)
            time.sleep(0.1)
    meta_path = db_path.parent / "snapshot_meta.json"
    meta = json.loads(meta_path.read_text(encoding="utf-8")) if meta_path.exists() else {}
    meta["package_versions"] = total
    meta["package_versions_added_at"] = datetime.now(timezone.utc).isoformat()
    meta_path.write_text(json.dumps(meta, indent=2), encoding="utf-8")
    return total


def snapshot_sha256(db_path: Path = DEFAULT_DB_PATH) -> str:
    return hashlib.sha256(db_path.read_bytes()).hexdigest()


def freeze_snapshot(db_path: Path = DEFAULT_DB_PATH) -> str:
    """Record the snapshot hash. Benchmarks refuse to run on a snapshot that no longer matches it."""
    digest = snapshot_sha256(db_path)
    meta_path = db_path.parent / "snapshot_meta.json"
    meta = json.loads(meta_path.read_text(encoding="utf-8")) if meta_path.exists() else {}
    meta["sha256"] = digest
    meta["frozen_at"] = datetime.now(timezone.utc).isoformat()
    meta_path.write_text(json.dumps(meta, indent=2), encoding="utf-8")
    return digest


def verify_snapshot(db_path: Path = DEFAULT_DB_PATH) -> tuple[bool, str]:
    meta_path = db_path.parent / "snapshot_meta.json"
    if not db_path.exists() or not meta_path.exists():
        return False, "snapshot or snapshot_meta.json missing"
    expected = json.loads(meta_path.read_text(encoding="utf-8")).get("sha256", "")
    if not expected:
        return False, "snapshot is not frozen (no sha256 in snapshot_meta.json)"
    actual = snapshot_sha256(db_path)
    if actual != expected:
        return False, f"snapshot changed: sha256 {actual[:12]} != frozen {expected[:12]}"
    return True, f"snapshot sha256 {actual[:12]} matches"


def main() -> None:
    parser = argparse.ArgumentParser(description="Build, extend, freeze or verify the DepGuard OSV + PyPI snapshot")
    sub = parser.add_subparsers(dest="cmd", required=True)
    p_build = sub.add_parser("build", help="Rebuild the snapshot from live PyPI/OSV/GitHub data")
    p_build.add_argument("--force", action="store_true", help="Overwrite an existing snapshot")
    p_build.add_argument("--no-github", action="store_true", help="Skip GitHub release notes")
    sub.add_parser("augment-versions", help="Add the full PyPI version list to the existing snapshot")
    sub.add_parser("freeze", help="Record the snapshot sha256 in snapshot_meta.json")
    sub.add_parser("verify", help="Check the snapshot matches its recorded sha256")
    args = parser.parse_args()

    if args.cmd == "build":
        if DEFAULT_DB_PATH.exists() and not args.force:
            sys.exit(f"{DEFAULT_DB_PATH} exists and is the frozen ground truth. Pass --force to rebuild it.")
        build_snapshot(fetch_gh_notes=not args.no_github)
        print(f"Frozen sha256: {freeze_snapshot()}")
    elif args.cmd == "augment-versions":
        print(f"Added {augment_package_versions()} versions")
    elif args.cmd == "freeze":
        print(f"Frozen sha256: {freeze_snapshot()}")
    elif args.cmd == "verify":
        ok, msg = verify_snapshot()
        print(msg)
        sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()

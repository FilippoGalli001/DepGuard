"""Streamable HTTP MCP server exposing local OSV + PyPI SQLite tools for DepGuard."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, NoReturn

import sentry_sdk
import sqlalchemy as sa
from mcp.server import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from packaging.version import InvalidVersion, Version

from depguard.db import DEFAULT_DB_PATH, create_db_engine
from depguard.versions import (
    SEVERITY_RANK,
    AdvisoryGroup,
    AdvisoryRecord,
    group_advisories,
    python_compatible,
)

SUMMARY_CHARS = 200


def canonical_name(raw: str) -> str:
    """PEP 503 name ('PyYAML' -> 'pyyaml', 'python_multipart' -> 'python-multipart').

    Also drops extras and version specifiers a model may pass along ('sentry_sdk[fastapi]==2.10.0').
    """
    name = re.split(r"[\[<>=!~;\s]", raw.strip(), maxsplit=1)[0]
    return re.sub(r"[-_.]+", "-", name).lower()


def tool_failure(message: str) -> NoReturn:
    """Fail a tool call with a message the model can act on.

    ToolError text reaches the model (any other exception becomes an opaque "Error executing tool").
    MCP returns it as a successful JSON-RPC response with isError=true, and Sentry's MCPIntegration
    leaves that span "ok" (getsentry/sentry-python#7890), so mark the active mcp.server span here.
    """
    span = sentry_sdk.get_current_span()
    if span is not None:
        span.status = "error"
        span.set_attribute("mcp.tool.result.is_error", True)
    raise ToolError(message)


def create_depguard_mcp_server(db_path: Path | str = DEFAULT_DB_PATH) -> MCPServer:
    """Create the DepGuard MCPServer backed by SQLAlchemy SQLite."""
    engine = create_db_engine(db_path)
    with engine.connect() as conn:
        indexed = [r[0] for r in conn.execute(sa.text("SELECT name FROM packages ORDER BY name"))]

    def resolve(package_name: str) -> str:
        """Normalize a package name and fail loudly if the index does not have it."""
        if not package_name or not package_name.strip():
            tool_failure("package_name must be a non-empty string")
        name = canonical_name(package_name)
        if name not in indexed:
            tool_failure(
                f"Unknown package {package_name!r} (normalized: {name!r}): it is not in the DepGuard index, "
                "so its vulnerabilities are UNKNOWN, not zero. Report it as unchecked. "
                f"Indexed packages: {', '.join(indexed)}."
            )
        return name

    server = MCPServer(
        name="depguard-osv-mcp",
        instructions="Query local PyPI package metadata, release notes, and OSV vulnerability advisories.",
    )

    def load_groups(conn: sa.Connection, name: str) -> list[AdvisoryGroup]:
        rows = conn.execute(
            sa.text(
                """
                SELECT id, package_name, aliases_json, severity, summary,
                       affected_ranges_json, affected_versions_json
                FROM vulnerabilities
                WHERE package_name = :pkg AND withdrawn = ''
                """
            ),
            {"pkg": name},
        ).mappings().all()
        return group_advisories(
            [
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
        )

    def load_releases(conn: sa.Connection, name: str, python_version: str) -> list[Version]:
        """Final, non-yanked releases (optionally only those supporting python_version), ascending."""
        rows = conn.execute(
            sa.text("SELECT version, requires_python, yanked FROM package_versions WHERE package_name = :pkg"),
            {"pkg": name},
        ).mappings().all()
        out: list[Version] = []
        for r in rows:
            if r["yanked"] or (python_version and not python_compatible(python_version, r["requires_python"])):
                continue
            try:
                v = Version(r["version"])
            except InvalidVersion:
                continue
            if not (v.is_prerelease or v.is_devrelease):
                out.append(v)
        return sorted(out)

    @server.tool()
    def lookup_vulnerabilities(package_name: str, current_version: str, python_version: str = "") -> str:
        """Known vulnerabilities (OSV) that affect ONE exact version of a PyPI package.

        current_version: the pinned version to check, e.g. "5.3.1". To check that an upgrade
        target is safe, call again with that target version.
        python_version: optional service runtime, e.g. "3.10". Fix versions are then limited to
        releases that support it.
        Returns only advisories affecting current_version, one entry per vulnerability (GHSA/PYSEC/CVE
        aliases merged), each with the first release that fixes it, plus `first_safe_version`: the
        lowest release >= current_version affected by no known advisory. Advisories that are not
        listed do not affect current_version.
        """
        name = resolve(package_name)
        if not current_version or not current_version.strip():
            tool_failure(
                "current_version is required: pass the exact pinned version (e.g. '5.3.1'). "
                "To check an upgrade target, call again with that version."
            )
        try:
            current = Version(current_version.strip().lstrip("=v"))
        except InvalidVersion:
            tool_failure(f"current_version {current_version!r} is not a valid PEP 440 version, e.g. '5.3.1'.")
        if python_version and python_version.strip():
            try:
                Version(python_version.strip())
            except InvalidVersion:
                tool_failure(f"python_version {python_version!r} is not a version, e.g. '3.10'.")
        py = python_version.strip() if python_version else ""

        with engine.connect() as conn:
            groups = load_groups(conn, name)
            releases = load_releases(conn, name, py)
            published = {v for v in load_releases(conn, name, "")}

        def first_release_where(ok: Any) -> str | None:
            return next((str(v) for v in releases if v >= current and ok(v)), None)

        active = [g for g in groups if g.affects(current)]
        active.sort(key=lambda g: (-SEVERITY_RANK.get(g.severity, 0), g.primary_id))
        result: dict[str, Any] = {
            "package": name,
            "version": str(current),
            "python_version": py or None,
            "affected": bool(active),
            "max_severity": active[0].severity if active else None,
            "active_count": len(active),
            "active_advisories": [
                {
                    "id": g.primary_id,
                    "aliases": sorted(g.identifiers - {g.primary_id.upper()}),
                    "severity": g.severity,
                    "summary": g.summary[:SUMMARY_CHARS],
                    "fixed_in": first_release_where(lambda v, g=g: not g.affects(v)),
                }
                for g in active
            ],
            "first_safe_version": first_release_where(lambda v: not any(g.affects(v) for g in groups)),
            "latest_version": str(releases[-1]) if releases else None,
            "advisories_in_history_not_affecting_this_version": len(groups) - len(active),
        }
        if current not in published:
            result["warning"] = f"{current} is not a published final release of {name}; results use version ranges only."
        if py and result["first_safe_version"] is None and active:
            result["warning"] = (
                f"No release supporting Python {py} is free of known advisories; the service must "
                "upgrade Python or accept the remaining risk."
            )
        return json.dumps(result)

    @server.tool()
    def get_package_metadata(package_name: str) -> str:
        """Fetch latest version, Python compatibility, license, dependencies, and recent releases."""
        name = resolve(package_name)
        with engine.connect() as conn:
            pkg = conn.execute(
                sa.text(
                    """
                    SELECT name, display_name, latest_version, requires_python, license, summary, repo_slug
                    FROM packages
                    WHERE name = :pkg
                    """
                ),
                {"pkg": name},
            ).mappings().first()

            rels = conn.execute(
                sa.text(
                    """
                    SELECT version, upload_time, requires_python, requires_dist_json, yanked
                    FROM releases
                    WHERE package_name = :pkg
                    ORDER BY upload_time DESC
                    LIMIT 15
                    """
                ),
                {"pkg": name},
            ).mappings().all()

        return json.dumps(
            {
                "package": dict(pkg),
                "recent_releases": [
                    {
                        "version": r["version"],
                        "upload_time": r["upload_time"],
                        "requires_python": r["requires_python"],
                        "requires_dist": json.loads(r["requires_dist_json"] or "[]"),
                        "yanked": bool(r["yanked"]),
                    }
                    for r in rels
                ],
            }
        )

    @server.tool()
    def get_release_notes(package_name: str, limit: int = 5) -> str:
        """Fetch recent release notes and breaking-change changelogs for a PyPI package."""
        name = resolve(package_name)
        with engine.connect() as conn:
            rows = conn.execute(
                sa.text(
                    """
                    SELECT version, upload_time, requires_python, release_notes
                    FROM releases
                    WHERE package_name = :pkg AND length(release_notes) > 0
                    ORDER BY upload_time DESC
                    LIMIT :lim
                    """
                ),
                {"pkg": name, "lim": limit},
            ).mappings().all()

        return json.dumps(
            {
                "package": name,
                "count": len(rows),
                "releases": [dict(r) for r in rows],
            }
        )

    @server.tool()
    def search_packages(query: str) -> str:
        """Search indexed PyPI packages by substring in name or summary."""
        pattern = f"%{query.strip()}%"
        with engine.connect() as conn:
            rows = conn.execute(
                sa.text(
                    """
                    SELECT name, display_name, latest_version, requires_python, summary
                    FROM packages
                    WHERE name LIKE :pat OR display_name LIKE :pat OR summary LIKE :pat
                    LIMIT 10
                    """
                ),
                {"pat": pattern},
            ).mappings().all()
        return json.dumps({"query": query, "matches": [dict(r) for r in rows]})

    return server


def create_mcp_asgi_app(db_path: Path | str = DEFAULT_DB_PATH) -> Any:
    server = create_depguard_mcp_server(db_path=db_path)
    return server.streamable_http_app(stateless_http=True, json_response=True)

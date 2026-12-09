"""Streamable HTTP MCP server exposing local OSV + PyPI SQLite tools for DepGuard."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import sqlalchemy as sa
from mcp.server import MCPServer

from depguard.db import DEFAULT_DB_PATH, create_db_engine


def create_depguard_mcp_server(db_path: Path | str = DEFAULT_DB_PATH) -> MCPServer:
    """Create the DepGuard MCPServer (v0.1.0 baseline) backed by SQLAlchemy SQLite."""
    engine = create_db_engine(db_path)
    server = MCPServer(
        name="depguard-osv-mcp",
        instructions="Query local PyPI package metadata, release notes, and OSV vulnerability advisories.",
    )

    @server.tool()
    def lookup_vulnerabilities(package_name: str, current_version: str = "") -> str:
        """Look up known OSV vulnerabilities for a PyPI package."""
        if not package_name or not package_name.strip():
            raise ValueError("package_name must be a non-empty string")
        with engine.connect() as conn:
            rows = conn.execute(
                sa.text(
                    """
                    SELECT id, package_name, aliases_json, severity, summary, details,
                           affected_ranges_json, affected_versions_json, published, withdrawn
                    FROM vulnerabilities
                    WHERE package_name = :pkg
                    ORDER BY published DESC
                    """
                ),
                {"pkg": package_name},
            ).mappings().all()

        results: list[dict[str, Any]] = []
        for r in rows:
            results.append(
                {
                    "id": r["id"],
                    "package": r["package_name"],
                    "aliases": json.loads(r["aliases_json"] or "[]"),
                    "severity": r["severity"],
                    "summary": r["summary"],
                    "details": r["details"],
                    "affected_ranges": json.loads(r["affected_ranges_json"] or "[]"),
                    "affected_versions": json.loads(r["affected_versions_json"] or "[]"),
                    "published": r["published"],
                    "withdrawn": r["withdrawn"],
                }
            )
        return json.dumps(
            {
                "query_package": package_name,
                "current_version": current_version,
                "count": len(results),
                "vulnerabilities": results,
            }
        )

    @server.tool()
    def get_package_metadata(package_name: str) -> str:
        """Fetch latest version, Python compatibility, license, dependencies, and recent releases."""
        if not package_name or not package_name.strip():
            raise ValueError("package_name must be a non-empty string")
        with engine.connect() as conn:
            pkg = conn.execute(
                sa.text(
                    """
                    SELECT name, display_name, latest_version, requires_python, license, summary, repo_slug
                    FROM packages
                    WHERE name = :pkg
                    """
                ),
                {"pkg": package_name},
            ).mappings().first()

            if pkg is None:
                raise LookupError(f"Package not found in local index: {package_name!r}")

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
                {"pkg": package_name},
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
        if not package_name or not package_name.strip():
            raise ValueError("package_name must be a non-empty string")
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
                {"pkg": package_name, "lim": limit},
            ).mappings().all()

        return json.dumps(
            {
                "package": package_name,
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

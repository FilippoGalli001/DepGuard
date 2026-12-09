"""SQLAlchemy Core schema and engine helpers for DepGuard's local OSV + PyPI SQLite DB."""

from __future__ import annotations

from pathlib import Path

import sqlalchemy as sa

DEFAULT_DB_PATH = Path("data/depguard.db")

metadata = sa.MetaData()

packages_table = sa.Table(
    "packages",
    metadata,
    sa.Column("name", sa.String(128), primary_key=True),  # canonical PEP 503 lower-hyphenated
    sa.Column("display_name", sa.String(128), nullable=False),
    sa.Column("latest_version", sa.String(64), nullable=False),
    sa.Column("requires_python", sa.String(128), nullable=False, default=""),
    sa.Column("license", sa.String(256), nullable=False, default=""),
    sa.Column("summary", sa.Text, nullable=False, default=""),
    sa.Column("repo_slug", sa.String(256), nullable=False, default=""),
    sa.Column("updated_at", sa.String(64), nullable=False, default=""),
)

releases_table = sa.Table(
    "releases",
    metadata,
    sa.Column("id", sa.Integer, primary_key=True, autoincrement=True),
    sa.Column("package_name", sa.String(128), sa.ForeignKey("packages.name"), nullable=False),
    sa.Column("version", sa.String(64), nullable=False),
    sa.Column("upload_time", sa.String(64), nullable=False, default=""),
    sa.Column("requires_python", sa.String(128), nullable=False, default=""),
    sa.Column("requires_dist_json", sa.Text, nullable=False, default="[]"),
    sa.Column("yanked", sa.Boolean, nullable=False, default=False),
    sa.Column("release_notes", sa.Text, nullable=False, default=""),
)

# Every version ever published on PyPI (no notes). The agent's tools never read this table:
# only the oracle does, to tell real target versions from invented ones.
package_versions_table = sa.Table(
    "package_versions",
    metadata,
    sa.Column("package_name", sa.String(128), sa.ForeignKey("packages.name"), primary_key=True),
    sa.Column("version", sa.String(64), primary_key=True),
    sa.Column("requires_python", sa.String(128), nullable=False, default=""),
    sa.Column("yanked", sa.Boolean, nullable=False, default=False),
    sa.Column("upload_time", sa.String(64), nullable=False, default=""),
)

vulnerabilities_table = sa.Table(
    "vulnerabilities",
    metadata,
    sa.Column("id", sa.String(128), primary_key=True),
    sa.Column("package_name", sa.String(128), sa.ForeignKey("packages.name"), nullable=False),
    sa.Column("aliases_json", sa.Text, nullable=False, default="[]"),
    sa.Column("severity", sa.String(32), nullable=False, default="UNKNOWN"),
    sa.Column("summary", sa.Text, nullable=False, default=""),
    sa.Column("details", sa.Text, nullable=False, default=""),
    sa.Column("affected_ranges_json", sa.Text, nullable=False, default="[]"),
    sa.Column("affected_versions_json", sa.Text, nullable=False, default="[]"),
    sa.Column("published", sa.String(64), nullable=False, default=""),
    sa.Column("withdrawn", sa.String(64), nullable=False, default=""),
)


def create_db_engine(db_path: Path | str = DEFAULT_DB_PATH) -> sa.Engine:
    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    return sa.create_engine(
        f"sqlite:///{path.resolve().as_posix()}",
        connect_args={"check_same_thread": False},
        future=True,
    )


def init_db(engine: sa.Engine) -> None:
    metadata.create_all(engine)

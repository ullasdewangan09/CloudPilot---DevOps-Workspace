#!/usr/bin/env python3
"""
CloudPilot Unified Database Migration & Adoption CLI.

Examples:
    python scripts/db_migrate.py status
    python scripts/db_migrate.py upgrade
    python scripts/db_migrate.py check
    python scripts/db_migrate.py adopt --dry-run
    python scripts/db_migrate.py adopt --reconcile-partial
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from alembic import command
from alembic.util.exc import CommandError
from sqlalchemy import create_engine

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from backend.migrations.adopt import (
    adopt_or_migrate_database,
    build_alembic_config,
    inspect_database_state,
)
from backend.migrations.metadata import resolve_database_url


def _resolve_cli_url(explicit_url: str | None) -> str:
    return resolve_database_url(explicit_url)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="CloudPilot Unified Database Migration CLI")
    parser.add_argument(
        "action",
        choices=["status", "upgrade", "downgrade", "current", "history", "check", "adopt"],
        help="Migration operation to perform",
    )
    parser.add_argument("--revision", default="head", help="Target Alembic revision (default: head)")
    parser.add_argument("--database-url", default=None, help="Explicit PostgreSQL URL override")
    parser.add_argument("--reconcile-partial", action="store_true", help="Create missing tables on partial DBs cleanly")
    parser.add_argument("--dry-run", action="store_true", help="Inspect without writing to the database")
    args = parser.parse_args(argv)

    db_url = _resolve_cli_url(args.database_url)
    cfg = build_alembic_config(db_url)

    if args.action == "status":
        engine = create_engine(db_url, pool_pre_ping=True)
        try:
            report = inspect_database_state(engine)
        finally:
            engine.dispose()
        print(f"Database:       {report.database_name}")
        print(f"State:          {report.state}")
        print(f"Revisions:      {report.alembic_revisions}")
        print(f"Existing Count: {len(report.existing_tables)}")
        print(f"Missing Count:  {len(report.missing_tables)}")
        if report.missing_tables:
            print(f"Missing Tables: {report.missing_tables}")
        if report.extra_tables:
            print(f"Extra Tables:   {report.extra_tables}")
        if report.existing_table_diffs:
            print(f"Schema Diffs:   {report.existing_table_diffs}")
        return 0 if not report.existing_table_diffs else 2

    if args.action == "upgrade":
        command.upgrade(cfg, args.revision)
        return 0

    if args.action == "downgrade":
        target = args.revision if args.revision != "head" else "-1"
        command.downgrade(cfg, target)
        return 0

    if args.action == "current":
        command.current(cfg, verbose=True)
        return 0

    if args.action == "history":
        command.history(cfg, verbose=True)
        return 0

    if args.action == "check":
        try:
            command.check(cfg)
            print("Alembic check passed: database matches unified ORM metadata cleanly.")
            return 0
        except CommandError as exc:
            print(f"Alembic check failed: {exc}", file=sys.stderr)
            return 1

    if args.action == "adopt":
        report = adopt_or_migrate_database(
            db_url,
            reconcile_partial=args.reconcile_partial,
            dry_run=args.dry_run,
        )
        print(f"Database: {report.database_name}")
        print(f"State:    {report.state}")
        print(f"Action:   {report.action_taken}")
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())

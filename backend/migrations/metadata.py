"""
Unified SQLAlchemy MetaData loader for CloudPilot (Auth Service + Cloud Service).

Both microservices share a single PostgreSQL database with direct cross-service
foreign keys (e.g., cloud_accounts.workspace_id -> workspaces.id,
cloud_sync_jobs.triggered_by_user_id -> users.id).

Because both services expose top-level package `app`, importing both simultaneously
requires isolated import scopes so `sys.modules['app']` never collides, and stub
cross-service reference tables (_UserRef, _WorkspaceRef) in cloud-service do not
overwrite the full authoritative tables (`users`, `workspaces`) from auth-service.
"""

from __future__ import annotations

import importlib.util
import os
import sys
import types
from pathlib import Path
from typing import Dict, Optional
from urllib.parse import urlparse

from dotenv import dotenv_values
from sqlalchemy import MetaData
from sqlalchemy.orm import declarative_base

REPO_ROOT = Path(__file__).resolve().parents[2]
AUTH_MODELS_DIR = REPO_ROOT / "backend" / "auth-service" / "app" / "models"
CLOUD_MODELS_DIR = REPO_ROOT / "backend" / "cloud-service" / "app" / "models"


def _load_dotenv_database_url() -> Optional[str]:
    """Resolve DATABASE_URL from repo or service .env files without mutating os.environ."""
    for env_path in (
        REPO_ROOT / ".env",
        REPO_ROOT / "backend" / "auth-service" / ".env",
        REPO_ROOT / "backend" / "cloud-service" / ".env",
    ):
        if env_path.exists():
            val = dotenv_values(env_path).get("DATABASE_URL")
            if val and val.strip():
                return val.strip()
    return None


def resolve_database_url(configured_url: Optional[str] = None) -> str:
    """
    Resolve the target PostgreSQL URL with strict test/dev isolation guarantees:
    1. Explicit ALEMBIC_DATABASE_URL env var.
    2. Programmatic Alembic Config sqlalchemy.url (if non-empty and not placeholder).
    3. When TESTING=true, require TEST_DATABASE_URL and forbid CloudPilot dev DB.
    4. Standard DATABASE_URL env var (or .env fallback for interactive CLI runs).
    """
    is_testing = os.getenv("TESTING", "").strip().lower() in ("true", "1", "yes")

    explicit = (os.getenv("ALEMBIC_DATABASE_URL") or "").strip()
    configured = (configured_url or "").strip()

    if explicit:
        url = explicit
    elif configured and not configured.startswith("driver://"):
        url = configured
    elif is_testing:
        test_url = (os.getenv("TEST_DATABASE_URL") or "").strip()
        if not test_url:
            raise RuntimeError(
                "TESTING=true requires TEST_DATABASE_URL to be set explicitly "
                "so migrations never accidentally target the development database."
            )
        url = test_url
    else:
        url = (os.getenv("DATABASE_URL") or "").strip() or (_load_dotenv_database_url() or "")

    if not url:
        raise RuntimeError(
            "Database URL is not configured for Alembic. Set DATABASE_URL "
            "(or TEST_DATABASE_URL when TESTING=true)."
        )

    if is_testing:
        db_name = urlparse(url).path.lstrip("/")
        if db_name == "CloudPilot":
            raise RuntimeError(
                "SAFETY VIOLATION: Refusing to run test migrations against development database 'CloudPilot'."
            )

    return url


def _load_service_tables(
    module_specs: list[tuple[str, Path]],
    target_metadata: MetaData,
    *,
    skip_existing: bool,
) -> None:
    """Import model files with an isolated synthetic `app.core.database.Base`."""
    service_base = declarative_base()
    saved_app_modules: Dict[str, types.ModuleType] = {
        name: sys.modules.pop(name)
        for name in list(sys.modules)
        if name == "app" or name.startswith("app.")
    }

    try:
        app_pkg = types.ModuleType("app")
        app_core = types.ModuleType("app.core")
        app_db = types.ModuleType("app.core.database")
        app_db.Base = service_base  # type: ignore[attr-defined]
        app_models = types.ModuleType("app.models")

        sys.modules["app"] = app_pkg
        sys.modules["app.core"] = app_core
        sys.modules["app.core.database"] = app_db
        sys.modules["app.models"] = app_models

        for mod_name, file_path in module_specs:
            if not file_path.exists():
                raise FileNotFoundError(f"Expected model file not found: {file_path}")
            spec = importlib.util.spec_from_file_location(mod_name, file_path)
            if spec is None or spec.loader is None:
                raise ImportError(f"Could not create import spec for {file_path}")
            module = importlib.util.module_from_spec(spec)
            sys.modules[mod_name] = module
            spec.loader.exec_module(module)

        for table in service_base.metadata.sorted_tables:
            if skip_existing and table.name in target_metadata.tables:
                # Skip Cloud Service read-only FK reference stubs (_UserRef, _WorkspaceRef)
                continue
            table.to_metadata(target_metadata)
    finally:
        for name in list(sys.modules):
            if name == "app" or name.startswith("app."):
                sys.modules.pop(name, None)
        sys.modules.update(saved_app_modules)


def get_unified_metadata() -> MetaData:
    """
    Construct a single unified SQLAlchemy MetaData combining all Auth Service
    and Cloud Service tables without circular imports or duplicate table registrations.
    """
    unified = MetaData()

    # Load authoritative Auth & Workspace tables first (`users`, `workspaces`, etc.)
    _load_service_tables(
        [
            ("app.models.user", AUTH_MODELS_DIR / "user.py"),
            ("app.models.workspace", AUTH_MODELS_DIR / "workspace.py"),
        ],
        unified,
        skip_existing=False,
    )

    # Load Cloud Service tables (`cloud_accounts`, `cloud_resources`, etc.), skipping FK stubs
    _load_service_tables(
        [
            ("app.models.cloud_account", CLOUD_MODELS_DIR / "cloud_account.py"),
            ("app.models.cloud_resource", CLOUD_MODELS_DIR / "cloud_resource.py"),
        ],
        unified,
        skip_existing=True,
    )

    return unified

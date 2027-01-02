# CloudPilot Unified Database Migration Architecture (Alembic)

## 1. Architecture Decision

CloudPilot's **Auth Service** (`backend/auth-service`) and **Cloud Service** (`backend/cloud-service`) share a single PostgreSQL database with direct cross-service foreign keys:

- `cloud_accounts.workspace_id -> workspaces.id` (`ON DELETE CASCADE`)
- `cloud_resources.workspace_id -> workspaces.id` (`ON DELETE CASCADE`)
- `cloud_sync_jobs.triggered_by_user_id -> users.id` (`ON DELETE SET NULL`)
- FinOps, Security, Intelligence, Relationship, and Drift Audit tables reference `workspaces.id`, `users.id`, and `cloud_accounts.id`.

Because schema dependencies cross service boundaries, CloudPilot uses **one unified Alembic revision history** (`alembic.ini` + `backend/migrations/`) backed by `backend/migrations/metadata.py`, which loads all 7 authoritative Auth tables and all 13 Cloud tables into a single `MetaData` graph without duplicate table registration or circular imports.

**Runtime DDL Removal:** Neither `auth-service`, `cloud-service`, nor `cloud-sync-worker` executes `create_all()` or `init_db()` on startup. API and worker processes require zero schema-DDL permissions during normal runtime.

---

## 2. Environment Configuration

Set the target database connection URL via environment variables before running Alembic:

- `DATABASE_URL`: Target database URL for development/staging/production migrations (e.g. `postgresql://postgres:postgres@localhost:5432/CloudPilot`).
- `ALEMBIC_DATABASE_URL` (optional): Explicit override used by Alembic ahead of `DATABASE_URL`.
- `TESTING=true` + `TEST_DATABASE_URL`: Isolated test mode (`cloudpilot_test`). **Safety guard:** When `TESTING=true`, Alembic refuses to run against the `CloudPilot` development database.

---

## 3. Fresh Empty Database Installation

Run migrations from the repository root:

```bash
python -m alembic upgrade head
python -m alembic check
python -m alembic current
```

This creates all 20 tables, foreign keys, unique constraints, check constraints, GIN indexes, and partial worker indexes at baseline revision `0001_baseline`.

---

## 4. Existing Database Adoption (Without Dropping Tables or Data)

Never stamp an unverified database or drop/recreate existing tables to adopt Alembic.

### Step 1: Inspect Current Database State (Read-Only)

```bash
python scripts/db_migrate.py status
```

Possible states:
1. **`empty`**: No application tables exist. Safe to run `python -m alembic upgrade head`.
2. **`complete_untracked`**: All 20 baseline tables exist without `alembic_version`. Verify and stamp:
   ```bash
   python scripts/db_migrate.py adopt --dry-run
   python scripts/db_migrate.py adopt
   ```
   `adopt` runs full `compare_metadata(type=True, server_default=True)` verification before executing `alembic stamp 0001_baseline`.
3. **`partial_untracked`**: Only a legacy subset of baseline tables exists (for example, `users`, `workspaces`, `workspace_members`, `workspace_audit_logs`, `cloud_accounts` with existing rows):
   - Back up the database first (`pg_dump -Fc ...`).
   - Run dry-run inspection:
     ```bash
     python scripts/db_migrate.py adopt --reconcile-partial --dry-run
     ```
   - Reconcile missing tables ONLY (preserves all existing tables and rows, re-verifies 100% parity against baseline, then stamps `0001_baseline`):
     ```bash
     python scripts/db_migrate.py adopt --reconcile-partial
     python -m alembic check
     ```
4. **`divergent_schema`**: Structural column/constraint mismatches were found on existing tables. Adoption refuses to stamp or modify data; inspect the printed diff and resolve via an explicit non-destructive SQL / expand-and-contract migration after backup.

---

## 5. Routine Schema Upgrades & Revision Inspection

```bash
# Inspect current revision applied to target DB
python -m alembic current

# Inspect linear revision history
python -m alembic history --verbose

# Detect un-migrated ORM model changes
python -m alembic check

# Generate a new migration after editing ORM models
python -m alembic revision --autogenerate -m "describe_schema_change"

# Review generated upgrade()/downgrade(), then apply
python -m alembic upgrade head

# Generate static SQL for DBA audit without connecting/modifying live DB
python -m alembic upgrade head --sql > migration_preview.sql
```

---

## 6. Rollback & Forward-Fix Strategy

- **Safe Rollback (Reversible DDL):**
  ```bash
  python -m alembic downgrade -1
  ```
- **Production Destructive Changes (Expand-and-Contract Pattern):**
  Never drop columns or narrow constraints in a single release while old API/worker containers still read them:
  1. **Expand**: Add nullable new column / new table, deploy backfill + dual-write code.
  2. **Migrate Reads**: Switch services to read new column/table.
  3. **Contract**: Only after old code is retired across all replicas, remove legacy columns/tables in a later revision.
- **Forward-Fix Preference:** When a deployed migration cannot be downgraded cleanly without data loss, ship a new forward revision (`N+1`) restoring or migrating state inside a PostgreSQL transaction rather than force-rewriting revision history.

---

## 7. Docker Compose & Multi-Replica Rollout Workflow

`docker-compose.yml` defines a dedicated one-shot **`db-migrate`** service (`backend/migrations/Dockerfile`):

- `auth-service`, `cloud-service`, and `cloud-sync-worker` depend on:
  ```yaml
  db-migrate:
    condition: service_completed_successfully
  ```
- Only **one** `db-migrate` container executes `python -m alembic upgrade head` before API replicas or workers start.
- If `db-migrate` fails, Docker Compose halts `auth-service`, `cloud-service`, and `cloud-sync-worker` startup.
- For pre-existing databases under Docker Compose, adopt before bringing up services:
  ```bash
  docker compose run --rm db-migrate python scripts/db_migrate.py status
  docker compose run --rm db-migrate python scripts/db_migrate.py adopt --reconcile-partial
  docker compose up -d
  ```

---

## 8. Troubleshooting

- **`alembic.util.exc.CommandError: Target database is not up to date.`**: Run `python -m alembic current` and `python -m alembic upgrade head`.
- **`Refusing Alembic adoption ... detected structural differences`**: Do not force `alembic stamp`. Run `python scripts/db_migrate.py status` to view exact column/constraint/index diffs and reconcile safely.
- **Percent characters in DB URL passwords**: Programmatic `build_alembic_config` escapes `%` -> `%%` and passes `config.attributes["database_url"]` cleanly. In `DATABASE_URL` environment variables, URL-encode special characters in passwords per RFC 3986.
- **Isolated Testing**: Test suites run against `cloudpilot_test` with Alembic automatically applied via `conftest.py`.

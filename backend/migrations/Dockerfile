FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /workspace

RUN groupadd --system --gid 10001 appuser \
    && useradd --system --uid 10001 --gid 10001 --home-dir /workspace --shell /sbin/nologin appuser

COPY backend/migrations/requirements.txt ./requirements.txt
RUN pip install --no-cache-dir -r requirements.txt

COPY --chown=appuser:appuser alembic.ini ./alembic.ini
COPY --chown=appuser:appuser backend/migrations ./backend/migrations
COPY --chown=appuser:appuser backend/auth-service/app/models ./backend/auth-service/app/models
COPY --chown=appuser:appuser backend/cloud-service/app/models ./backend/cloud-service/app/models
COPY --chown=appuser:appuser scripts/db_migrate.py ./scripts/db_migrate.py

USER appuser

STOPSIGNAL SIGTERM

CMD ["python", "-m", "alembic", "upgrade", "head"]

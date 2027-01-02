FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

WORKDIR /workspace

RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir sqlalchemy alembic psycopg2-binary python-dotenv

COPY alembic.ini ./alembic.ini
COPY backend/migrations ./backend/migrations
COPY backend/auth-service/app/models ./backend/auth-service/app/models
COPY backend/cloud-service/app/models ./backend/cloud-service/app/models
COPY scripts/db_migrate.py ./scripts/db_migrate.py

CMD ["python", "-m", "alembic", "upgrade", "head"]

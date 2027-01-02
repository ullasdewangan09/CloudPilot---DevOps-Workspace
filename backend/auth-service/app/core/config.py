import os
from pathlib import Path
from typing import Set
from urllib.parse import urlencode, urlparse

from dotenv import load_dotenv


SERVICE_ROOT = Path(__file__).resolve().parents[2]


def _load_nearest_dotenv(start_path: Path):
    for directory in [start_path, *start_path.parents]:
        env_path = directory / ".env"
        if env_path.exists():
            load_dotenv(env_path)


_load_nearest_dotenv(SERVICE_ROOT)
load_dotenv(SERVICE_ROOT / ".env", override=True)


def _required_env(name: str) -> str:
    value = os.getenv(name)
    if not value or not value.strip():
        raise RuntimeError(
            f"{name} is not set. Add it to {SERVICE_ROOT / '.env'} "
            "or export it before starting the auth service."
        )
    return value.strip()


ENVIRONMENT = os.getenv("ENVIRONMENT", "development").strip().lower()
TESTING = os.getenv("TESTING", "").lower() in ("true", "1", "yes")
ENABLE_MOCK_OAUTH = os.getenv("ENABLE_MOCK_OAUTH", "false").strip().lower() in ("true", "1", "yes")

DATABASE_URL = os.getenv("TEST_DATABASE_URL") or _required_env("DATABASE_URL")
DB_POOL_SIZE = int(os.getenv("DB_POOL_SIZE", 10))
DB_MAX_OVERFLOW = int(os.getenv("DB_MAX_OVERFLOW", 20))
DB_POOL_TIMEOUT = int(os.getenv("DB_POOL_TIMEOUT", 30))
DB_POOL_RECYCLE = int(os.getenv("DB_POOL_RECYCLE", 1800))

SERVICE_NAME = os.getenv("SERVICE_NAME", "auth-service")
LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO").upper()
LOG_FORMAT = os.getenv("LOG_FORMAT", "json").lower().strip()

JWT_SECRET = _required_env("JWT_SECRET")
if JWT_SECRET in {"cloudpilot_secret", "change_this_secret_in_production", "replace_with_a_long_random_secret"} and not TESTING:
    raise RuntimeError("JWT_SECRET uses an insecure placeholder value. Provision a cryptographically strong secret.")

JWT_ALGORITHM = os.getenv("JWT_ALGORITHM", "HS256")

ACCESS_TOKEN_EXPIRE_MINUTES = int(
    os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES", 60)
)
OAUTH_STATE_EXPIRE_SECONDS = int(os.getenv("OAUTH_STATE_EXPIRE_SECONDS", 600))
OAUTH_EXCHANGE_CODE_EXPIRE_SECONDS = int(os.getenv("OAUTH_EXCHANGE_CODE_EXPIRE_SECONDS", 120))
COOKIE_SECURE = os.getenv("COOKIE_SECURE", "true" if ENVIRONMENT in ("staging", "production") else "false").lower() in ("true", "1", "yes")

REDIS_URL = os.getenv("REDIS_URL", "redis://localhost:6379/0")

API_BASE_URL = os.getenv("API_BASE_URL", "http://localhost:8000")
FRONTEND_SUCCESS_URL = os.getenv(
    "FRONTEND_SUCCESS_URL",
    f"{API_BASE_URL}/docs"
)

GOOGLE_CLIENT_ID = os.getenv("GOOGLE_CLIENT_ID")
GOOGLE_CLIENT_SECRET = os.getenv("GOOGLE_CLIENT_SECRET")
GOOGLE_REDIRECT_URI = os.getenv(
    "GOOGLE_REDIRECT_URI",
    f"{API_BASE_URL}/api/v1/auth/google/callback"
)

GITHUB_CLIENT_ID = os.getenv("GITHUB_CLIENT_ID")
GITHUB_CLIENT_SECRET = os.getenv("GITHUB_CLIENT_SECRET")
GITHUB_REDIRECT_URI = os.getenv(
    "GITHUB_REDIRECT_URI",
    f"{API_BASE_URL}/api/v1/auth/github/callback"
)

MICROSOFT_CLIENT_ID = os.getenv("MICROSOFT_CLIENT_ID")
MICROSOFT_CLIENT_SECRET = os.getenv("MICROSOFT_CLIENT_SECRET")
MICROSOFT_REDIRECT_URI = os.getenv(
    "MICROSOFT_REDIRECT_URI",
    f"{API_BASE_URL}/api/v1/auth/microsoft/callback"
)
MICROSOFT_TENANT = os.getenv("MICROSOFT_TENANT", "common")


def is_mock_oauth_enabled() -> bool:
    """Mock OAuth is strictly permitted only when ENVIRONMENT=development AND ENABLE_MOCK_OAUTH=true."""
    return ENVIRONMENT == "development" and ENABLE_MOCK_OAUTH


def _origin_of(url: str) -> str:
    parsed = urlparse(url.strip())
    if not parsed.scheme or not parsed.netloc:
        return ""
    return f"{parsed.scheme.lower()}://{parsed.netloc.lower()}"


def get_allowed_redirect_origins() -> Set[str]:
    origins: Set[str] = set()
    for base in (API_BASE_URL, FRONTEND_SUCCESS_URL):
        orig = _origin_of(base)
        if orig:
            origins.add(orig)
    extra = os.getenv("ALLOWED_REDIRECT_ORIGINS", "")
    for item in extra.split(","):
        cleaned = _origin_of(item)
        if cleaned:
            origins.add(cleaned)
    return origins


def validate_redirect_url(url: str) -> str:
    """Validates a redirect target strictly against ALLOWED_REDIRECT_ORIGINS with safe scheme checks."""
    if not url or not isinstance(url, str):
        raise ValueError("Redirect URL is required.")
    cleaned = url.strip()
    if any(ch in cleaned for ch in ("\r", "\n", "\x00")):
        raise ValueError("Redirect URL contains forbidden control characters.")
    parsed = urlparse(cleaned)
    allowed_schemes = ("https",) if (ENVIRONMENT == "production" and not TESTING) else ("http", "https")
    if parsed.scheme.lower() not in allowed_schemes:
        raise ValueError(f"Disallowed redirect URL scheme '{parsed.scheme}'.")
    if not parsed.netloc or parsed.username or parsed.password:
        raise ValueError("Malformed or credential-bearing redirect URL.")
    origin = f"{parsed.scheme.lower()}://{parsed.netloc.lower()}"
    if origin not in get_allowed_redirect_origins():
        raise ValueError(f"Redirect origin '{origin}' is not in ALLOWED_REDIRECT_ORIGINS.")
    return cleaned


def with_query_params(base_url: str, params: dict) -> str:
    return f"{base_url}?{urlencode(params)}"

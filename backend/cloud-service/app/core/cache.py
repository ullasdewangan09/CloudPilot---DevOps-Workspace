"""
CloudPilot — Redis Cache Manager & Key Architecture (Phase 3B.6).

Responsibilities:
1. Manages connection pooling, lifecycle, and health checking for Redis 7.
2. Provides graceful degradation: if Redis is unavailable or disconnected,
   PostgreSQL continues functioning as the authoritative data source.
3. Enforces versioned, tenant-isolated cache key namespacing:
   - Summary: cloudpilot:v1:resources:summary:{workspace_id}:{account_id}:{include_deleted}
   - List:    cloudpilot:v1:resources:list:{workspace_id}:{account_id}:{query_hash}
   - Status:  cloudpilot:v1:sync:status:{workspace_id}:{account_id}
4. Implements scoped cache invalidation for specific workspace and cloud account pairs.
5. Strictly prevents caching of sensitive credentials (role ARNs, external IDs, STS tokens).
6. Never logs passwords or sensitive Redis configuration strings.
"""

import hashlib
import json
import logging
import time
import uuid
from typing import Any, Dict, List, Optional, Union
from datetime import datetime, date

try:
    import redis
    from redis.exceptions import (
        RedisError,
        ConnectionError as RedisConnectionError,
        TimeoutError as RedisTimeoutError,
    )
    REDIS_LIB_AVAILABLE = True
except ImportError:  # pragma: no cover
    REDIS_LIB_AVAILABLE = False
    redis = None
    RedisError = Exception
    RedisConnectionError = Exception
    RedisTimeoutError = Exception

from app.core.config import (
    REDIS_URL,
    REDIS_HOST,
    REDIS_PORT,
    REDIS_PASSWORD,
    REDIS_DB,
    REDIS_ENABLED,
    REDIS_CONNECT_TIMEOUT,
    REDIS_SOCKET_TIMEOUT,
    REDIS_MAX_CONNECTIONS,
    CACHE_TTL_SUMMARY,
    CACHE_TTL_LIST,
    CACHE_TTL_SYNC_STATUS,
)

logger = logging.getLogger(__name__)

# Cache Key Namespace Version
KEY_VERSION = "v1"
KEY_PREFIX = f"cloudpilot:{KEY_VERSION}"

# Circuit-breaker reconnect cooldown when Redis is unreachable (seconds)
RECONNECT_COOLDOWN_SECONDS = 5.0


def json_serializer(obj: Any) -> Any:
    """JSON serializer for objects not serializable by default json code."""
    if isinstance(obj, (datetime, date)):
        return obj.isoformat()
    if isinstance(obj, uuid.UUID):
        return str(obj)
    if isinstance(obj, (set, tuple)):
        return list(obj)
    raise TypeError(f"Type {type(obj)} not serializable")


class RedisCacheManager:
    """
    Resilient Redis client manager with connection pooling, reconnect throttling,
    versioned generation counters, and graceful error handling.
    """

    def __init__(self):
        self.enabled: bool = REDIS_ENABLED and REDIS_LIB_AVAILABLE
        self._pool: Optional[Any] = None
        self._client: Optional[Any] = None
        self._is_connected: bool = False
        self._last_connect_attempt: float = 0.0
        self._reconnect_cooldown: float = RECONNECT_COOLDOWN_SECONDS

    def get_masked_url(self) -> str:
        """Returns safe representation of Redis URL with credentials redacted."""
        if not REDIS_URL:
            return "redis://localhost:6379/0"
        if "@" in REDIS_URL:
            # Mask user:pass before @
            prefix, rest = REDIS_URL.split("@", 1)
            scheme = prefix.split("://")[0]
            return f"{scheme}://***:***@{rest}"
        return REDIS_URL

    def connect(self, force: bool = False) -> bool:
        """
        Initializes the Redis connection pool.
        Uses circuit-breaker reconnect throttling to prevent repetitive socket delays
        when Redis is offline.
        Returns True if connection succeeded, False if Redis is disabled or unreachable.
        """
        if not self.enabled:
            logger.info("Redis caching is disabled via configuration.")
            return False

        now = time.time()
        # Throttled reconnect: skip socket timeout attempts if previous attempt failed recently
        if not force and not self._is_connected and (now - self._last_connect_attempt) < self._reconnect_cooldown:
            return False

        self._last_connect_attempt = now

        try:
            # Use connection pool for high-concurrency connection reuse
            if REDIS_PASSWORD:
                self._pool = redis.ConnectionPool(
                    host=REDIS_HOST,
                    port=REDIS_PORT,
                    password=REDIS_PASSWORD,
                    db=REDIS_DB,
                    max_connections=REDIS_MAX_CONNECTIONS,
                    socket_connect_timeout=REDIS_CONNECT_TIMEOUT,
                    socket_timeout=REDIS_SOCKET_TIMEOUT,
                    retry_on_timeout=True,
                    decode_responses=True,
                )
            elif REDIS_URL:
                self._pool = redis.ConnectionPool.from_url(
                    REDIS_URL,
                    max_connections=REDIS_MAX_CONNECTIONS,
                    socket_connect_timeout=REDIS_CONNECT_TIMEOUT,
                    socket_timeout=REDIS_SOCKET_TIMEOUT,
                    retry_on_timeout=True,
                    decode_responses=True,
                )
            else:
                self._pool = redis.ConnectionPool(
                    host=REDIS_HOST,
                    port=REDIS_PORT,
                    db=REDIS_DB,
                    max_connections=REDIS_MAX_CONNECTIONS,
                    socket_connect_timeout=REDIS_CONNECT_TIMEOUT,
                    socket_timeout=REDIS_SOCKET_TIMEOUT,
                    retry_on_timeout=True,
                    decode_responses=True,
                )

            self._client = redis.Redis(connection_pool=self._pool)
            # Perform initial ping to verify readiness
            self._client.ping()
            self._is_connected = True
            logger.info(f"Successfully connected to Redis at {self.get_masked_url()}")
            return True

        except (RedisError, Exception) as exc:
            self._is_connected = False
            self._client = None
            logger.warning(
                f"Redis unavailable at {self.get_masked_url()}: {type(exc).__name__}. "
                "Application will operate with direct PostgreSQL fallback."
            )
            return False

    def close(self) -> None:
        """Gracefully disconnects and releases the Redis connection pool."""
        try:
            if self._client:
                self._client.close()
            if self._pool:
                self._pool.disconnect()
        except Exception as exc:
            logger.warning(f"Error closing Redis connections: {exc}")
        finally:
            self._is_connected = False
            self._client = None
            self._pool = None

    def ping(self) -> bool:
        """Checks if the Redis instance is responsive."""
        if not self.enabled or not self._client:
            return False
        try:
            return bool(self._client.ping())
        except Exception:
            return False

    @property
    def client(self) -> Optional[Any]:
        """Lazy access to Redis client with automatic throttled reconnect attempt."""
        if not self.enabled:
            return None
        if self._client is None or not self._is_connected:
            self.connect()
        return self._client

    # ── Versioned Generation Counters (Race Condition Prevention) ────────────

    def bump_workspace_generation(self, workspace_id: uuid.UUID) -> int:
        """
        Atomically increments the workspace-level cache generation counter.
        Used to invalidate workspace-wide relationship caches without touching other tenants.
        """
        cli = self.client
        if not cli:
            return 1
        gen_key = f"{KEY_PREFIX}:wsgen:{workspace_id}"
        try:
            new_gen = cli.incr(gen_key)
            if new_gen == 1:
                new_gen = cli.incr(gen_key)
            try:
                cli.expire(gen_key, 2592000)
            except Exception:
                pass
            return int(new_gen)
        except Exception as exc:
            logger.warning(f"Failed to increment workspace cache generation for workspace {workspace_id}: {exc}")
            return 1

    def get_workspace_generation(self, workspace_id: uuid.UUID) -> int:
        """
        Fetches the current workspace-level cache generation counter.
        Defaults to 1 if not set or Redis is unavailable.
        """
        cli = self.client
        if not cli:
            return 1
        gen_key = f"{KEY_PREFIX}:wsgen:{workspace_id}"
        try:
            val = cli.get(gen_key)
            return int(val) if val is not None else 1
        except Exception as exc:
            logger.warning(f"Failed to fetch workspace cache generation for workspace {workspace_id}: {exc}")
            return 1

    def bump_generation(self, workspace_id: uuid.UUID, account_id: uuid.UUID) -> int:
        """
        Atomically increments the cache generation counter for this tenant account.
        Any in-flight concurrent reads holding an older generation will be rejected on write
        or isolated from subsequent readers.
        Returns the new generation number.
        """
        cli = self.client
        if not cli:
            return 1
        gen_key = f"{KEY_PREFIX}:gen:{workspace_id}:{account_id}"
        try:
            new_gen = cli.incr(gen_key)
            if new_gen == 1:
                new_gen = cli.incr(gen_key)
            # Set a 30-day TTL on generation key to prevent permanent Redis memory growth
            try:
                cli.expire(gen_key, 2592000)
            except Exception:
                pass
            return int(new_gen)
        except Exception as exc:
            logger.warning(f"Failed to increment cache generation for account {account_id}: {exc}")
            return 1

    def get_generation(self, workspace_id: uuid.UUID, account_id: uuid.UUID) -> int:
        """
        Fetches the current cache generation counter for this tenant account.
        Defaults to 1 if not set or Redis is unavailable.
        """
        cli = self.client
        if not cli:
            return 1
        gen_key = f"{KEY_PREFIX}:gen:{workspace_id}:{account_id}"
        try:
            val = cli.get(gen_key)
            return int(val) if val is not None else 1
        except Exception as exc:
            logger.warning(f"Failed to fetch cache generation for account {account_id}: {exc}")
            return 1

    # ── Key Generation Functions ─────────────────────────────────────────────

    @staticmethod
    def build_summary_key(
        workspace_id: uuid.UUID,
        account_id: uuid.UUID,
        include_deleted: bool = False,
        generation: Optional[int] = None
    ) -> str:
        """Builds versioned cache key for resource summaries."""
        gen = generation if generation is not None else 1
        del_flag = 1 if include_deleted else 0
        return f"{KEY_PREFIX}:resources:summary:{workspace_id}:{account_id}:{gen}:{del_flag}"

    @staticmethod
    def _hash_params(params: Dict[str, Any]) -> str:
        """Produces a canonical, deterministic 16-char SHA-256 hash of query parameters."""
        norm_params = {
            str(k): (str(v) if isinstance(v, uuid.UUID) else v)
            for k, v in sorted(params.items())
            if v is not None and v != ""
        }
        serialized = json.dumps(norm_params, sort_keys=True)
        return hashlib.sha256(serialized.encode("utf-8")).hexdigest()[:16]

    @staticmethod
    def build_list_key(
        workspace_id: uuid.UUID,
        account_id: uuid.UUID,
        params: Dict[str, Any],
        generation: Optional[int] = None
    ) -> str:
        """
        Builds deterministic versioned cache key for filtered resource listings using SHA-256 query hash.
        """
        gen = generation if generation is not None else 1
        query_hash = RedisCacheManager._hash_params(params)
        return f"{KEY_PREFIX}:resources:list:{workspace_id}:{account_id}:{gen}:{query_hash}"

    @staticmethod
    def build_workspace_relationships_key(
        workspace_id: uuid.UUID,
        params: Dict[str, Any],
        ws_generation: Optional[int] = None,
    ) -> str:
        """Builds deterministic versioned cache key for workspace relationship listings."""
        gen = ws_generation if ws_generation is not None else 1
        query_hash = RedisCacheManager._hash_params(params)
        return f"{KEY_PREFIX}:relationships:workspace:{workspace_id}:{gen}:{query_hash}"

    @staticmethod
    def build_account_relationships_key(
        workspace_id: uuid.UUID,
        account_id: uuid.UUID,
        params: Dict[str, Any],
        generation: Optional[int] = None,
    ) -> str:
        """Builds deterministic versioned cache key for account relationship listings."""
        gen = generation if generation is not None else 1
        query_hash = RedisCacheManager._hash_params(params)
        return f"{KEY_PREFIX}:relationships:account:{workspace_id}:{account_id}:{gen}:{query_hash}"

    @staticmethod
    def build_resource_relationships_key(
        workspace_id: uuid.UUID,
        account_id: uuid.UUID,
        resource_id: uuid.UUID,
        params: Dict[str, Any],
        generation: Optional[int] = None,
    ) -> str:
        """Builds deterministic versioned cache key for per-resource relationship listings."""
        gen = generation if generation is not None else 1
        query_hash = RedisCacheManager._hash_params(params)
        return f"{KEY_PREFIX}:relationships:resource:{workspace_id}:{account_id}:{resource_id}:{gen}:{query_hash}"

    @staticmethod
    def build_resource_connections_key(
        workspace_id: uuid.UUID,
        account_id: uuid.UUID,
        resource_id: uuid.UUID,
        params: Dict[str, Any],
        generation: Optional[int] = None,
    ) -> str:
        """Builds deterministic versioned cache key for connected resource listings."""
        gen = generation if generation is not None else 1
        query_hash = RedisCacheManager._hash_params(params)
        return f"{KEY_PREFIX}:relationships:connections:{workspace_id}:{account_id}:{resource_id}:{gen}:{query_hash}"

    @staticmethod
    def build_intelligence_workspace_key(
        workspace_id: uuid.UUID,
        subscope: str,
        params: Dict[str, Any],
        ws_generation: Optional[int] = None,
    ) -> str:
        """Builds deterministic versioned cache key for workspace-level intelligence queries."""
        gen = ws_generation if ws_generation is not None else 1
        query_hash = RedisCacheManager._hash_params(params)
        return f"{KEY_PREFIX}:intelligence:workspace:{subscope}:{workspace_id}:{gen}:{query_hash}"

    @staticmethod
    def build_intelligence_account_key(
        workspace_id: uuid.UUID,
        account_id: uuid.UUID,
        subscope: str,
        params: Dict[str, Any],
        generation: Optional[int] = None,
    ) -> str:
        """Builds deterministic versioned cache key for account-level intelligence queries."""
        gen = generation if generation is not None else 1
        query_hash = RedisCacheManager._hash_params(params)
        return f"{KEY_PREFIX}:intelligence:account:{subscope}:{workspace_id}:{account_id}:{gen}:{query_hash}"

    @staticmethod
    def build_intelligence_resource_key(
        workspace_id: uuid.UUID,
        account_id: uuid.UUID,
        resource_id: uuid.UUID,
        subscope: str,
        params: Dict[str, Any],
        generation: Optional[int] = None,
    ) -> str:
        """Builds deterministic versioned cache key for resource-level intelligence queries."""
        gen = generation if generation is not None else 1
        query_hash = RedisCacheManager._hash_params(params)
        return f"{KEY_PREFIX}:intelligence:resource:{subscope}:{workspace_id}:{account_id}:{resource_id}:{gen}:{query_hash}"

    @staticmethod
    def build_security_workspace_key(
        workspace_id: uuid.UUID,
        subscope: str,
        params: Dict[str, Any],
        ws_generation: Optional[int] = None,
    ) -> str:
        """Builds deterministic versioned cache key for workspace-level security posture queries."""
        gen = ws_generation if ws_generation is not None else 1
        query_hash = RedisCacheManager._hash_params(params)
        return f"{KEY_PREFIX}:security:workspace:{subscope}:{workspace_id}:{gen}:{query_hash}"

    @staticmethod
    def build_security_account_key(
        workspace_id: uuid.UUID,
        account_id: uuid.UUID,
        subscope: str,
        params: Dict[str, Any],
        generation: Optional[int] = None,
    ) -> str:
        """Builds deterministic versioned cache key for account-level security posture queries."""
        gen = generation if generation is not None else 1
        query_hash = RedisCacheManager._hash_params(params)
        return f"{KEY_PREFIX}:security:account:{subscope}:{workspace_id}:{account_id}:{gen}:{query_hash}"

    @staticmethod
    def build_security_resource_key(
        workspace_id: uuid.UUID,
        account_id: uuid.UUID,
        resource_id: uuid.UUID,
        subscope: str,
        params: Dict[str, Any],
        generation: Optional[int] = None,
    ) -> str:
        """Builds deterministic versioned cache key for resource-level security posture queries."""
        gen = generation if generation is not None else 1
        query_hash = RedisCacheManager._hash_params(params)
        return f"{KEY_PREFIX}:security:resource:{subscope}:{workspace_id}:{account_id}:{resource_id}:{gen}:{query_hash}"

    @staticmethod
    def build_finops_workspace_key(
        workspace_id: uuid.UUID,
        subscope: str,
        params: Dict[str, Any],
        ws_generation: Optional[int] = None,
    ) -> str:
        """Builds deterministic versioned cache key for workspace-level FinOps queries."""
        gen = ws_generation if ws_generation is not None else 1
        query_hash = RedisCacheManager._hash_params(params)
        return f"{KEY_PREFIX}:finops:workspace:{subscope}:{workspace_id}:{gen}:{query_hash}"

    @staticmethod
    def build_finops_account_key(
        workspace_id: uuid.UUID,
        account_id: uuid.UUID,
        subscope: str,
        params: Dict[str, Any],
        generation: Optional[int] = None,
    ) -> str:
        """Builds deterministic versioned cache key for account-level FinOps queries."""
        gen = generation if generation is not None else 1
        query_hash = RedisCacheManager._hash_params(params)
        return f"{KEY_PREFIX}:finops:account:{subscope}:{workspace_id}:{account_id}:{gen}:{query_hash}"

    @staticmethod
    def build_audit_workspace_key(
        workspace_id: uuid.UUID,
        subscope: str,
        params: Dict[str, Any],
        ws_generation: Optional[int] = None,
    ) -> str:
        """Builds deterministic versioned cache key for workspace-level drift & audit queries."""
        gen = ws_generation if ws_generation is not None else 1
        query_hash = RedisCacheManager._hash_params(params)
        return f"{KEY_PREFIX}:audit:workspace:{subscope}:{workspace_id}:{gen}:{query_hash}"

    @staticmethod
    def build_audit_account_key(
        workspace_id: uuid.UUID,
        account_id: uuid.UUID,
        subscope: str,
        params: Dict[str, Any],
        generation: Optional[int] = None,
    ) -> str:
        """Builds deterministic versioned cache key for account-level drift & audit queries."""
        gen = generation if generation is not None else 1
        query_hash = RedisCacheManager._hash_params(params)
        return f"{KEY_PREFIX}:audit:account:{subscope}:{workspace_id}:{account_id}:{gen}:{query_hash}"

    @staticmethod
    def build_audit_resource_key(
        workspace_id: uuid.UUID,
        account_id: uuid.UUID,
        resource_id: uuid.UUID,
        subscope: str,
        params: Dict[str, Any],
        generation: Optional[int] = None,
    ) -> str:
        """Builds deterministic versioned cache key for resource-level drift history queries."""
        gen = generation if generation is not None else 1
        query_hash = RedisCacheManager._hash_params(params)
        return f"{KEY_PREFIX}:audit:resource:{subscope}:{workspace_id}:{account_id}:{resource_id}:{gen}:{query_hash}"

    @staticmethod
    def build_sync_status_key(
        workspace_id: uuid.UUID,
        account_id: uuid.UUID,
        generation: Optional[int] = None
    ) -> str:
        """Builds versioned cache key for sync status."""
        gen = generation if generation is not None else 1
        return f"{KEY_PREFIX}:sync:status:{workspace_id}:{account_id}:{gen}"

    # ── Core Cache Operations ────────────────────────────────────────────────

    def get(self, key: str) -> Optional[Any]:
        """
        Fetches and deserializes a JSON object from Redis.
        Returns None on cache miss, Redis error, or invalid JSON.
        """
        cli = self.client
        if not cli:
            return None

        try:
            data = cli.get(key)
            if data is None:
                return None
            return json.loads(data)
        except (RedisError, json.JSONDecodeError, Exception) as exc:
            logger.warning(f"Redis get failed for key '{key}': {type(exc).__name__}. Falling back to PostgreSQL.")
            return None

    def set(self, key: str, value: Any, ttl: int = 300) -> bool:
        """
        Serializes and caches a Python object as JSON with a bounded TTL.
        Returns True on success, False on error.
        """
        cli = self.client
        if not cli:
            return False

        try:
            payload = json.dumps(value, default=json_serializer)
            return bool(cli.set(key, payload, ex=ttl))
        except (RedisError, Exception) as exc:
            logger.warning(f"Redis set failed for key '{key}': {type(exc).__name__}.")
            return False

    def delete(self, key: str) -> bool:
        """Deletes a single key from Redis."""
        cli = self.client
        if not cli:
            return False
        try:
            return bool(cli.delete(key))
        except Exception as exc:
            logger.warning(f"Redis delete failed for key '{key}': {exc}")
            return False

    def invalidate_sync_status(self, workspace_id: uuid.UUID, account_id: uuid.UUID) -> bool:
        """
        Invalidates specifically the sync status cache keys for an account.
        Invoked on every job state transition (PENDING, RUNNING, COMPLETED, FAILED, ZOMBIE RECOVERY).
        """
        cli = self.client
        if not cli:
            return False
        pattern = f"{KEY_PREFIX}:sync:status:{workspace_id}:{account_id}*"
        try:
            keys = list(cli.scan_iter(match=pattern, count=20))
            if keys:
                cli.delete(*keys)
                logger.debug(f"Invalidated {len(keys)} sync status keys for account {account_id}.")
            return True
        except Exception as exc:
            logger.warning(f"Failed to invalidate sync status cache for account {account_id}: {exc}")
            return False

    def invalidate_account_cache(self, workspace_id: uuid.UUID, account_id: uuid.UUID) -> int:
        """
        Invalidates all cached data (summaries, listings, sync status) strictly belonging
        to the specified workspace and cloud account pair.
        1. Atomically bumps generation counter to reject in-flight concurrent read writes.
        2. Deletes existing cached data keys, preserving the generation counter key.
        Never touches keys belonging to other workspaces or accounts.
        Returns the count of invalidated keys.
        """
        # 1. Atomically increment generation counters (prevents stale write race conditions)
        self.bump_generation(workspace_id, account_id)
        self.bump_workspace_generation(workspace_id)

        cli = self.client
        if not cli:
            return 0

        # Match all keys containing :{workspace_id}:{account_id} and workspace relationship/intelligence listings
        account_pattern = f"{KEY_PREFIX}:*:{workspace_id}:{account_id}*"
        ws_rel_pattern = f"{KEY_PREFIX}:relationships:workspace:{workspace_id}:*"
        ws_intel_pattern = f"{KEY_PREFIX}:intelligence:workspace:*:{workspace_id}:*"
        ws_sec_pattern = f"{KEY_PREFIX}:security:workspace:*:{workspace_id}:*"
        ws_fin_pattern = f"{KEY_PREFIX}:finops:workspace:*:{workspace_id}:*"
        ws_audit_pattern = f"{KEY_PREFIX}:audit:workspace:*:{workspace_id}:*"
        invalidated_count = 0

        try:
            # Use scan_iter for non-blocking cursor-based iteration, preserving :gen:/:wsgen: counters
            keys = [
                k for k in cli.scan_iter(match=account_pattern, count=100)
                if f":gen:{workspace_id}:{account_id}" not in k
            ]
            ws_keys = list(cli.scan_iter(match=ws_rel_pattern, count=100))
            ws_intel_keys = list(cli.scan_iter(match=ws_intel_pattern, count=100))
            ws_sec_keys = list(cli.scan_iter(match=ws_sec_pattern, count=100))
            ws_fin_keys = list(cli.scan_iter(match=ws_fin_pattern, count=100))
            ws_audit_keys = list(cli.scan_iter(match=ws_audit_pattern, count=100))
            all_keys = list(set(keys + ws_keys + ws_intel_keys + ws_sec_keys + ws_fin_keys + ws_audit_keys))
            if all_keys:
                invalidated_count = cli.delete(*all_keys)
                logger.info(
                    f"Invalidated {invalidated_count} cache keys for account {account_id} "
                    f"in workspace {workspace_id}."
                )
            return invalidated_count
        except Exception as exc:
            logger.warning(
                f"Failed to invalidate cache for account {account_id} in workspace {workspace_id}: {exc}. "
                "PostgreSQL remains authoritative."
            )
            return 0

    def invalidate_workspace_finops_cache(self, workspace_id: uuid.UUID) -> int:
        """
        Invalidates FinOps caches across an entire workspace (used when workspace-level
        budgets are created, updated, or deleted).
        """
        self.bump_workspace_generation(workspace_id)
        cli = self.client
        if not cli:
            return 0
        pattern = f"{KEY_PREFIX}:finops:workspace:*:{workspace_id}:*"
        try:
            keys = list(cli.scan_iter(match=pattern, count=100))
            if keys:
                return int(cli.delete(*keys) or 0)
            return 0
        except Exception as exc:
            logger.warning(f"Failed to invalidate FinOps workspace cache for {workspace_id}: {exc}")
            return 0


# Global singleton cache manager instance
cache_manager = RedisCacheManager()


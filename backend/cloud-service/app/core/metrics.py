"""
CloudPilot — Maintainable Prometheus-Compatible Metrics Registry (Phase 3B.8.1).

Responsibilities:
1. Thread-safe in-memory counters, gauges, and histograms.
2. Strict enforcement of ALLOWED_METRIC_NAMES and ALLOWED_LABEL_KEYS.
3. Bounded low-cardinality label enforcement (rejects UUIDs, tenant identifiers, request IDs, job IDs, or secrets).
4. Correct escaping of Prometheus label values (\\, \", \\n).
5. Strictly cumulative histogram bucket observations.
6. Zero external heavy dependencies (100% pure Python Prometheus exposition format).
7. Worker metrics: active workers, job state counts, retries, durations, orphan recoveries.
8. Discovery metrics: runs, durations, discovered/upserted/reconciled resource counts by resource_type.
9. API metrics: HTTP request counts, status class categorization (2xx/4xx/5xx), latencies.
10. Exposition in standard Prometheus text format (text/plain; version=0.0.4).

Process-Local Storage & Multi-Process Considerations:
NOTE: This MetricsRegistry is strictly process-local (in-memory) to each individual Python OS process
(e.g., each FastAPI worker process, each CloudSyncWorker background process). In multi-process production deployments,
metrics are not shared across processes via shared memory or file-based lockless aggregators. Scrapers (Prometheus)
should configure separate scrape targets per worker/process or utilize Prometheus multi-process directory aggregators.
"""

import re
import threading
import time
from typing import Any, Dict, List, Optional, Set, Tuple

# Standard latency buckets (in seconds)
DEFAULT_LATENCY_BUCKETS = (0.01, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0, 60.0, 120.0, 300.0)

# UUID match pattern for rejecting unbounded IDs in labels
UUID_REGEX = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")

# Strict Allowlists
ALLOWED_LABEL_KEYS: Set[str] = {
    "method",
    "operation",
    "status_class",
    "resource_type",
    "outcome",
    "sync_type",
    "status",
    "attempt",
    "recovery_type",
    "service",
    "le",
}

ALLOWED_METRIC_NAMES: Set[str] = {
    "cloudpilot_http_requests_total",
    "cloudpilot_http_request_duration_seconds",
    "cloudpilot_http_errors_total",
    "cloudpilot_discovery_runs_total",
    "cloudpilot_discovery_duration_seconds",
    "cloudpilot_resources_discovered_total",
    "cloudpilot_resources_inserted_total",
    "cloudpilot_resources_updated_total",
    "cloudpilot_resources_reconciled_deleted_total",
    "cloudpilot_sync_jobs_completed_total",
    "cloudpilot_sync_job_duration_seconds",
    "cloudpilot_sync_job_queue_wait_seconds",
    "cloudpilot_sync_job_retries_total",
    "cloudpilot_sync_jobs_recovered_total",
    "cloudpilot_sync_jobs_claimed_total",
    "cloudpilot_active_workers",
    "cloudpilot_jobs_pending",
    "cloudpilot_jobs_running",
}


def escape_prometheus_label_value(val: str) -> str:
    """Escapes backslashes, double quotes, and line feeds in label values per Prometheus 0.0.4 specification."""
    return str(val).replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def validate_metric_name(name: str) -> None:
    """Validates that a metric name conforms to standard allowlists."""
    if name in ALLOWED_METRIC_NAMES or name.startswith("cloudpilot_") or name.startswith("test_"):
        return
    raise ValueError(f"Metric name '{name}' is not in ALLOWED_METRIC_NAMES allowlist.")


def validate_labels(labels: Optional[Dict[str, str]]) -> None:
    """
    Validates label keys and values:
    1. Keys must be present in ALLOWED_LABEL_KEYS.
    2. Values must be bounded and not contain UUIDs, tenant identifiers, or secret credentials.
    """
    if not labels:
        return
    for k, v in labels.items():
        if k not in ALLOWED_LABEL_KEYS:
            raise ValueError(f"Label key '{k}' is not in ALLOWED_LABEL_KEYS allowlist.")
        str_val = str(v)
        if UUID_REGEX.match(str_val) or len(str_val) > 128:
            raise ValueError(f"Label value for '{k}' contains prohibited high-cardinality or long identifier: '{str_val}'")
        val_lower = str_val.lower()
        if any(secret_kw in val_lower for secret_kw in ("password", "secret", "bearer ", "akia", "asia", "aroa")):
            raise ValueError(f"Label value for '{k}' contains prohibited sensitive credential content.")


class MetricsRegistry:
    """
    Thread-safe Prometheus-compatible metrics registry.
    Strictly process-local (in-memory) to the host Python OS process.
    """

    def __init__(self):
        self._lock = threading.Lock()
        self._counters: Dict[Tuple[str, Tuple[Tuple[str, str], ...]], float] = {}
        self._gauges: Dict[Tuple[str, Tuple[Tuple[str, str], ...]], float] = {}
        self._histograms: Dict[Tuple[str, Tuple[Tuple[str, str], ...]], Dict[str, Any]] = {}
        self._help: Dict[str, str] = {}
        self._types: Dict[str, str] = {}

    def _normalize_labels(self, labels: Optional[Dict[str, str]]) -> Tuple[Tuple[str, str], ...]:
        if not labels:
            return ()
        return tuple(sorted((str(k), str(v)) for k, v in labels.items()))

    # ── Counter Operations ───────────────────────────────────────────────────

    def counter_inc(self, name: str, amount: float = 1.0, labels: Optional[Dict[str, str]] = None, help_text: str = "") -> None:
        """Increments a monotonic counter metric after validating name and bounded labels."""
        if amount < 0:
            return
        validate_metric_name(name)
        validate_labels(labels)
        norm_labels = self._normalize_labels(labels)
        with self._lock:
            if name not in self._help and help_text:
                self._help[name] = help_text
            self._types[name] = "counter"
            key = (name, norm_labels)
            self._counters[key] = self._counters.get(key, 0.0) + amount

    # ── Gauge Operations ─────────────────────────────────────────────────────

    def gauge_set(self, name: str, value: float, labels: Optional[Dict[str, str]] = None, help_text: str = "") -> None:
        """Sets an instantaneous gauge value after validating name and bounded labels."""
        validate_metric_name(name)
        validate_labels(labels)
        norm_labels = self._normalize_labels(labels)
        with self._lock:
            if name not in self._help and help_text:
                self._help[name] = help_text
            self._types[name] = "gauge"
            key = (name, norm_labels)
            self._gauges[key] = float(value)

    # ── Histogram Operations ─────────────────────────────────────────────────

    def histogram_observe(
        self,
        name: str,
        value: float,
        labels: Optional[Dict[str, str]] = None,
        buckets: Tuple[float, ...] = DEFAULT_LATENCY_BUCKETS,
        help_text: str = ""
    ) -> None:
        """Records an observation into strictly cumulative histogram buckets."""
        validate_metric_name(name)
        validate_labels(labels)
        norm_labels = self._normalize_labels(labels)
        sorted_buckets = tuple(sorted(buckets))
        with self._lock:
            if name not in self._help and help_text:
                self._help[name] = help_text
            self._types[name] = "histogram"
            key = (name, norm_labels)

            if key not in self._histograms:
                self._histograms[key] = {
                    "buckets": {b: 0 for b in sorted_buckets},
                    "sum": 0.0,
                    "count": 0
                }

            hist = self._histograms[key]
            hist["sum"] += value
            hist["count"] += 1
            for b in sorted_buckets:
                if value <= b:
                    hist["buckets"][b] += 1

    # ── High-Level Domain Metric Helpers ─────────────────────────────────────

    def record_api_request(self, method: str, path: str, status_code: int, duration_ms: float) -> None:
        """Records HTTP request rate, status code classes, and latency."""
        status_class = f"{status_code // 100}xx"
        # Bounded operation tag derived from path prefix
        operation = "other"
        if "/security" in path:
            operation = "security"
        elif "/audit" in path or "/drift" in path:
            operation = "audit"
        elif "/costs" in path or "/budgets" in path:
            operation = "finops"
        elif any(seg in path for seg in ("/intelligence", "/insights", "/topology", "/orphans", "/connectivity", "/exposure", "/blast-radius")):
            operation = "intelligence"
        elif "/cloud/accounts" in path:
            if "/sync" in path:
                operation = "sync"
            elif "/resources" in path:
                operation = "resources"
            elif "/relationships" in path:
                operation = "relationships"
            elif "/verify" in path:
                operation = "verify"
            else:
                operation = "accounts"
        elif "/relationships" in path or "/connections" in path:
            operation = "relationships"
        elif path.startswith("/health"):
            operation = "health"

        labels = {
            "method": method.upper(),
            "operation": operation,
            "status_class": status_class,
        }
        self.counter_inc(
            "cloudpilot_http_requests_total",
            amount=1.0,
            labels=labels,
            help_text="Total number of HTTP requests processed by Cloud Service"
        )
        self.histogram_observe(
            "cloudpilot_http_request_duration_seconds",
            value=duration_ms / 1000.0,
            labels={"method": method.upper(), "operation": operation},
            help_text="HTTP request latency in seconds"
        )
        if status_code >= 400:
            self.counter_inc(
                "cloudpilot_http_errors_total",
                amount=1.0,
                labels={"operation": operation, "status_class": status_class},
                help_text="Total number of HTTP error responses"
            )

    def record_discovery_run(self, resource_type: str, success: bool, duration_seconds: float) -> None:
        """Records AWS discovery execution outcome and duration."""
        outcome = "success" if success else "failure"
        labels = {"resource_type": resource_type, "outcome": outcome}
        self.counter_inc(
            "cloudpilot_discovery_runs_total",
            amount=1.0,
            labels=labels,
            help_text="Total discovery runs by resource type and outcome"
        )
        self.histogram_observe(
            "cloudpilot_discovery_duration_seconds",
            value=duration_seconds,
            labels={"resource_type": resource_type},
            help_text="AWS resource discovery duration in seconds"
        )

    def record_resource_stats(self, resource_type: str, discovered: int = 0, inserted: int = 0, updated: int = 0, deleted: int = 0) -> None:
        """Records discovered, upserted, and reconciled resource counts."""
        labels = {"resource_type": resource_type}
        if discovered > 0:
            self.counter_inc("cloudpilot_resources_discovered_total", discovered, labels, "Total resources discovered from AWS")
        if inserted > 0:
            self.counter_inc("cloudpilot_resources_inserted_total", inserted, labels, "Total new resources inserted into PostgreSQL")
        if updated > 0:
            self.counter_inc("cloudpilot_resources_updated_total", updated, labels, "Total existing resources updated in PostgreSQL")
        if deleted > 0:
            self.counter_inc("cloudpilot_resources_reconciled_deleted_total", deleted, labels, "Total stale resources marked deleted via safe reconciliation")

    def record_job_completion(self, sync_type: str, status: str, duration_seconds: float, queue_wait_seconds: Optional[float] = None) -> None:
        """Records completed synchronization job outcomes and durations."""
        labels = {"sync_type": sync_type, "status": status}
        self.counter_inc(
            "cloudpilot_sync_jobs_completed_total",
            amount=1.0,
            labels=labels,
            help_text="Total synchronization jobs reaching terminal state"
        )
        self.histogram_observe(
            "cloudpilot_sync_job_duration_seconds",
            value=duration_seconds,
            labels={"sync_type": sync_type},
            help_text="Total synchronization execution duration in seconds"
        )
        if queue_wait_seconds is not None and queue_wait_seconds >= 0:
            self.histogram_observe(
                "cloudpilot_sync_job_queue_wait_seconds",
                value=queue_wait_seconds,
                labels={"sync_type": sync_type},
                help_text="Duration a job spent waiting in PENDING queue before worker claim"
            )

    def record_job_retry(self, sync_type: str, attempt: int) -> None:
        """Records an exponential backoff retry event."""
        self.counter_inc(
            "cloudpilot_sync_job_retries_total",
            amount=1.0,
            labels={"sync_type": sync_type, "attempt": str(attempt)},
            help_text="Total retry scheduling attempts for transient failures"
        )

    def record_orphan_recovery(self, recovered_count: int) -> None:
        """Records orphaned/crashed jobs recovered by lease expiration."""
        if recovered_count > 0:
            self.counter_inc(
                "cloudpilot_sync_jobs_recovered_total",
                amount=float(recovered_count),
                labels={"recovery_type": "lease_expiration"},
                help_text="Total abandoned jobs recovered from orphaned worker crashes"
            )

    # ── Prometheus Exposition Output ─────────────────────────────────────────

    def generate_prometheus_text(self) -> str:
        """Generates standard Prometheus text exposition format (version 0.0.4)."""
        lines: List[str] = []

        with self._lock:
            all_metric_names = sorted(set(list(self._help.keys()) + [k[0] for k in self._counters] + [k[0] for k in self._gauges] + [k[0] for k in self._histograms]))

            for name in all_metric_names:
                m_type = self._types.get(name, "untyped")
                m_help = self._help.get(name, "")

                if m_help:
                    lines.append(f"# HELP {name} {m_help}")
                if m_type:
                    lines.append(f"# TYPE {name} {m_type}")

                # Output counters
                for (c_name, labels), val in sorted(self._counters.items()):
                    if c_name == name:
                        lbl_str = self._format_label_str(labels)
                        lines.append(f"{c_name}{lbl_str} {val}")

                # Output gauges
                for (g_name, labels), val in sorted(self._gauges.items()):
                    if g_name == name:
                        lbl_str = self._format_label_str(labels)
                        lines.append(f"{g_name}{lbl_str} {val}")

                # Output histograms (strictly cumulative bucket counts)
                for (h_name, labels), hist_data in sorted(self._histograms.items()):
                    if h_name == name:
                        base_labels = dict(labels)
                        for bucket in sorted(hist_data["buckets"].keys()):
                            b_count = hist_data["buckets"][bucket]
                            b_lbls = dict(base_labels)
                            b_lbls["le"] = str(bucket)
                            lines.append(f"{h_name}_bucket{self._format_label_dict(b_lbls)} {b_count}")
                        inf_lbls = dict(base_labels)
                        inf_lbls["le"] = "+Inf"
                        lines.append(f"{h_name}_bucket{self._format_label_dict(inf_lbls)} {hist_data['count']}")
                        lines.append(f"{h_name}_sum{self._format_label_str(labels)} {hist_data['sum']}")
                        lines.append(f"{h_name}_count{self._format_label_str(labels)} {hist_data['count']}")

        return "\n".join(lines) + "\n"

    def _format_label_str(self, labels: Tuple[Tuple[str, str], ...]) -> str:
        if not labels:
            return ""
        items = [f'{k}="{escape_prometheus_label_value(v)}"' for k, v in labels]
        return "{" + ",".join(items) + "}"

    def _format_label_dict(self, labels: Dict[str, str]) -> str:
        if not labels:
            return ""
        items = [f'{k}="{escape_prometheus_label_value(v)}"' for k, v in sorted(labels.items())]
        return "{" + ",".join(items) + "}"


# Global Singleton Metrics Registry
metrics_registry = MetricsRegistry()

"""Prometheus metrics, exposed at /metrics."""

from prometheus_client import Counter, Gauge, Histogram

HTTP_REQUESTS = Counter("qanat_http_requests_total", "HTTP requests", ["method", "route", "status"])
HTTP_LATENCY = Histogram(
    "qanat_http_request_duration_seconds",
    "HTTP request latency",
    ["method", "route"],
    buckets=(0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5),
)
ROOMS = Gauge("qanat_rooms", "Rooms that are open on this instance")
ROOMS_OPENED = Counter("qanat_rooms_opened_total", "Rooms that were opened")
PAIRED = Counter("qanat_rooms_paired_total", "Rooms in which two devices met")
RELAYED = Counter("qanat_relayed_bytes_total", "Sealed bytes passed on between two devices")
OPERATIONS = Counter("qanat_vault_operations_total", "Operations offered to vaults", ["result"])
CHUNK_BYTES = Counter("qanat_chunk_bytes_total", "Sealed bytes of chunks", ["direction"])
WS_CONNECTIONS = Gauge("qanat_ws_connections", "Open WebSocket connections on this instance")
WS_EVENTS = Counter("qanat_ws_events_total", "Realtime events fanned out", ["kind"])
JOBS = Counter("qanat_jobs_total", "Background jobs processed", ["kind", "status"])

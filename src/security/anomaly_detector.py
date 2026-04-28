"""
Anomaly Detection for the Distributed File Storage System.

Tracks access events and flags suspicious patterns:

  RATE_EXCEEDED    – too many requests in a rolling 60-second window
  OFF_HOURS_ACCESS – access between 01:00 and 05:00 local time
  BULK_DOWNLOAD    – many different files downloaded in one session
  REPEATED_FAIL    – multiple failed retrieval / auth attempts
  LARGE_UPLOAD     – single upload exceeds size threshold
  UNUSUAL_PATTERN  – abnormal node access distribution

Events are stored in memory (ring buffer) and optionally persisted to a
JSON log file.
"""
from __future__ import annotations
import json
import logging
import os
import threading
from collections import defaultdict, deque
from datetime import datetime, timezone
from typing import Any

log = logging.getLogger(__name__)

# ─── Event types ─────────────────────────────────────────────────────────────
class EventType:
    UPLOAD         = "UPLOAD"
    DOWNLOAD       = "DOWNLOAD"
    VERIFY         = "VERIFY"
    DELETE         = "DELETE"
    FAILED_ATTEMPT = "FAILED_ATTEMPT"
    AUTH_FAILURE   = "AUTH_FAILURE"
    NODE_ERROR     = "NODE_ERROR"


class AnomalyType:
    RATE_EXCEEDED    = "RATE_EXCEEDED"
    OFF_HOURS_ACCESS = "OFF_HOURS_ACCESS"
    BULK_DOWNLOAD    = "BULK_DOWNLOAD"
    REPEATED_FAIL    = "REPEATED_FAIL"
    LARGE_UPLOAD     = "LARGE_UPLOAD"
    NODE_UNREACHABLE = "NODE_UNREACHABLE"
    INTEGRITY_BREACH = "INTEGRITY_BREACH"


# ─── Anomaly Detector ─────────────────────────────────────────────────────────

class AnomalyDetector:
    """
    Thread-safe anomaly detector with a rolling event window.

    Args:
        rate_limit_per_min:  Max requests per minute per IP before flagging.
        off_hours_start:     Hour (0-23) when off-hours window begins.
        off_hours_end:       Hour (0-23) when off-hours window ends.
        max_file_size_mb:    Uploads larger than this are flagged.
        failed_attempt_limit:Consecutive failures before flagging.
        log_file:            Optional JSON file path for persistence.
    """

    MAX_EVENTS   = 10_000   # ring-buffer size
    WINDOW_SECS  = 60       # rate-limit window

    def __init__(
        self,
        rate_limit_per_min:   int  = 30,
        off_hours_start:      int  = 1,
        off_hours_end:        int  = 5,
        max_file_size_mb:     int  = 100,
        failed_attempt_limit: int  = 5,
        log_file:             str  = "",
    ):
        self.rate_limit          = rate_limit_per_min
        self.off_hours_start     = off_hours_start
        self.off_hours_end       = off_hours_end
        self.max_file_bytes      = max_file_size_mb * 1024 * 1024
        self.failed_limit        = failed_attempt_limit
        self.log_file            = log_file

        self._lock               = threading.Lock()
        self._events: deque      = deque(maxlen=self.MAX_EVENTS)
        self._anomalies: list    = []

        # Per-IP sliding window (timestamp deques)
        self._ip_windows: dict[str, deque] = defaultdict(lambda: deque())
        # Per-IP failure counters
        self._ip_failures: dict[str, int]  = defaultdict(int)
        # Per-session download counter
        self._session_downloads: dict[str, set] = defaultdict(set)

    # ------------------------------------------------------------------
    def record(
        self,
        event_type: str,
        client_ip:  str = "unknown",
        file_id:    str = "",
        file_size:  int = 0,
        metadata:   dict | None = None,
    ) -> list[dict]:
        """
        Record an access event and return any anomalies detected.

        Returns:
            List of anomaly dicts (may be empty).
        """
        now     = datetime.now(timezone.utc)
        event   = {
            "ts":         now.isoformat(),
            "type":       event_type,
            "client_ip":  client_ip,
            "file_id":    file_id,
            "file_size":  file_size,
            "metadata":   metadata or {},
        }

        with self._lock:
            self._events.append(event)
            detected = self._analyse(event, now)
            if detected:
                self._anomalies.extend(detected)
                self._persist(detected)
            return detected

    # ------------------------------------------------------------------
    def get_anomalies(self, limit: int = 100) -> list[dict]:
        """Return most recent *limit* anomalies."""
        with self._lock:
            return list(self._anomalies[-limit:])

    def get_events(self, limit: int = 200) -> list[dict]:
        """Return most recent *limit* events."""
        with self._lock:
            return list(self._events)[-limit:]

    def get_stats(self) -> dict:
        """Summary statistics."""
        with self._lock:
            return {
                "total_events":    len(self._events),
                "total_anomalies": len(self._anomalies),
                "anomaly_types":   self._count_by_type(),
            }

    # ------------------------------------------------------------------
    # ─── Private analysis methods ────────────────────────────────────

    def _analyse(self, event: dict, now: datetime) -> list[dict]:
        found = []
        ip    = event["client_ip"]
        etype = event["type"]

        # 1. Rate limiting (rolling 60-second window per IP)
        self._ip_windows[ip].append(now.timestamp())
        cutoff = now.timestamp() - self.WINDOW_SECS
        while self._ip_windows[ip] and self._ip_windows[ip][0] < cutoff:
            self._ip_windows[ip].popleft()
        if len(self._ip_windows[ip]) > self.rate_limit:
            found.append(self._make_anomaly(
                AnomalyType.RATE_EXCEEDED,
                ip, event,
                f"IP {ip} sent {len(self._ip_windows[ip])} requests in 60 s "
                f"(limit {self.rate_limit})",
            ))

        # 2. Off-hours access
        local_hour = now.hour
        if self.off_hours_start <= local_hour < self.off_hours_end:
            found.append(self._make_anomaly(
                AnomalyType.OFF_HOURS_ACCESS,
                ip, event,
                f"Access at {now.strftime('%H:%M')} UTC (off-hours window "
                f"{self.off_hours_start:02d}:00-{self.off_hours_end:02d}:00)",
            ))

        # 3. Bulk download detection
        if etype == EventType.DOWNLOAD and event.get("file_id"):
            self._session_downloads[ip].add(event["file_id"])
            if len(self._session_downloads[ip]) > 10:
                found.append(self._make_anomaly(
                    AnomalyType.BULK_DOWNLOAD,
                    ip, event,
                    f"IP {ip} downloaded {len(self._session_downloads[ip])} "
                    "distinct files in this session",
                ))

        # 4. Repeated failed attempts
        if etype in (EventType.FAILED_ATTEMPT, EventType.AUTH_FAILURE):
            self._ip_failures[ip] += 1
            if self._ip_failures[ip] >= self.failed_limit:
                found.append(self._make_anomaly(
                    AnomalyType.REPEATED_FAIL,
                    ip, event,
                    f"IP {ip} has {self._ip_failures[ip]} consecutive failures",
                ))
        else:
            # Reset on success
            self._ip_failures[ip] = 0

        # 5. Oversized upload
        if etype == EventType.UPLOAD and event.get("file_size", 0) > self.max_file_bytes:
            found.append(self._make_anomaly(
                AnomalyType.LARGE_UPLOAD,
                ip, event,
                f"Upload size {event['file_size'] / 1024 / 1024:.1f} MB exceeds "
                f"threshold {self.max_file_bytes / 1024 / 1024:.0f} MB",
            ))

        # 6. Integrity breach (flagged externally via metadata)
        if event.get("metadata", {}).get("integrity_fail"):
            found.append(self._make_anomaly(
                AnomalyType.INTEGRITY_BREACH,
                ip, event,
                f"Merkle verification FAILED for file {event.get('file_id')}",
            ))

        return found

    # ------------------------------------------------------------------
    def _make_anomaly(
        self, anomaly_type: str, ip: str, event: dict, detail: str
    ) -> dict:
        anomaly = {
            "ts":           event["ts"],
            "anomaly_type": anomaly_type,
            "client_ip":    ip,
            "file_id":      event.get("file_id", ""),
            "detail":       detail,
            "severity":     self._severity(anomaly_type),
        }
        log.warning("ANOMALY [%s] %s – %s", anomaly_type, ip, detail)
        return anomaly

    @staticmethod
    def _severity(anomaly_type: str) -> str:
        HIGH   = {AnomalyType.INTEGRITY_BREACH, AnomalyType.REPEATED_FAIL}
        MEDIUM = {AnomalyType.RATE_EXCEEDED, AnomalyType.BULK_DOWNLOAD}
        return "HIGH" if anomaly_type in HIGH else ("MEDIUM" if anomaly_type in MEDIUM else "LOW")

    def _count_by_type(self) -> dict:
        counts: dict[str, int] = defaultdict(int)
        for a in self._anomalies:
            counts[a["anomaly_type"]] += 1
        return dict(counts)

    def _persist(self, anomalies: list[dict]) -> None:
        if not self.log_file:
            return
        try:
            os.makedirs(os.path.dirname(self.log_file), exist_ok=True)
            existing: list = []
            if os.path.exists(self.log_file):
                with open(self.log_file) as f:
                    existing = json.load(f)
            existing.extend(anomalies)
            with open(self.log_file, "w") as f:
                json.dump(existing, f, indent=2)
        except Exception as exc:
            log.error("Failed to persist anomalies: %s", exc)

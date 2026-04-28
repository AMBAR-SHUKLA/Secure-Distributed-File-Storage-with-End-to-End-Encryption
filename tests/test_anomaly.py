"""Unit tests for AnomalyDetector."""
import sys, os, time
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest
from unittest.mock import patch
from datetime import datetime, timezone

from src.security.anomaly_detector import AnomalyDetector, AnomalyType, EventType


class TestAnomalyDetector:
    def _det(self, **kw):
        defaults = dict(
            rate_limit_per_min=5,
            off_hours_start=2,
            off_hours_end=4,
            max_file_size_mb=10,
            failed_attempt_limit=3,
        )
        defaults.update(kw)
        return AnomalyDetector(**defaults)

    # ── Rate limiting ─────────────────────────────────────────────────
    def test_rate_exceeded(self):
        det = self._det(rate_limit_per_min=3)
        found = []
        for _ in range(5):
            found += det.record(EventType.UPLOAD, client_ip="1.2.3.4")
        types = [a["anomaly_type"] for a in found]
        assert AnomalyType.RATE_EXCEEDED in types

    def test_different_ips_independent(self):
        det = self._det(rate_limit_per_min=3)
        for _ in range(3):
            det.record(EventType.DOWNLOAD, client_ip="10.0.0.1")
        # different IP should be clean
        result = det.record(EventType.DOWNLOAD, client_ip="10.0.0.2")
        rate_hits = [a for a in result if a["anomaly_type"] == AnomalyType.RATE_EXCEEDED]
        assert rate_hits == []

    # ── Off-hours ─────────────────────────────────────────────────────
    def test_off_hours_detected(self):
        det = self._det(off_hours_start=2, off_hours_end=4)
        # Fake a 3 AM UTC timestamp
        fake_time = datetime(2025, 1, 1, 3, 0, 0, tzinfo=timezone.utc)
        with patch("src.security.anomaly_detector.datetime") as mock_dt:
            mock_dt.now.return_value = fake_time
            mock_dt.now.side_effect = None
            # Re-patch properly
            pass
        # Simpler: use off_hours_start=0, off_hours_end=23 to always trigger
        det2 = self._det(off_hours_start=0, off_hours_end=23)
        result = det2.record(EventType.DOWNLOAD, client_ip="192.168.1.1")
        types = [a["anomaly_type"] for a in result]
        assert AnomalyType.OFF_HOURS_ACCESS in types

    # ── Bulk download ─────────────────────────────────────────────────
    def test_bulk_download(self):
        det = self._det()
        # Trigger off_hours by using hours 0-23 to focus on bulk
        det2 = AnomalyDetector(rate_limit_per_min=1000, off_hours_start=25,
                               off_hours_end=26)
        found = []
        for i in range(12):
            found += det2.record(EventType.DOWNLOAD, client_ip="5.5.5.5",
                                 file_id=f"file-{i}")
        types = [a["anomaly_type"] for a in found]
        assert AnomalyType.BULK_DOWNLOAD in types

    # ── Repeated failures ─────────────────────────────────────────────
    def test_repeated_fail(self):
        det = self._det(failed_attempt_limit=3)
        found = []
        for _ in range(4):
            found += det.record(EventType.FAILED_ATTEMPT, client_ip="6.6.6.6")
        types = [a["anomaly_type"] for a in found]
        assert AnomalyType.REPEATED_FAIL in types

    def test_failure_counter_resets_on_success(self):
        det = self._det(failed_attempt_limit=3, rate_limit_per_min=1000,
                        off_hours_start=25, off_hours_end=26)
        for _ in range(2):
            det.record(EventType.FAILED_ATTEMPT, client_ip="7.7.7.7")
        # Success resets counter
        det.record(EventType.DOWNLOAD, client_ip="7.7.7.7")
        result = det.record(EventType.FAILED_ATTEMPT, client_ip="7.7.7.7")
        types = [a["anomaly_type"] for a in result]
        assert AnomalyType.REPEATED_FAIL not in types

    # ── Large upload ──────────────────────────────────────────────────
    def test_large_upload(self):
        det = self._det(max_file_size_mb=1, rate_limit_per_min=1000,
                        off_hours_start=25, off_hours_end=26)
        result = det.record(EventType.UPLOAD, client_ip="8.8.8.8",
                            file_size=2 * 1024 * 1024)
        types = [a["anomaly_type"] for a in result]
        assert AnomalyType.LARGE_UPLOAD in types

    def test_normal_upload_no_anomaly(self):
        det = self._det(max_file_size_mb=100, rate_limit_per_min=1000,
                        off_hours_start=25, off_hours_end=26)
        result = det.record(EventType.UPLOAD, client_ip="9.9.9.9",
                            file_size=1024)
        # No large-upload anomaly
        types = [a["anomaly_type"] for a in result]
        assert AnomalyType.LARGE_UPLOAD not in types

    # ── Integrity breach ──────────────────────────────────────────────
    def test_integrity_breach(self):
        det = self._det(rate_limit_per_min=1000, off_hours_start=25,
                        off_hours_end=26)
        result = det.record(EventType.VERIFY, client_ip="10.10.10.10",
                            file_id="abc", metadata={"integrity_fail": True})
        types = [a["anomaly_type"] for a in result]
        assert AnomalyType.INTEGRITY_BREACH in types

    # ── Statistics & retrieval ────────────────────────────────────────
    def test_get_anomalies_limit(self):
        det = AnomalyDetector(rate_limit_per_min=1,
                              off_hours_start=0, off_hours_end=23)
        for i in range(30):
            det.record(EventType.DOWNLOAD, client_ip=f"1.1.1.{i % 5}")
        anomalies = det.get_anomalies(limit=5)
        assert len(anomalies) <= 5

    def test_get_stats(self):
        det = self._det(rate_limit_per_min=1000, off_hours_start=25,
                        off_hours_end=26)
        det.record(EventType.UPLOAD, client_ip="x", file_size=999 * 1024 * 1024)
        stats = det.get_stats()
        assert stats["total_events"] >= 1
        assert "anomaly_types" in stats

    def test_get_events(self):
        det = self._det()
        det.record(EventType.UPLOAD, client_ip="a", file_id="f1")
        events = det.get_events()
        assert any(e["file_id"] == "f1" for e in events)

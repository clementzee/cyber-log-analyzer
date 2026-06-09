import unittest
from pathlib import Path
import tempfile

from src.log_analyzer import (
    LoginEvent,
    build_report,
    count_statuses,
    failed_logins_by_ip,
    find_suspicious_ips,
    load_events,
)


class TestLogAnalyzer(unittest.TestCase):
    def setUp(self):
        self.events = [
            LoginEvent("2026-06-01 08:00:00", "admin", "10.0.0.1", "FAILED"),
            LoginEvent("2026-06-01 08:01:00", "admin", "10.0.0.1", "FAILED"),
            LoginEvent("2026-06-01 08:02:00", "admin", "10.0.0.1", "FAILED"),
            LoginEvent("2026-06-01 08:03:00", "jdoe", "10.0.0.2", "SUCCESS"),
        ]

    def test_count_statuses(self):
        counts = count_statuses(self.events)
        self.assertEqual(counts["FAILED"], 3)
        self.assertEqual(counts["SUCCESS"], 1)

    def test_failed_logins_by_ip(self):
        failures = failed_logins_by_ip(self.events)
        self.assertEqual(failures["10.0.0.1"], 3)
        self.assertNotIn("10.0.0.2", failures)

    def test_find_suspicious_ips(self):
        suspicious = find_suspicious_ips(self.events, threshold=3)
        self.assertEqual(suspicious, {"10.0.0.1": 3})

    def test_build_report_contains_summary(self):
        report = build_report(self.events, threshold=3)
        self.assertIn("Security Log Summary", report)
        self.assertIn("10.0.0.1", report)

    def test_load_events_from_csv(self):
        csv_content = (
            "timestamp,username,ip_address,status\n"
            "2026-06-01 08:00:00,admin,10.0.0.1,FAILED\n"
        )

        with tempfile.TemporaryDirectory() as temp_dir:
            csv_path = Path(temp_dir) / "logs.csv"
            csv_path.write_text(csv_content, encoding="utf-8")

            events = load_events(csv_path)

        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].username, "admin")
        self.assertEqual(events[0].status, "FAILED")


if __name__ == "__main__":
    unittest.main()

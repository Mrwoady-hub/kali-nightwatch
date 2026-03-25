import json
import tempfile
import unittest
from collections import deque
from pathlib import Path

import server


class NightwatchServerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.original_event_log_path = server.EVENT_LOG_PATH
        self.original_snapshot_history = server.SNAPSHOT_HISTORY
        self.temp_dir = tempfile.TemporaryDirectory()
        server.EVENT_LOG_PATH = Path(self.temp_dir.name) / "events.jsonl"
        server.SNAPSHOT_HISTORY = deque(maxlen=12)

    def tearDown(self) -> None:
        server.EVENT_LOG_PATH = self.original_event_log_path
        server.SNAPSHOT_HISTORY = self.original_snapshot_history
        self.temp_dir.cleanup()

    def test_parse_interfaces(self) -> None:
        raw = (
            "lo UNKNOWN 127.0.0.1/8 ::1/128\n"
            "wlan0 UP 10.0.0.146/24 fe80::1/64"
        )

        parsed = server.parse_interfaces(raw)

        self.assertEqual(parsed[0]["name"], "lo")
        self.assertEqual(parsed[1]["state"], "UP")
        self.assertEqual(parsed[1]["addresses"], ["10.0.0.146/24", "fe80::1/64"])

    def test_parse_sockets_keeps_process_details(self) -> None:
        raw = (
            "Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n"
            'tcp LISTEN 0 128 127.0.0.1:8080 0.0.0.0:* users:(("python3",pid=123,fd=5))'
        )

        parsed = server.parse_sockets(raw)

        self.assertEqual(parsed[0]["protocol"], "tcp")
        self.assertEqual(parsed[0]["local"], "127.0.0.1:8080")
        self.assertIn("python3", parsed[0]["process"])

    def test_compute_insights_separates_collection_failures_from_risk(self) -> None:
        panels = {
            "interfaces": {"ok": True, "summary": []},
            "neighbors": {"ok": False, "summary": [], "stderr": "permission denied"},
            "routes": {"ok": False, "summary": [], "stderr": "permission denied"},
            "sockets": {"ok": False, "summary": [], "stderr": "permission denied"},
            "devices": {"ok": True, "summary": []},
        }

        insights = server.compute_insights(panels)
        collection = server.compute_collection(panels)

        self.assertEqual(insights["threat_score"], 0)
        self.assertEqual(insights["gateway"], "unknown")
        self.assertIsNone(insights["service_count"])
        self.assertEqual(collection["status"], "partial")
        self.assertEqual(collection["failed_count"], 3)

    def test_compute_insights_flags_watched_ports(self) -> None:
        panels = {
            "interfaces": {"ok": True, "summary": []},
            "neighbors": {"ok": True, "summary": []},
            "routes": {
                "ok": True,
                "summary": [{"destination": "default", "via": "10.0.0.1", "dev": "wlan0"}],
            },
            "sockets": {
                "ok": True,
                "summary": [
                    {
                        "protocol": "tcp",
                        "state": "LISTEN",
                        "local": "127.0.0.1:5432",
                        "peer": "0.0.0.0:*",
                        "process": 'users:(("postgres",pid=42,fd=7))',
                    }
                ],
            },
            "devices": {"ok": True, "summary": []},
        }

        insights = server.compute_insights(panels)

        self.assertEqual(insights["threat_level"], "low")
        self.assertEqual(insights["threat_score"], 15)
        self.assertEqual(insights["watched_ports"][0]["port"], "5432")

    def test_neighbor_change_suppresses_noisy_state_churn(self) -> None:
        previous = [{"target": "10.0.0.1", "device": "wlan0", "mac": "aa:bb", "state": "STALE"}]
        current = [{"target": "10.0.0.1", "device": "wlan0", "mac": "aa:bb", "state": "REACHABLE"}]

        changes = server.build_neighbor_change_list(previous, current)

        self.assertEqual(changes, [])

    def test_neighbor_change_keeps_meaningful_failures(self) -> None:
        previous = [{"target": "10.0.0.1", "device": "wlan0", "mac": "aa:bb", "state": "STALE"}]
        current = [{"target": "10.0.0.1", "device": "wlan0", "mac": "aa:bb", "state": "FAILED"}]

        changes = server.build_neighbor_change_list(previous, current)

        self.assertEqual(changes, ["~ neighbor: 10.0.0.1 | wlan0 | aa:bb | STALE -> FAILED"])

    def test_append_events_skips_no_change_and_dedupes_initial(self) -> None:
        server.append_events("2026-03-25T01:00:00Z", {"items": ["Initial snapshot captured."]})
        server.append_events("2026-03-25T01:00:01Z", {"items": ["Initial snapshot captured."]})
        server.append_events("2026-03-25T01:00:02Z", {"items": ["No changes since last snapshot."]})

        lines = server.EVENT_LOG_PATH.read_text(encoding="utf-8").splitlines()

        self.assertEqual(len(lines), 1)
        payload = json.loads(lines[0])
        self.assertEqual(payload["message"], "Initial snapshot captured.")

    def test_append_events_keeps_real_changes(self) -> None:
        server.append_events(
            "2026-03-25T02:00:00Z",
            {"items": ["+ socket: tcp | LISTEN | 127.0.0.1:8080 | 0.0.0.0:*"]},
        )

        recent = server.read_recent_events()

        self.assertEqual(len(recent), 1)
        self.assertEqual(recent[0]["level"], "alert")


if __name__ == "__main__":
    unittest.main()

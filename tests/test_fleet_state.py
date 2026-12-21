import copy
import json
import os
import tempfile
import unittest
from pathlib import Path

from gargoyl.fleet_account import FleetError
from gargoyl.fleet_state import (
    FleetCache,
    display_name,
    evidence_state,
    friendly_machine_name,
    normalize_inventory,
    validate_inventory,
)

NOW = "2026-11-01T00:00:00Z"


def response():
    return {
        "providers": [
            {
                "id": "provider-real-format-test-only",
                "name": "Fixture Mac",
                "status": "running",
                "last_heartbeat": NOW,
                "version": "0.10.6",
                "se_public_key": "fixture-public-key",
                "hardware": {"machine_model": "Mac Studio"},
                "token": "must-never-persist",
                "warm_models": ["private-model"],
                "earnings": "private-financial-value",
            }
        ],
        "total_count": 1,
    }


class FleetStateTests(unittest.TestCase):
    def test_only_allowlisted_metadata_persisted_and_actual_id_preserved(self):
        value = normalize_inventory(response(), NOW)
        self.assertEqual(value["providers"][0]["id"], "provider-real-format-test-only")
        self.assertEqual(value["providers"][0]["name_kind"], "source_name")
        encoded = json.dumps(value)
        for private in [
            "must-never-persist",
            "fixture-public-key",
            "private-model",
            "private-financial-value",
        ]:
            self.assertNotIn(private, encoded)
        self.assertEqual(validate_inventory(value), value)

    def test_names_are_not_invented_and_hardware_is_labelled_separately(self):
        raw = response()
        del raw["providers"][0]["name"]
        value = normalize_inventory(raw, NOW)
        self.assertEqual(value["providers"][0]["name_kind"], "hardware_label")
        del raw["providers"][0]["hardware"]
        value = normalize_inventory(raw, NOW)
        self.assertEqual(value["providers"][0]["name"], raw["providers"][0]["id"])
        self.assertEqual(value["providers"][0]["name_kind"], "provider_id")

    def test_known_apple_model_ids_get_friendly_names_unknown_ids_keep_raw_value(self):
        self.assertEqual(friendly_machine_name("Mac13,1"), "Mac Studio (2022, M1 Max)")
        self.assertIsNone(friendly_machine_name("unknown-model"))
        self.assertIsNone(friendly_machine_name("Mac Studio"))
        self.assertIsNone(friendly_machine_name(None))
        self.assertIsNone(friendly_machine_name(13))
        raw = response()
        del raw["providers"][0]["name"]
        raw["providers"][0]["hardware"]["machine_model"] = "Mac13,1"
        value = normalize_inventory(raw, NOW)
        row = value["providers"][0]
        # The stored label stays the raw identifier; translation is a display
        # concern, so cached rows pick up table corrections without a refetch.
        self.assertEqual(row["name"], "Mac13,1")
        self.assertEqual(row["name_kind"], "hardware_label")
        self.assertEqual(display_name(row), "Mac Studio (2022, M1 Max)")
        raw["providers"][0]["hardware"]["machine_model"] = "Mac99,9"
        row = normalize_inventory(raw, NOW)["providers"][0]
        self.assertEqual(display_name(row), "Mac99,9")

    def test_source_names_win_over_a_translatable_hardware_model(self):
        for field in ("name", "provider_name"):
            with self.subTest(field=field):
                raw = response()
                del raw["providers"][0]["name"]
                raw["providers"][0][field] = "Rack Studio"
                raw["providers"][0]["hardware"]["machine_model"] = "Mac13,1"
                row = normalize_inventory(raw, NOW)["providers"][0]
                self.assertEqual(row["name_kind"], "source_name")
                self.assertEqual(display_name(row), "Rack Studio")
        self.assertEqual(
            display_name(dict(name="Mac13,1", name_kind="source_name")), "Mac13,1"
        )

    def test_model_names_match_apple_identification_pages(self):
        # Hand-copied from support.apple.com 102231 (Mac Studio), 102852
        # (Mac mini), 108052 (MacBook Pro), 102869 (MacBook Air) and
        # 108054 (iMac), not from APPLE_MODEL_NAMES.
        expected = {
            "Mac13,2": "Mac Studio (2022, M1 Ultra)",
            "Mac14,13": "Mac Studio (2023, M2 Max)",
            "Mac14,14": "Mac Studio (2023, M2 Ultra)",
            "Mac15,14": "Mac Studio (2025, M3 Ultra)",
            "Mac16,9": "Mac Studio (2025, M4 Max)",
            "Mac17,14": "Mac Studio (M5 Max)",
            "Mac14,12": "Mac mini (2023, M2 Pro)",
            "Mac16,10": "Mac mini (2024)",
            "Mac14,2": "MacBook Air (M2, 2022)",
            "Mac14,7": "MacBook Pro (13-inch, M2, 2022)",
            "Mac15,12": "MacBook Air (13-inch, M3, 2024)",
            "Mac16,6": "MacBook Pro (14-inch, 2024)",
            "Mac17,3": "MacBook Air (13-inch, M5)",
            "Mac17,6": "MacBook Pro (16-inch, M5 Pro or M5 Max)",
            "Mac16,3": "iMac (24-inch, 2024, Four ports)",
        }
        for identifier, name in expected.items():
            with self.subTest(identifier=identifier):
                self.assertEqual(friendly_machine_name(identifier), name)

    def test_duplicate_identity_rejected_and_missing_records_are_partial(self):
        raw = response()
        raw["providers"].append(copy.deepcopy(raw["providers"][0]))
        with self.assertRaises(FleetError):
            normalize_inventory(raw, NOW)
        raw = response()
        raw["providers"].append({"name": "no identity"})
        value = normalize_inventory(raw, NOW)
        self.assertTrue(value["partial"])
        self.assertEqual(value["rejected_records"], 1)
        raw = response()
        raw["next_cursor"] = "not-followed-as-a-url"
        self.assertTrue(normalize_inventory(raw, NOW)["partial"])

    def test_fetch_and_heartbeat_freshness_are_separate_not_health_verdicts(self):
        value = normalize_inventory(response(), NOW)
        row = value["providers"][0]
        self.assertEqual(evidence_state(value, row, NOW), ("current", "recent"))
        self.assertEqual(
            evidence_state(value, row, "2026-11-01T00:05:00Z"), ("stale", "older")
        )
        self.assertEqual(
            evidence_state(value, row, "2026-10-31T23:59:00Z"), ("unknown", "unknown")
        )
        value["connection"] = "auth_required"
        self.assertEqual(evidence_state(value, row, NOW), ("stale", "recent"))
        row["heartbeat_at"] = None
        self.assertEqual(evidence_state(value, row, NOW), ("stale", "unknown"))
        value["connection"] = "connected"
        row["heartbeat_at"] = NOW
        self.assertEqual(
            evidence_state(value, row, NOW, lifecycle={"status": "running"}),
            ("current", "recent"),
        )
        for stopped_status in ("exited", "stopped", "terminal_failure"):
            self.assertEqual(
                evidence_state(value, row, NOW, lifecycle={"status": stopped_status}),
                ("stale", "recent"),
            )

    def test_fractional_api_timestamps_and_offsets_normalize_without_relaxing_v1(self):
        from gargoyl.fleet_state import heartbeat
        from gargoyl.telemetry import timestamp

        for digits in range(1, 10):
            raw = {"last_heartbeat": "2026-11-01T01:00:00." + "1" * digits + "+01:00"}
            at, reason, source, precision = heartbeat(raw)
            self.assertEqual(
                (reason, source, precision), ("reported", "last_heartbeat", digits)
            )
            self.assertTrue(at.startswith("2026-11-01T00:00:00."))
            timestamp(at)
        with self.assertRaises(ValueError):
            timestamp("2026-11-01T00:00:00.123456789Z")

    def test_missing_invalid_and_numeric_units_are_distinguished_not_invented(self):
        from gargoyl.fleet_state import heartbeat

        cases = [
            ({}, "not_reported"),
            ({"last_seen": 1234567890}, "unsupported_type"),
            ({"last_heartbeat": True}, "unsupported_type"),
            ({"last_seen": "2026-02-30T00:00:00Z"}, "invalid_timestamp"),
            ({"last_seen": "private arbitrary payload"}, "invalid_timestamp"),
        ]
        for raw, reason in cases:
            result = heartbeat(raw)
            self.assertIsNone(result[0])
            self.assertEqual(result[1], reason)
        raw = response()
        raw["providers"][0]["last_heartbeat"] = "2026-11-01T01:00:00.123456789Z"
        value = normalize_inventory(raw, NOW)
        row = value["providers"][0]
        self.assertEqual(row["heartbeat_precision"], 9)
        self.assertEqual(evidence_state(value, row, NOW)[1], "unknown")
        self.assertEqual(validate_inventory(value), value)

    def test_legacy_cached_inventory_remains_readable_until_refreshed(self):
        value = normalize_inventory(response(), NOW)
        value["schema"] = 1
        for row in value["providers"]:
            for key in ["heartbeat_reason", "heartbeat_source", "heartbeat_precision"]:
                row.pop(key)
        self.assertEqual(validate_inventory(value), value)

    def test_cache_ownership_symlink_and_retention_boundaries(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            cache = FleetCache(root / "cache", os.getuid())
            self.assertIsNone(cache.read(NOW))
            cache.write(normalize_inventory(response(), NOW))
            self.assertEqual((root / "cache").stat().st_mode & 0o777, 0o700)
            self.assertEqual((root / "cache/fleet.json").stat().st_mode & 0o777, 0o600)
            self.assertIsNotNone(cache.read(NOW))
            self.assertIsNone(cache.read("2026-11-03T00:00:00Z"))
            self.assertFalse((root / "cache/fleet.json").exists())
            (root / "cache/fleet.json").symlink_to(root / "outside")
            with self.assertRaises((FleetError, OSError)):
                cache.write(normalize_inventory(response(), NOW))
            self.assertFalse((root / "outside").exists())
            (root / "linked").symlink_to(root / "cache", target_is_directory=True)
            with self.assertRaises((FleetError, OSError)):
                FleetCache(root / "linked", os.getuid()).write(
                    normalize_inventory(response(), NOW)
                )

    def test_peek_is_read_only_at_retention_expiry(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            cache = FleetCache(root / "cache", os.getuid())
            # Absent: peek returns None and creates nothing.
            self.assertIsNone(cache.peek(NOW))
            self.assertFalse((root / "cache").exists())
            cache.write(normalize_inventory(response(), NOW))
            fleet_file = root / "cache/fleet.json"
            before = fleet_file.read_bytes()
            # Fresh: peek returns the normalized inventory and leaves the bytes intact.
            self.assertEqual(cache.peek(NOW), normalize_inventory(response(), NOW))
            self.assertEqual(fleet_file.read_bytes(), before)
            # Expired: peek returns None but, unlike read(), does NOT delete the file.
            self.assertIsNone(cache.peek("2026-11-03T00:00:00Z"))
            self.assertTrue(fleet_file.exists())
            self.assertEqual(fleet_file.read_bytes(), before)
            # Contrast: the owner-facing read still clears on expiry (preserved behavior).
            self.assertIsNone(cache.read("2026-11-03T00:00:00Z"))
            self.assertFalse(fleet_file.exists())

    def test_unknown_schema_and_excessive_inventory_refused(self):
        with self.assertRaises(FleetError):
            normalize_inventory({"providers": [{}] * 257}, NOW)
        value = normalize_inventory(response(), NOW)
        value["token"] = "not-allowed"
        with self.assertRaises(FleetError):
            validate_inventory(value)
        value = normalize_inventory(response(), NOW)
        value["providers"][0]["private_payload"] = "not-allowed"
        with self.assertRaises(FleetError):
            validate_inventory(value)

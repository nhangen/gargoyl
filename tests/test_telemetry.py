import unittest

from gargoyl.telemetry import (
    PolicyError,
    decode_snapshot,
    effective_state,
    encode_snapshot,
    validate_snapshot,
)


def snapshot():
    return {
        "schema_version": 1,
        "host_id": "00000000-0000-4000-8000-000000000001",
        "collected_at": "2026-01-01T00:00:00Z",
        "fields": {
            "daemon_state": {
                "value": "running",
                "source": "daemon",
                "timestamp": "2026-01-01T00:00:00Z",
                "freshness_seconds": 60,
                "state": "observed",
                "sensitivity": "safe",
            }
        },
    }


class ContractTests(unittest.TestCase):
    def test_roundtrip_and_detached(self):
        original = snapshot()
        self.assertEqual(decode_snapshot(encode_snapshot(original)), original)
        copied = validate_snapshot(original)
        copied["fields"].clear()
        self.assertTrue(original["fields"])

    def test_prohibited_fields_rejected_without_echo(self):
        for key in (
            "prompt",
            "completion",
            "credentials",
            "api_key",
            "raw_logs",
            "customer_id",
            "ip_address",
        ):
            for level in ("root", "fields", "observation"):
                data = snapshot()
                target = (
                    data
                    if level == "root"
                    else data["fields"]
                    if level == "fields"
                    else data["fields"]["daemon_state"]
                )
                target[key] = "synthetic-secret-marker"
                with self.assertRaises(PolicyError) as caught:
                    encode_snapshot(data)
                self.assertNotIn("synthetic-secret-marker", str(caught.exception))

    def test_arbitrary_values_and_missing_metadata(self):
        for key, value in (
            ("value", "synthetic-secret-marker"),
            ("source", "free text"),
            ("sensitivity", "sensitive"),
            ("freshness_seconds", True),
            ("timestamp", "2026-01-01"),
        ):
            data = snapshot()
            data["fields"]["daemon_state"][key] = value
            with self.assertRaises(PolicyError):
                validate_snapshot(data)
        for key in snapshot()["fields"]["daemon_state"]:
            data = snapshot()
            del data["fields"]["daemon_state"][key]
            with self.assertRaises(PolicyError):
                validate_snapshot(data)

    def test_freshness(self):
        field = snapshot()["fields"]["daemon_state"]
        self.assertEqual(effective_state(field, "2026-01-01T00:01:01Z"), "stale")
        self.assertEqual(effective_state(field, "2025-12-31T23:59:59Z"), "unknown")

    def test_ttl_semantics_distinguish_missing_reported_unknown_and_expired_observed(self):
        # Issue #74: the three evidence classes must stay distinct at read time.
        base = snapshot()["fields"]["daemon_state"]

        # 1. Expired observed evidence: a real value whose TTL lapsed -> stale.
        self.assertEqual(effective_state(base, "2026-01-01T00:01:01Z"), "stale")

        # 2. Reported-unknown evidence: the producer reported `unknown` (no value);
        #    TTL expiry must NOT re-label it stale. The producer's "I don't know"
        #    is preserved as unknown.
        reported_unknown = dict(base, value=None, state="unknown")
        self.assertIsNone(reported_unknown["value"])
        # Fresh read keeps the producer's unknown label...
        self.assertEqual(effective_state(reported_unknown, "2026-01-01T00:00:30Z"), "unknown")
        # ...and still keeps it after the TTL has lapsed (not "stale").
        self.assertEqual(effective_state(reported_unknown, "2026-01-01T00:01:01Z"), "unknown")

        # 3. Reported-blocked evidence is likewise value-less and is never stale.
        reported_blocked = dict(base, value=None, state="blocked")
        self.assertEqual(effective_state(reported_blocked, "2026-01-01T00:01:01Z"), "blocked")

        # Future timestamp always reads unknown regardless of reported state.
        self.assertEqual(effective_state(base, "2025-12-31T23:59:59Z"), "unknown")

    def test_reported_unknown_preserves_value_and_reported_state_through_dashboard(self):
        # Issue #74: production-path. A host that reports daemon_state as unknown
        # (no value) must render as unknown (not stale) even after TTL lapses,
        # while its reported_state and value (None) are preserved.
        from gargoyl.dashboard import build_dashboard

        unknown_field = {
            "value": None,
            "source": "daemon",
            "timestamp": "2026-01-01T00:00:00Z",
            "freshness_seconds": 60,
            "state": "unknown",
            "sensitivity": "safe",
        }
        snap = {
            "schema_version": 1,
            "host_id": "00000000-0000-4000-8000-000000000001",
            "collected_at": "2026-01-01T00:00:00Z",
            "fields": {"daemon_state": unknown_field},
        }
        host = snap["host_id"]
        # Evaluate well after the 60s TTL has lapsed.
        dashboard = build_dashboard([snap], [host], "2026-01-01T00:02:00Z")
        item = dashboard["hosts"][0]["latest"]["daemon_state"][0]
        self.assertEqual(item["state"], "unknown")
        self.assertNotEqual(item["state"], "stale")
        self.assertEqual(item["reported_state"], "unknown")
        self.assertIsNone(item["value"])

        # Contrast: the same host reporting a real value that expires -> stale,
        # with the reported value/state preserved.
        observed_field = dict(unknown_field, value="running", state="observed")
        snap2 = dict(snap, fields={"daemon_state": observed_field})
        dashboard2 = build_dashboard([snap2], [host], "2026-01-01T00:02:00Z")
        item2 = dashboard2["hosts"][0]["latest"]["daemon_state"][0]
        self.assertEqual(item2["state"], "stale")
        self.assertEqual(item2["reported_state"], "observed")
        self.assertEqual(item2["value"], "running")

    def test_missing_host_has_no_reports_and_unknown_labels(self):
        # Issue #74: an expected host with no report at all is "missing evidence" —
        # distinct from reported-unknown. It renders unknown · No report and raises
        # the missing_collector_heartbeat incident, with no metric reports present.
        from gargoyl.dashboard import build_dashboard

        host = "00000000-0000-4000-8000-000000000009"
        dashboard = build_dashboard([], [host], "2026-01-01T00:00:00Z")
        h = dashboard["hosts"][0]
        self.assertIn("missing_collector_heartbeat", h["incidents"])
        for metric, items in h["latest"].items():
            self.assertEqual(items, [], metric)
        # Cross-source comparisons with no evidence stay unknown.
        for comparison in h["comparisons"]:
            self.assertEqual(comparison["state"], "unknown")

    def test_duplicate_keys_and_size(self):
        for raw in (b'{"schema_version":1,"schema_version":1}', b" " * 65537):
            with self.assertRaises(PolicyError):
                decode_snapshot(raw)

    def test_version_host_future_and_numeric_bounds(self):
        for key, value in (
            ("schema_version", True),
            ("schema_version", 2),
            ("host_id", "synthetic-host-label"),
        ):
            data = snapshot()
            data[key] = value
            with self.assertRaises(PolicyError):
                validate_snapshot(data)
        data = snapshot()
        data["fields"]["daemon_state"]["timestamp"] = "2026-01-02T00:00:00Z"
        with self.assertRaises(PolicyError):
            validate_snapshot(data)
        for value in (True, -1, 2**53, float("nan"), "12"):
            data = snapshot()
            field = data["fields"].pop("daemon_state")
            field["value"] = value
            data["fields"]["requests_total"] = field
            with self.assertRaises(PolicyError):
                validate_snapshot(data)

    def test_unknown_and_earnings_provenance(self):
        data = snapshot()
        field = data["fields"]["daemon_state"]
        field["state"] = "unknown"
        with self.assertRaises(PolicyError):
            validate_snapshot(data)
        field["value"] = None
        validate_snapshot(data)
        field = data["fields"].pop("daemon_state")
        data["fields"]["confirmed_paid_microunits"] = field
        field.update(value=1, state="observed")
        with self.assertRaises(PolicyError):
            validate_snapshot(data)
        field["source"] = "console"
        validate_snapshot(data)

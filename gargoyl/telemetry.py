"""Version 1 wire contract. Validation fails closed without echoing input."""

import json
import re
from datetime import datetime
from uuid import UUID

SCHEMA_VERSION = 1
MAX_PAYLOAD_BYTES = 65536
MAX_TIMESTAMP_CHARACTERS = 32
_TIMESTAMP_PATTERN = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:\.[0-9]{1,6})?(?:Z|\+00:00)"
)
SOURCES = {"daemon", "doctor", "launchd", "host", "coordinator", "console", "collector"}
STATES = {"observed", "stale", "unknown", "blocked"}
# Each metric is a fixed enum or bounded numeric aggregate; never arbitrary text.
METRICS = {
    "daemon_state": {"running", "stopped", "degraded"},
    "doctor_state": {"passed", "failed"},
    "launchd_state": {"running", "stopped", "missing"},
    "model_state": {"resident", "loading", "absent", "failed"},
    "memory_pressure": {"normal", "warning", "critical"},
    "thermal_pressure": {"normal", "warning", "critical"},
    "coordinator_reachable": {"reachable", "unreachable"},
    "routing_eligible": {"eligible", "ineligible"},
    "attestation_state": {"valid", "expired", "missing"},
    "error_code": {
        "none",
        "timeout",
        "unavailable",
        "invalid_state",
        "permission_denied",
    },
    "competing_runtimes": "count",
    "requests_total": "count",
    "tokens_total": "count",
    "memory_headroom_bytes": "count",
    "attestation_age_seconds": "count",
    "heartbeat_age_seconds": "count",
    "clock_skew_seconds": "signed",
    "confirmed_paid_microunits": "count",
}


class PolicyError(ValueError):
    """Safe-to-log error: rejected data is never included."""


def _require(ok):
    if not ok:
        raise PolicyError("telemetry rejected by v1 policy")


def timestamp(value):
    _require(
        type(value) is str
        and len(value) <= MAX_TIMESTAMP_CHARACTERS
        and _TIMESTAMP_PATTERN.fullmatch(value) is not None
    )
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        _require(parsed.tzinfo is not None and parsed.utcoffset().total_seconds() == 0)
        return parsed
    except (ValueError, OverflowError):
        raise PolicyError("invalid UTC timestamp") from None


def host_id(value):
    try:
        _require(type(value) is str and str(UUID(value)) == value)
    except (ValueError, AttributeError):
        raise PolicyError("invalid opaque host identity") from None
    return value


def validate_snapshot(snapshot):
    """Return a detached allowlisted copy suitable for encrypted storage/export."""
    _require(
        type(snapshot) is dict
        and set(snapshot) == {"schema_version", "host_id", "collected_at", "fields"}
    )
    _require(
        type(snapshot["schema_version"]) is int
        and snapshot["schema_version"] == SCHEMA_VERSION
    )
    host_id(snapshot["host_id"])
    collected = timestamp(snapshot["collected_at"])
    fields = snapshot["fields"]
    _require(type(fields) is dict and 0 < len(fields) <= len(METRICS))
    for name, field in fields.items():
        _require(name in METRICS and type(field) is dict)
        _require(
            set(field)
            == {
                "value",
                "source",
                "timestamp",
                "freshness_seconds",
                "state",
                "sensitivity",
            }
        )
        _require(type(field["source"]) is str and field["source"] in SOURCES)
        _require(type(field["state"]) is str and field["state"] in STATES)
        _require(field["sensitivity"] == "safe")
        _require(timestamp(field["timestamp"]) <= collected)
        ttl = field["freshness_seconds"]
        _require(type(ttl) is int and 1 <= ttl <= 86400)
        value, rule = field["value"], METRICS[name]
        if field["state"] in {"unknown", "blocked"}:
            _require(value is None)
        elif isinstance(rule, set):
            _require(type(value) is str and value in rule)
        else:
            _require(type(value) is int and abs(value) <= 2**53 - 1)
            _require(rule == "signed" or value >= 0)
        if name == "confirmed_paid_microunits":
            _require(field["source"] == "console")
    return json.loads(_serialize(snapshot))


def _serialize(snapshot):
    payload = json.dumps(
        snapshot, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode("utf-8")
    _require(len(payload) <= MAX_PAYLOAD_BYTES)
    return payload


def encode_snapshot(snapshot):
    return _serialize(validate_snapshot(snapshot))


def decode_snapshot(payload):
    try:

        def unique(pairs):
            result = {}
            for key, value in pairs:
                _require(key not in result)
                result[key] = value
            return result

        _require(type(payload) is bytes and len(payload) <= MAX_PAYLOAD_BYTES)
        return validate_snapshot(json.loads(payload, object_pairs_hook=unique))
    except (ValueError, UnicodeError, RecursionError):
        raise PolicyError("invalid telemetry payload") from None


def effective_state(field, now):
    """Use read time, not a producer's healthy label, to determine staleness.

    Issue #74 decision on TTL semantics. The three evidence classes are kept
    distinct at read time:

    * **Missing evidence** — no report at all. The collector/dashboard layer
      renders this as ``unknown · No report``; it never reaches this function.
    * **Reported-unknown evidence** — the producer reported ``unknown`` (or
      ``blocked``), both of which carry no value by v1 policy. TTL expiry does
      NOT re-label these as ``stale``. ``stale`` means a *value* is out of date;
      a reported-unknown has no value to go out of date, and the producer's
      "I don't know" is preserved (``reported_state`` stays ``unknown``).
    * **Expired observed evidence** — a producer reported a real value
      (``observed``); once its freshness window lapses it becomes ``stale`` so
      readers treat the value as out of date rather than current.

    A future timestamp always reads as ``unknown`` regardless of reported state.
    """
    observed = timestamp(field["timestamp"])
    current = timestamp(now)
    if observed > current:
        return "unknown"
    # A value-less reported state is not "stale" evidence: there is no value whose
    # freshness can lapse. Preserve the producer's reported unknown/blocked label.
    if field["state"] in {"unknown", "blocked"}:
        return field["state"]
    if (current - observed).total_seconds() > field["freshness_seconds"]:
        return "stale"
    return field["state"]

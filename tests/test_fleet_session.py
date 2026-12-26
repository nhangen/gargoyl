import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock

from test_fleet_state import NOW, response

from gargoyl.fleet_account import FleetError, PendingLogin
from gargoyl.fleet_session import RETRY_BUDGET, SessionClosed, run_session, session_lock
from gargoyl.fleet_state import FleetCache


class FleetSessionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.cache = FleetCache(Path(self.temp.name).resolve() / "cache", os.getuid())
        self.events = []
        self.client = Mock()
        self.client.begin.return_value = PendingLogin(
            "desktop-account-private-device-code", "TEST-CODE", 900, 1
        )
        self.client.poll.return_value = "darkbloom-at-private-test-token"
        self.client.providers.return_value = response()

    def test_disconnect_drops_session_without_secret_persistence_or_extra_requests(
        self,
    ):
        def wait(seconds):
            if seconds >= 30:
                raise SessionClosed

        run_session(
            self.cache,
            owner=lambda: True,
            wait=wait,
            send=self.events.append,
            client=self.client,
            now=lambda: NOW,
            monotonic=lambda: 0,
        )
        encoded = (
            json.dumps(self.events)
            + Path(self.cache.directory, "fleet.json").read_text()
        )
        self.assertNotIn("private-device-code", encoded)
        self.assertNotIn("private-test-token", encoded)
        self.assertEqual(self.client.providers.call_count, 1)
        self.assertEqual(self.cache.read(NOW)["connection"], "disconnected")

    def test_remember_transfers_one_credential_only_after_first_validated_read(self):
        waits = [0]

        def wait(seconds):
            if seconds >= 30:
                waits[0] += 1
                if waits[0] == 2:
                    raise SessionClosed

        run_session(
            self.cache,
            owner=lambda: True,
            wait=wait,
            send=self.events.append,
            client=self.client,
            now=lambda: NOW,
            monotonic=lambda: 0,
            remember=True,
        )
        credentials = [e for e in self.events if e["kind"] == "fleet-credential"]
        self.assertEqual(len(credentials), 1)
        self.assertEqual(credentials[0]["purpose"], "desktop_account")
        self.assertEqual(credentials[0]["token"], self.client.poll.return_value)
        self.assertEqual(self.client.providers.call_count, 2)
        self.assertNotIn(
            "private-test-token", Path(self.cache.directory, "fleet.json").read_text()
        )

    def test_remember_never_transfers_on_invalid_fleet_or_closed_owner(self):
        self.client.providers.side_effect = FleetError("invalid_data")
        run_session(
            self.cache,
            owner=lambda: True,
            wait=lambda _: None,
            send=self.events.append,
            client=self.client,
            now=lambda: NOW,
            monotonic=lambda: 0,
            remember=True,
        )
        self.assertFalse(any(e["kind"] == "fleet-credential" for e in self.events))
        self.assertIsNone(self.cache.read(NOW))

    def test_restore_uses_saved_scope_without_device_grant_or_reexporting_token(self):
        def wait(seconds):
            if seconds >= 30:
                raise SessionClosed

        run_session(
            self.cache,
            owner=lambda: True,
            wait=wait,
            send=self.events.append,
            client=self.client,
            now=lambda: NOW,
            monotonic=lambda: 0,
            initial_token="darkbloom-at-private-restored-token",
            session_seconds=120,
        )
        self.client.begin.assert_not_called()
        self.client.poll.assert_not_called()
        self.assertEqual(
            self.client.providers.call_args.args,
            ("darkbloom-at-private-restored-token",),
        )
        self.assertNotIn("private-restored-token", json.dumps(self.events))
        self.assertNotIn(
            "private-restored-token",
            Path(self.cache.directory, "fleet.json").read_text(),
        )

    def test_restore_refuses_broad_token_and_reads_arriving_after_expiry(self):
        run_session(
            self.cache,
            owner=lambda: True,
            wait=lambda _: None,
            send=self.events.append,
            client=self.client,
            now=lambda: NOW,
            monotonic=lambda: 0,
            initial_token="eigeninference-pt-broad",
        )
        self.client.providers.assert_not_called()
        self.client.begin.assert_not_called()
        self.assertIsNone(self.cache.read(NOW))
        clock = Mock(side_effect=[0, 0, 2])
        run_session(
            self.cache,
            owner=lambda: True,
            wait=lambda _: None,
            send=self.events.append,
            client=self.client,
            now=lambda: NOW,
            monotonic=clock,
            initial_token="darkbloom-at-private-restored-token",
            session_seconds=1,
        )
        self.assertIsNone(self.cache.read(NOW))
        self.assertFalse(any(e["kind"] == "fleet-updated" for e in self.events))

    def test_concurrent_sessions_refused_before_any_grant_request(self):
        with session_lock(self.cache):
            run_session(
                self.cache,
                owner=lambda: True,
                wait=lambda _: None,
                send=self.events.append,
                client=self.client,
            )
        self.client.begin.assert_not_called()
        self.assertEqual(
            self.events, [{"kind": "fleet-unavailable", "reason": "session_busy"}]
        )

    def test_closed_gui_after_network_response_cannot_commit_inventory(self):
        closed = [False]

        def providers(_):
            closed[0] = True
            return response()

        def wait(_):
            if closed[0]:
                raise SessionClosed

        self.client.providers.side_effect = providers
        run_session(
            self.cache,
            owner=lambda: True,
            wait=wait,
            send=self.events.append,
            client=self.client,
            now=lambda: NOW,
            monotonic=lambda: 0,
        )
        self.assertIsNone(self.cache.read(NOW))

    def test_auth_rejection_arriving_after_owner_loss_is_discarded(self):
        for operation in ("begin", "poll", "providers"):
            with self.subTest(operation=operation):
                self.setUp()
                owner_active = True

                def reject(*_):
                    nonlocal owner_active
                    owner_active = False
                    raise FleetError("auth_required")

                getattr(self.client, operation).side_effect = reject
                run_session(
                    self.cache, owner=lambda: owner_active, wait=lambda _: None,
                    send=self.events.append, client=self.client, now=lambda: NOW,
                    monotonic=lambda: 0,
                )
                self.assertFalse(any(e.get("reason") == "auth_required" for e in self.events))
                self.assertEqual(self.cache.read_lifecycle(NOW)["exit_reason"], "owner_inactive")

    def test_scope_refusal_is_specific_and_never_retried(self):
        self.client.begin.side_effect = FleetError("scope_refused")
        run_session(
            self.cache,
            owner=lambda: True,
            wait=lambda _: None,
            send=self.events.append,
            client=self.client,
        )
        self.assertEqual(self.client.begin.call_count, 1)
        self.client.providers.assert_not_called()
        self.assertEqual(
            self.events, [{"kind": "fleet-unavailable", "reason": "scope_refused"}]
        )

    def test_auth_failure_stops_and_keeps_original_fetch_time(self):
        self.client.providers.side_effect = [response(), FleetError("auth_required")]
        run_session(
            self.cache,
            owner=lambda: True,
            wait=lambda _: None,
            send=self.events.append,
            client=self.client,
            now=lambda: NOW,
            monotonic=lambda: 0,
        )
        self.assertEqual(self.client.providers.call_count, 2)
        value = self.cache.read(NOW)
        self.assertEqual(value["connection"], "auth_required")
        self.assertEqual(value["fetched_at"], NOW)

    def test_forbidden_is_distinct_from_auth_required_and_stops_session(self):
        # Issue #77: HTTP 403 is classified as `forbidden`, NOT `auth_required`.
        # The session still stops (no retry), and the preserved connection /
        # lifecycle exit_reason must be `forbidden` so the native layer keeps the
        # saved credential (403 does not establish revocation).
        self.client.providers.side_effect = [response(), FleetError("forbidden")]
        run_session(
            self.cache,
            owner=lambda: True,
            wait=lambda _: None,
            send=self.events.append,
            client=self.client,
            now=lambda: NOW,
            monotonic=lambda: 0,
        )
        self.assertEqual(self.client.providers.call_count, 2)
        # Session stopped, not retried.
        self.assertEqual(self.events[-1], {"kind": "fleet-unavailable", "reason": "forbidden"})
        value = self.cache.read(NOW)
        self.assertEqual(value["connection"], "forbidden")
        # forbidden must never be folded into auth_required.
        self.assertNotEqual(value["connection"], "auth_required")
        lifecycle = self.cache.read_lifecycle(NOW)
        self.assertEqual(lifecycle["exit_reason"], "forbidden")
        self.assertEqual(lifecycle["status"], "stopped")

    def test_scope_and_expiration_after_a_successful_read_preserve_the_reason(self):
        for reason in ("scope_refused", "expired"):
            with self.subTest(reason=reason):
                self.client.providers.side_effect = [response(), FleetError(reason)]
                run_session(
                    self.cache, owner=lambda: True, wait=lambda _: None,
                    send=self.events.append, client=self.client, now=lambda: NOW,
                    monotonic=lambda: 0,
                )
                self.assertEqual(self.events[-1], {"kind": "fleet-unavailable", "reason": reason})
                self.assertEqual(self.cache.read(NOW)["connection"], "disconnected")
                self.assertEqual(self.cache.read_lifecycle(NOW)["exit_reason"], reason)

    def test_failed_inventory_update_does_not_override_observed_forbidden(self):
        self.client.providers.side_effect = [response(), FleetError("forbidden")]
        write = self.cache.write

        attempts = []

        def fail_once(value):
            if value["connection"] == "forbidden" and not attempts:
                attempts.append(True)
                raise OSError("fixture write failure")
            write(value)

        self.cache.write = fail_once
        run_session(
            self.cache, owner=lambda: True, wait=lambda _: None,
            send=self.events.append, client=self.client, now=lambda: NOW,
            monotonic=lambda: 0,
        )
        self.assertEqual(self.events[-1], {"kind": "fleet-unavailable", "reason": "forbidden"})
        self.assertEqual(attempts, [True])
        self.assertEqual(self.cache.read_lifecycle(NOW)["exit_reason"], "forbidden")

    def test_lost_active_owner_never_starts_account_request(self):
        run_session(
            self.cache,
            owner=lambda: False,
            wait=lambda _: None,
            send=self.events.append,
            client=self.client,
        )
        self.client.begin.assert_not_called()

    def test_real_pipe_disconnect_intent_records_intentional_disconnect(self):
        from gargoyl.fleet_session import pipe_wait

        r, w = os.pipe()
        try:
            os.write(w, b"disconnect\n")
            os.close(w)
            w = None
            stream = open(r, "rb", buffering=0)
            self.addCleanup(stream.close)
            run_session(
                self.cache,
                owner=lambda: True,
                wait=lambda seconds: pipe_wait(stream, seconds, lambda: True),
                send=self.events.append,
                client=self.client,
                initial_token="darkbloom-at-private-restored-token",
                now=lambda: NOW,
                monotonic=lambda: 0,
            )
            lifecycle = self.cache.read_lifecycle(NOW)
            self.assertIsNotNone(lifecycle)
            self.assertEqual(lifecycle["status"], "stopped")
            self.assertEqual(lifecycle["exit_reason"], "intentional_disconnect")
            self.assertIsNone(lifecycle["exit_status"])
        finally:
            if w is not None:
                os.close(w)

    def test_real_pipe_quit_intent_records_intentional_quit(self):
        from gargoyl.fleet_session import pipe_wait

        r, w = os.pipe()
        try:
            os.write(w, b"quit\n")
            os.close(w)
            w = None
            stream = open(r, "rb", buffering=0)
            self.addCleanup(stream.close)
            run_session(
                self.cache,
                owner=lambda: True,
                wait=lambda seconds: pipe_wait(stream, seconds, lambda: True),
                send=self.events.append,
                client=self.client,
                initial_token="darkbloom-at-private-restored-token",
                now=lambda: NOW,
                monotonic=lambda: 0,
            )
            lifecycle = self.cache.read_lifecycle(NOW)
            self.assertIsNotNone(lifecycle)
            self.assertEqual(lifecycle["status"], "stopped")
            self.assertEqual(lifecycle["exit_reason"], "intentional_quit")
            self.assertIsNone(lifecycle["exit_status"])
        finally:
            if w is not None:
                os.close(w)

    def test_real_pipe_bare_eof_records_pipe_eof(self):
        from gargoyl.fleet_session import pipe_wait

        r, w = os.pipe()
        try:
            os.close(w)
            w = None
            stream = open(r, "rb", buffering=0)
            self.addCleanup(stream.close)
            run_session(
                self.cache,
                owner=lambda: True,
                wait=lambda seconds: pipe_wait(stream, seconds, lambda: True),
                send=self.events.append,
                client=self.client,
                initial_token="darkbloom-at-private-restored-token",
                now=lambda: NOW,
                monotonic=lambda: 0,
            )
            lifecycle = self.cache.read_lifecycle(NOW)
            self.assertIsNotNone(lifecycle)
            self.assertEqual(lifecycle["status"], "exited")
            self.assertEqual(lifecycle["exit_reason"], "pipe_eof")
            self.assertIsNone(lifecycle["exit_status"])
        finally:
            if w is not None:
                os.close(w)

    def test_transient_failure_then_session_closed_clears_unavailable_and_does_not_show_retrying(self):
        from gargoyl.fleet_session import SessionClosed
        from gargoyl.native_views import render_view

        wait_count = 0

        def wait_step(seconds):
            nonlocal wait_count
            if seconds >= 30:
                wait_count += 1
                if wait_count >= 2:
                    raise SessionClosed("pipe_eof")

        self.client.providers.side_effect = [response(), FleetError("unavailable")]
        run_session(
            self.cache,
            owner=lambda: True,
            wait=wait_step,
            send=self.events.append,
            client=self.client,
            initial_token="darkbloom-at-private-restored-token",
            now=lambda: NOW,
            monotonic=lambda: 0,
        )
        inv = self.cache.read(NOW)
        self.assertIsNotNone(inv)
        self.assertEqual(inv["connection"], "disconnected")
        lifecycle = self.cache.read_lifecycle(NOW)
        self.assertIsNotNone(lifecycle)
        self.assertEqual(lifecycle["status"], "exited")
        self.assertEqual(lifecycle["exit_reason"], "pipe_eof")
        self.assertIsNone(lifecycle["exit_status"])

        # Verify render_view gives precedence to exited lifecycle and does NOT claim live retrying
        html = render_view("fleet", None, None, inventory=inv, now=NOW, lifecycle=lifecycle)
        self.assertIn("Supervising pipe closed (cause unknown)", html)
        self.assertNotIn("retrying with backoff", html)

    def test_retry_count_at_budget_preserves_established_auth_required_reason(self):
        self.client.providers.side_effect = FleetError("auth_required")

        run_session(
            self.cache,
            owner=lambda: True,
            wait=lambda seconds: None,
            send=self.events.append,
            client=self.client,
            initial_token="darkbloom-at-private-restored-token",
            now=lambda: NOW,
            monotonic=lambda: 0,
            retry_count=RETRY_BUDGET,
        )
        lifecycle = self.cache.read_lifecycle(NOW)
        self.assertIsNotNone(lifecycle)
        self.assertEqual(lifecycle["status"], "stopped")
        self.assertEqual(lifecycle["exit_reason"], "auth_required")
        self.assertIsNone(lifecycle["exit_status"])
        self.assertEqual(lifecycle["retry_count"], RETRY_BUDGET)
        self.assertEqual(lifecycle["retry_budget"], RETRY_BUDGET)

    def test_retry_count_at_budget_preserves_expired_exit_reason(self):
        self.client.providers.side_effect = FleetError("expired")

        run_session(
            self.cache,
            owner=lambda: True,
            wait=lambda seconds: None,
            send=self.events.append,
            client=self.client,
            initial_token="darkbloom-at-private-restored-token",
            now=lambda: NOW,
            monotonic=lambda: 0,
            retry_count=RETRY_BUDGET,
        )
        lifecycle = self.cache.read_lifecycle(NOW)
        self.assertIsNotNone(lifecycle)
        self.assertEqual(lifecycle["status"], "stopped")
        self.assertEqual(lifecycle["exit_reason"], "expired")
        self.assertIsNone(lifecycle["exit_status"])
        self.assertEqual(lifecycle["retry_count"], RETRY_BUDGET)

    def test_client_begin_unavailable_records_unknown_exit_reason(self):
        self.client.begin.side_effect = FleetError("unavailable")

        run_session(
            self.cache,
            owner=lambda: True,
            wait=lambda seconds: None,
            send=self.events.append,
            client=self.client,
            initial_token=None,
            now=lambda: NOW,
            monotonic=lambda: 0,
        )
        lifecycle = self.cache.read_lifecycle(NOW)
        self.assertIsNotNone(lifecycle)
        self.assertEqual(lifecycle["status"], "exited")
        self.assertEqual(lifecycle["exit_reason"], "unknown")
        self.assertIsNone(lifecycle["exit_status"])

    def test_lifecycle_write_failure_emits_fixed_nonsecret_flag(self):
        # Issue #79: a lifecycle write that raises OSError/ValueError must surface
        # a fixed, nonsecret diagnostic flag through the bounded pipe, rather than
        # being swallowed silently. The flag carries NO exception text, path, or
        # payload — only the fixed kind.
        from gargoyl.fleet_session import _persist_lifecycle

        # Directly exercise the production helper: the exact code path that the
        # session calls on every lifecycle write.
        cache = Mock()
        cache.write_lifecycle.side_effect = OSError("disk full")
        events = []
        _persist_lifecycle(cache, {"status": "running"}, events.append)
        # The fixed flag is present and carries exactly the fixed, nonsecret shape.
        self.assertEqual(events, [{"kind": "fleet-lifecycle-write-failed"}])
        # No secret / exception text leaks into the flag.
        blob = json.dumps(events)
        self.assertNotIn("disk full", blob)
        self.assertNotIn("private-test-token", blob)
        # And on a successful write, no flag is emitted.
        ok_cache = Mock()
        ok_events = []
        _persist_lifecycle(ok_cache, {"status": "running"}, ok_events.append)
        ok_cache.write_lifecycle.assert_called_once_with({"status": "running"})
        self.assertEqual(ok_events, [])

    def test_each_session_lifecycle_write_reports_an_independent_failure(self):
        statuses = ["starting", "running", "running", "stopped", "stopped"]
        for failing_write in range(len(statuses)):
            with self.subTest(failing_write=failing_write):
                cache = FleetCache(Path(self.temp.name).resolve() / str(failing_write), os.getuid())
                write = cache.write_lifecycle
                attempts = []
                events = []
                self.client.providers.side_effect = [response(), FleetError("expired")]

                def injected_write(record):
                    attempts.append(record["status"])
                    if len(attempts) == failing_write + 1:
                        raise OSError("private synthetic write error")
                    write(record)

                cache.write_lifecycle = injected_write
                run_session(
                    cache, owner=lambda: True, wait=lambda _: None, send=events.append,
                    client=self.client, now=lambda: NOW, monotonic=lambda: 0,
                )
                self.assertEqual(attempts, statuses)
                flags = [e for e in events if e.get("kind") == "fleet-lifecycle-write-failed"]
                self.assertEqual(flags, [{"kind": "fleet-lifecycle-write-failed"}])
                self.assertIn({"kind": "fleet-unavailable", "reason": "expired"}, events)

    def test_lifecycle_write_failure_flag_does_not_break_session(self):
        # Issue #79: the diagnostic channel must not itself become a failure mode.
        # If the lifecycle write fails AND the flag send raises, the helper swallows
        # the send failure so the session still completes without propagating.
        from gargoyl.fleet_session import _persist_lifecycle

        cache = Mock()
        cache.write_lifecycle.side_effect = OSError("disk full")

        sent = []

        def broken_send(_event):
            sent.append(_event)
            raise RuntimeError("pipe broken")

        # Must not raise: send failure is swallowed by the diagnostic helper.
        _persist_lifecycle(cache, {"status": "stopped"}, broken_send)
        self.assertEqual(sent, [{"kind": "fleet-lifecycle-write-failed"}])

        # And on a successful write, no flag is emitted.
        cache2 = Mock()

        def collect(_event):
            pass

        _persist_lifecycle(cache2, {"status": "stopped"}, collect)
        cache2.write_lifecycle.assert_called_once_with({"status": "stopped"})

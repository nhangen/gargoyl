import copy
import unittest

from test_fleet_state import NOW, response

from gargoyl.fleet_state import normalize_inventory, provider_key
from gargoyl.native_views import HOST, render_view


class FleetViewTests(unittest.TestCase):
    def page(self, inventory=None, view="fleet", now=NOW):
        return render_view(
            view,
            None,
            None,
            inventory=inventory,
            local_alias="Fixture local alias",
            now=now,
        )

    def test_disconnected_is_not_zero_or_synthetic_and_local_is_separate(self):
        page = self.page()
        self.assertIn("not an empty fleet result", page)
        self.assertIn("Other machines have not been queried", page)
        self.assertIn("local alias, not a provider name or ID", page)
        self.assertNotIn("00000000-0000-4000-8000-000000000001", page)
        self.assertNotIn("Fixture Mac", page)

    def test_actual_ids_filters_details_and_provenance(self):
        value = normalize_inventory(response(), NOW)
        page = self.page(value)
        self.assertLess(
            page.index("Owned provider inventory"), page.index("This Mac ·")
        )
        self.assertIn("provider-real-format-test-only", page)
        self.assertIn("Source name", page)
        self.assertIn("not independent remote process verification", page)
        detail = "fleet-node-" + provider_key(value["providers"][0]["id"])
        self.assertIn("gargoyl-view://" + detail + "/", page)
        self.assertIn("Actual provider ID", self.page(value, detail))
        self.assertIn("No records match this filter", self.page(value, "fleet-older"))
        self.assertIn("Fixture Mac", self.page(value, "fleet-recent"))
        self.assertNotIn("must-never-persist", page)
        for unsafe in (
            "<form",
            "<script",
            "token=",
            'href="https:',
            "restart-provider",
        ):
            self.assertNotIn(unsafe, page)

    def test_stale_partial_and_disconnected_never_claim_current_health(self):
        value = normalize_inventory(response(), NOW)
        value["partial"] = True
        value["connection"] = "disconnected"
        page = self.page(value, now="2026-11-02T00:00:00Z")
        self.assertIn("Partial inventory", page)
        self.assertIn("cached records", page)
        self.assertIn("stale", page)
        self.assertIn("unknown — no fresh unique account identity match", page)
        self.assertNotIn("healthy", page.replace("absent or healthy", ""))

    def test_preview_mode_explains_limitation_without_reconnect_demand(self):
        value = normalize_inventory(response(), NOW)
        value["connection"] = "disconnected"
        page = render_view(
            "fleet",
            None,
            None,
            inventory=value,
            local_alias="Fixture local alias",
            now=NOW,
            preview=True,
        )
        self.assertIn("Read-only preview mode", page)
        self.assertIn("cached records", page)
        self.assertNotIn("reconnect for current reports", page)

        # Empty inventory in preview mode
        empty_page = render_view(
            "fleet",
            None,
            None,
            inventory=None,
            local_alias="Fixture local alias",
            now=NOW,
            preview=True,
        )
        self.assertIn("Read-only preview mode", empty_page)
        self.assertNotIn("Connect fleet…", empty_page)

    def test_forbidden_lifecycle_takes_precedence_over_missing_or_cached_inventory(self):
        lifecycle = {"status": "stopped", "exit_reason": "forbidden"}
        stale = normalize_inventory(response(), NOW)
        stale["connection"] = "auth_required"
        for inventory in (None, stale):
            with self.subTest(inventory_present=inventory is not None):
                page = render_view("fleet", None, None, inventory=inventory, now=NOW, lifecycle=lifecycle)
                self.assertIn("HTTP 403", page)
                self.assertNotIn("Account authorization was rejected.", page)
                self.assertNotIn("Your saved sign-in", page)

    def test_lifecycle_diagnostics_distinguish_gui_loss_transient_and_auth_failure(self):
        value = normalize_inventory(response(), NOW)

        # 1. Genuinely established auth failure (HTTP 401 only)
        value["connection"] = "auth_required"
        auth_page = render_view("fleet", None, None, inventory=value, now=NOW)
        self.assertIn("Account authorization was rejected.", auth_page)
        self.assertNotIn("HTTP 401", auth_page)
        self.assertNotIn("HTTP 403", auth_page)
        self.assertIn("auth_required", auth_page)

        # 1b. Issue #77: HTTP 403 is a distinct forbidden signal that preserves
        # the saved sign-in (must NOT be rendered as a 401 auth rejection).
        value["connection"] = "forbidden"
        forb_page = render_view("fleet", None, None, inventory=value, now=NOW)
        self.assertIn("HTTP 403", forb_page)
        self.assertIn("without establishing credential revocation", forb_page)
        self.assertNotIn("Your saved sign-in", forb_page)
        self.assertNotIn("auth_required", forb_page)

        # 2. Transient failure: communication error, collection retrying
        value["connection"] = "unavailable"
        transient_lifecycle = {"status": "transient_failure", "exit_reason": "none"}
        trans_page = render_view(
            "fleet", None, None, inventory=value, now=NOW, lifecycle=transient_lifecycle
        )
        self.assertIn("Temporary account communication failure", trans_page)
        self.assertIn("retrying with backoff", trans_page)
        self.assertNotIn("auth_required", trans_page)

        # 3. Normal GUI loss (pipe_eof): reader exited with GUI, not auth failure
        value["connection"] = "disconnected"
        eof_lifecycle = {"status": "exited", "exit_reason": "pipe_eof"}
        eof_page = render_view(
            "fleet", None, None, inventory=value, now=NOW, lifecycle=eof_lifecycle
        )
        self.assertIn("Supervising pipe closed (cause unknown)", eof_page)
        self.assertIn("reopening Gargoyl will resume collection", eof_page)
        self.assertNotIn("auth_required", eof_page)

        # 4. Reader stopped with unknown reason: cached reports retained without guessing auth failure
        unknown_lifecycle = {"status": "exited", "exit_reason": "unknown"}
        unknown_page = render_view(
            "fleet", None, None, inventory=value, now=NOW, lifecycle=unknown_lifecycle
        )
        self.assertIn("Account reader has stopped (unknown)", unknown_page)
        self.assertIn("no credential rejection is inferred", unknown_page)

        # 5. Application quit by user intent: reader stopped cleanly with GUI
        quit_lifecycle = {"status": "stopped", "exit_reason": "intentional_quit"}
        quit_page = render_view(
            "fleet", None, None, inventory=value, now=NOW, lifecycle=quit_lifecycle
        )
        self.assertIn("Application was quit by user intent", quit_page)
        self.assertNotIn("auth_required", quit_page)

        # 6. Intentional disconnect: user disconnected collection
        disconnect_lifecycle = {"status": "stopped", "exit_reason": "intentional_disconnect"}
        disc_page = render_view(
            "fleet", None, None, inventory=value, now=NOW, lifecycle=disconnect_lifecycle
        )
        self.assertIn("Account collection was disconnected by user intent", disc_page)
        self.assertNotIn("auth_required", disc_page)

    def test_reserved_lifecycle_values_preserve_schema_one_display(self):
        value = normalize_inventory(response(), NOW)
        value["connection"] = "disconnected"
        cases = (
            ("idle", "none", "Account collection is not active (cause unknown)"),
            ("session_busy", "none", "Another account reader session is active"),
            ("terminal_failure", "unknown", "Account reader recovery stopped after reaching retry budget"),
            ("stopped", "retry_exhausted", "Account reader recovery stopped after reaching retry budget"),
        )
        for status, reason, message in cases:
            with self.subTest(status=status, reason=reason):
                page = render_view(
                    "fleet", None, None, inventory=value, now=NOW,
                    lifecycle={"status": status, "exit_reason": reason},
                )
                self.assertIn(message, page)
                self.assertNotIn("Account authorization was rejected", page)

    def test_effective_lifecycle_dead_incarnation_resolves_exited_over_transient_failure_in_view(self):
        import os
        import tempfile

        from gargoyl.fleet_state import FleetCache, effective_lifecycle

        with tempfile.TemporaryDirectory() as temp_dir:
            cache = FleetCache(os.path.realpath(temp_dir), os.getuid())
            value = normalize_inventory(response(), NOW)
            value["connection"] = "unavailable"
            cache.write(value)

            raw_lifecycle = {
                "schema": 1,
                "status": "transient_failure",
                "observed_at": NOW,
                "owner_uid": os.getuid(),
                "incarnation": {"pid": 999999, "born_us": 123456789},
                "gui_owner": None,
                "started_at": NOW,
                "last_read_at": NOW,
                "exit_reason": "pipe_eof",
                "exit_status": None,
                "retry_count": 1,
                "retry_budget": 5,
            }
            cache.write_lifecycle(raw_lifecycle)

            resolved_lifecycle = effective_lifecycle(cache, NOW, alive=lambda _: False)
            self.assertEqual(resolved_lifecycle["status"], "exited")
            self.assertEqual(resolved_lifecycle["exit_reason"], "pipe_eof")

            page = render_view(
                "fleet", None, None, inventory=value, now=NOW, lifecycle=resolved_lifecycle
            )
            self.assertIn("Supervising pipe closed (cause unknown)", page)
            self.assertNotIn("retrying with backoff", page)

            # A crashed reader in the transient state records exit_reason "none", not pipe_eof.
            raw_lifecycle["exit_reason"] = "none"
            cache.write_lifecycle(raw_lifecycle)
            crash_resolved = effective_lifecycle(cache, NOW, alive=lambda _: False)
            self.assertEqual(crash_resolved["status"], "exited")
            self.assertEqual(crash_resolved["exit_reason"], "unknown")
            crash_page = render_view(
                "fleet", None, None, inventory=value, now=NOW, lifecycle=crash_resolved
            )
            self.assertIn("Account reader has stopped (unknown)", crash_page)
            self.assertNotIn("auth_required", crash_page)

    def test_killed_reader_renders_stopped_while_cache_still_reports_connected(self):
        import os
        import tempfile

        from gargoyl.fleet_state import FleetCache, effective_lifecycle

        with tempfile.TemporaryDirectory() as temp_dir:
            cache = FleetCache(os.path.realpath(temp_dir), os.getuid())
            value = normalize_inventory(response(), NOW)
            self.assertEqual(value["connection"], "connected")
            cache.write(value)
            cache.write_lifecycle({
                "schema": 1,
                "status": "running",
                "observed_at": NOW,
                "owner_uid": os.getuid(),
                "incarnation": {"pid": 999999, "born_us": 123456789},
                "gui_owner": None,
                "started_at": NOW,
                "last_read_at": NOW,
                "exit_reason": "none",
                "exit_status": None,
                "retry_count": 0,
                "retry_budget": 5,
            })
            killed = effective_lifecycle(cache, NOW, alive=lambda _: False)
            self.assertEqual((killed["status"], killed["exit_reason"]), ("exited", "unknown"))

            local = dict(identity_digest=value["providers"][0]["identity_digest"], observed_at=NOW)
            page = render_view("fleet", None, None, inventory=value, local=local, now=NOW, lifecycle=killed)
            self.assertIn("Account reader has stopped (unknown)", page)
            self.assertIn("report stale", page)
            self.assertNotIn("report current", page)
            self.assertIn("unknown — no fresh unique account identity match", page)

            node_key = provider_key(value["providers"][0]["id"])
            node_page = render_view(
                f"fleet-node-{node_key}", None, None, inventory=value, local=local, now=NOW, lifecycle=killed
            )
            self.assertIn("Report freshness</dt><dd class=\"mono\">stale", node_page)
            self.assertIn("not independently observed locally", node_page)

            live = render_view(
                "fleet", None, None, inventory=value, local=local, now=NOW,
                lifecycle={"status": "running", "exit_reason": "none"},
            )
            self.assertNotIn("Account reader has stopped", live)
            self.assertIn("report current", live)
            self.assertNotIn("report stale", live)
            self.assertIn("unique matching public identity", live)

            live_node_page = render_view(
                f"fleet-node-{node_key}", None, None, inventory=value, local=local, now=NOW,
                lifecycle={"status": "running", "exit_reason": "none"},
            )
            self.assertIn("Report freshness</dt><dd class=\"mono\">current", live_node_page)
            self.assertIn("Local association</dt><dd class=\"mono\">This Mac:", live_node_page)

            from test_dashboard import snapshot
            evidence = dict(evaluated_at=NOW, snapshots=[snapshot(source="host", at=NOW)])
            mgmt_page = render_view("management", evidence, None, inventory=value, local=local, now=NOW, lifecycle=killed)
            self.assertIn("report stale", mgmt_page)
            self.assertNotIn("report current", mgmt_page)
            self.assertIn("reader exited", mgmt_page)
            self.assertNotIn("This Mac · unique identity match", mgmt_page)
            self.assertNotIn("Restart local…", mgmt_page)
            live_mgmt = render_view("management", evidence, None, inventory=value, local=local, now=NOW,
                                    lifecycle={"status": "running", "exit_reason": "none"})
            self.assertIn("This Mac · unique identity match", live_mgmt)
            self.assertIn("Restart local…", live_mgmt)

    def test_stop_reason_is_escaped_exactly_once(self):
        value = normalize_inventory(response(), NOW)
        value["connection"] = "disconnected"
        page = render_view(
            "fleet", None, None, inventory=value, now=NOW,
            lifecycle={"status": "exited", "exit_reason": "a&b"},
        )
        self.assertIn("Account reader has stopped (a&amp;b)", page)
        self.assertNotIn("&amp;amp;", page)

    def test_management_projection_and_html_distinguish_preview_mode(self):
        from gargoyl.fleet_management import management_html, management_projection

        value = normalize_inventory(response(), NOW)
        value["connection"] = "disconnected"

        # Normal mode
        normal_proj = management_projection(value, None, None, NOW, HOST, preview=False)
        normal_html = management_html(normal_proj, {})
        self.assertNotIn("read-only preview mode", normal_html)

        # Preview mode
        preview_proj = management_projection(value, None, None, NOW, HOST, preview=True)
        preview_html = management_html(preview_proj, {})
        self.assertIn("read-only preview mode", preview_html)

        # Empty inventory preview
        empty_preview = management_projection(None, None, None, NOW, HOST, preview=True)
        empty_html = management_html(empty_preview, {})
        self.assertIn("Inventory unavailable in read-only preview mode", empty_html)

    def test_visible_section_navigation_has_real_targets_in_each_surface(self):
        from html.parser import HTMLParser

        class Links(HTMLParser):
            def __init__(self):
                super().__init__()
                self.ids = set()
                self.fragments = []

            def handle_starttag(self, tag, attrs):
                attrs = dict(attrs)
                if "id" in attrs:
                    self.ids.add(attrs["id"])
                href = attrs.get("href", "")
                if href.startswith("about:blank#"):
                    self.fragments.append(href.split("#", 1)[1])

        value = normalize_inventory(response(), NOW)
        for inventory, view in [
            (None, "fleet"),
            (value, "fleet"),
            (value, "fleet-node-" + provider_key(value["providers"][0]["id"])),
        ]:
            page = Links()
            page.feed(self.page(inventory, view))
            self.assertTrue(set(page.fragments) <= page.ids)
            self.assertTrue({"fleet-overview", "needs-attention"} <= page.ids)

    def test_source_text_is_escaped_and_absent_id_is_not_substituted(self):
        raw = response()
        raw["providers"][0]["name"] = "<img src=x onerror=alert(1)>"
        value = normalize_inventory(raw, NOW)
        page = self.page(value)
        self.assertNotIn("<img", page)
        self.assertIn("&lt;img", page)
        unknown = "fleet-node-" + "0" * 64
        self.assertIn("No substitute was selected", self.page(value, unknown))
        bad = copy.deepcopy(value)
        bad["providers"][0]["secret"] = "private"
        with self.assertRaises(ValueError):
            self.page(bad)


class FleetLayoutTests(unittest.TestCase):
    def inventory(self):
        raw = response()
        twin = copy.deepcopy(raw["providers"][0])
        twin["id"] = "provider-second-test-only"
        twin["status"] = "offline"
        twin["last_heartbeat"] = "not-a-time"
        raw["providers"].append(twin)
        raw["total_count"] = 3
        return normalize_inventory(raw, NOW)

    def page(self, view="fleet", **kwargs):
        return render_view(view, None, None, inventory=self.inventory(), now=NOW, **kwargs)

    def test_full_ids_duplicates_reasons_and_freshness_in_rows(self):
        page = self.page()
        self.assertIn('<span class="fleet-id">provider-real-format-test-only</span>', page)
        self.assertIn('<span class="fleet-id">provider-second-test-only</span>', page)
        self.assertEqual(page.count("Same label as another record"), 2)
        self.assertIn("Invalid timestamp", page)
        self.assertIn("report current", page)
        self.assertIn('<span class="adv">offline</span>', page)
        self.assertNotIn('<span class="adv">running</span>', page)
        self.assertIn("2 of 3 reported records", page)
        # Status is plain text; the freshness glyph sits on the freshness line, not beside the status.
        self.assertIn('<span class="fleet-status">running</span><span class="fleet-sub"><span class="ev ev-observed">report current', page)
        self.assertNotIn('<span class="ev ev-observed">running', page)
        self.assertIn("1 reported offline or failing · 1 with an unknown heartbeat", page)
        self.assertNotIn("before read", page)

    def test_older_heartbeat_age_is_measured_from_now(self):
        page = render_view("fleet", None, None, inventory=self.inventory(), now="2026-11-01T03:00:00Z")
        self.assertIn("older · 3 h ago (older than 2 min; account-reported, not live)", page)
        self.assertIn("(3 h ago)", page)

    def test_unusable_heartbeat_time_is_named_as_such(self):
        self.assertIn('<span class="fleet-sub">unknown · no usable heartbeat time</span>', self.page())

    def test_future_heartbeat_names_clock_skew_not_a_missing_time(self):
        page = render_view("fleet", None, None, inventory=self.inventory(), now="2026-10-31T23:55:00Z")
        self.assertIn("unknown · heartbeat time is ahead of this Mac’s clock", page)
        self.assertEqual(page.count("unknown · no usable heartbeat time"), 1)

    def test_word_guide_matches_the_report_state_classifier(self):
        page = self.page()
        self.assertIn("<em>current</em> — the account read is at most 2 min old, the session is connected "
                      "and the account reader is running", page)
        self.assertIn("<em>stale</em> — any other read: older than that, disconnected, or the reader stopped", page)
        self.assertIn("<em>unknown</em> — the read time is ahead of this Mac’s clock", page)
        self.assertIn("<em>This Mac</em> is the only row with direct local collector observations", page)
        self.assertIn("plus live telemetry only where a row is marked Tailscale peer", page)
        self.assertNotIn("no fresh read, so the value stays unknown", page)
        self.assertNotIn(" s) and the session", page)

    def test_local_evidence_link_describes_only_this_mac(self):
        page = self.page()
        self.assertIn('<a href="gargoyl-view://evidence/">Local evidence</a>', page)
        self.assertIn("this Mac’s own direct observations", page)
        self.assertNotIn("network hosts outside", page)
        self.assertNotIn("(public loopback dashboard)", page)

    def test_coordinator_report_is_defined_once_in_the_head_and_once_in_the_guide(self):
        self.assertEqual(self.page().count("<strong>coordinator report</strong>"), 1)
        self.assertEqual(self.page().count("<em>coordinator report</em>"), 1)

    def test_detail_view_explains_the_provider_id(self):
        value = self.inventory()
        detail = "fleet-node-" + provider_key(value["providers"][0]["id"])
        self.assertIn("opaque account-assigned identifier; not a host name",
                      render_view(detail, None, None, inventory=value, now=NOW))

    def test_inventory_table_keeps_the_scroll_container_native_layout_measures(self):
        # The compiled native self-test measures .fleet-inventory inside its .scroll wrapper.
        self.assertIn('<div class="scroll" tabindex="0" role="region" aria-label="Account provider inventory">'
                      '<table class="fleet-inventory">', self.page())

    def test_filters_show_counts_and_current_page(self):
        page = self.page("fleet-unknown")
        self.assertIn('href="gargoyl-view://fleet-unknown/" aria-current="page">Unknown heartbeat <span class="n">1</span>', page)
        self.assertIn('Recent heartbeat <span class="n">1</span>', page)
        self.assertIn("provider-second-test-only", page)
        self.assertNotIn('<span class="fleet-id">provider-real-format-test-only</span>', page)

    def test_version_column_is_labelled_darkbloom(self):
        # The version column identifies the Darkbloom provider release,
        # not macOS, in both the table header and the detail view.
        page = self.page()
        self.assertIn("Darkbloom version", page)
        self.assertNotIn("<th scope=\"col\">Version</th>", page)
        value = normalize_inventory(response(), NOW)
        detail = render_view(
            "fleet-node-" + provider_key(value["providers"][0]["id"]),
            None,
            None,
            inventory=value,
            now=NOW,
        )
        self.assertIn("Darkbloom version", detail)
        self.assertNotIn("Reported version", detail)

    def test_hardware_labels_are_friendly_and_keep_the_raw_identifier_in_details(self):
        raw = response()
        del raw["providers"][0]["name"]
        raw["providers"][0]["hardware"]["machine_model"] = "Mac13,1"
        friendly = normalize_inventory(raw, NOW)
        page = render_view("fleet", None, None, inventory=friendly, now=NOW)
        self.assertIn(">Mac Studio (2022, M1 Max)</a>", page)
        self.assertNotIn("Mac13,1", page)
        detail = render_view(
            "fleet-node-" + provider_key(friendly["providers"][0]["id"]),
            None,
            None,
            inventory=friendly,
            now=NOW,
        )
        self.assertIn("<h3>Mac Studio (2022, M1 Max)</h3>", detail)
        self.assertIn("<dt>Source label</dt><dd class=\"mono\">Mac13,1</dd>", detail)

    def test_alias_removes_duplicate_flag_and_keeps_label_source(self):
        page = self.page(aliases={"provider-second-test-only": "Studio Two"})
        self.assertNotIn("Same label as another record", page)
        self.assertIn("Local alias · source name “Fixture Mac”", page)


class FleetSafetyTests(unittest.TestCase):
    def test_untrusted_cells_are_escaped(self):
        raw = response()
        provider = raw["providers"][0]
        provider["id"] = "<i>id"
        provider["status"] = "<i>status"
        provider["version"] = "<i>version"
        value = normalize_inventory(raw, NOW)
        page = render_view("fleet", None, None, inventory=value, now=NOW, local_alias="<i>mac")
        self.assertNotIn("<i>", page)
        self.assertIn("&lt;i&gt;status", page)

    def test_heartbeat_after_read_and_age_boundaries(self):
        from gargoyl.fleet_views import _age

        self.assertEqual([_age(v) for v in (119, 120, 7199, 7200, 172799, 172800)],
                         ["119 s", "2 min", "119 min", "2 h", "47 h", "2 days"])
        raw = response()
        raw["providers"][0]["last_heartbeat"] = "2026-11-01T00:00:30Z"
        value = normalize_inventory(raw, NOW)
        page = render_view("fleet", None, None, inventory=value, now="2026-11-01T00:01:00Z")
        self.assertNotIn("before read", page)

    def test_local_evidence_states_freshness_in_words(self):
        from test_dashboard import snapshot

        old = snapshot(source="host", at="2026-01-01T00:00:00Z")
        page = render_view("fleet", dict(evaluated_at=NOW, snapshots=[old]), None, now=NOW)
        self.assertIn("stale · host", page)

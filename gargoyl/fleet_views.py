"""Private account inventory presentation. Never a provider-control surface."""

import re
from datetime import datetime
from html import escape

from gargoyl.dashboard import build_dashboard
from gargoyl.dashboard.theme import PAGE_END, page_start
from gargoyl.fleet_identity import matching_provider
from gargoyl.fleet_state import (
    TTL,
    display_name,
    evidence_state,
    provider_key,
    timestamp,
    validate_inventory,
)

FLEET_FILTERS = {
    "fleet": None,
    "fleet-recent": "recent",
    "fleet-older": "older",
    "fleet-unknown": "unknown",
}
HOST = "00000000-0000-4000-8000-000000000001"


def fleet_mode(view):
    return (
        view in FLEET_FILTERS
        or re.fullmatch(r"fleet-node-[a-f0-9]{64}", view) is not None
    )


def compact_time(value):
    return (
        datetime.fromisoformat(value.replace("Z", "+00:00")).strftime(
            "%Y-%m-%d %H:%M:%SZ"
        )
        if value
        else None
    )


def e(value):
    return escape(str(value), quote=True)


HEARTBEAT_REASONS = {
    "not_reported": "Not reported",
    "unsupported_type": "Unsupported timestamp type",
    "invalid_timestamp": "Invalid timestamp",
}
LABEL_KINDS = {
    "source_name": "Source name",
    "hardware_label": "Hardware model",
    "provider_id": "Provider ID fallback",
}
# Evidence glyph per freshness word; the reported value is text beside it.
GLYPH = {"current": "ev-observed", "recent": "ev-observed", "stale": "ev-stale",
         "older": "ev-stale", "unknown": "ev-unknown"}
ADVERSE_STATUSES = {"offline", "stopped", "error", "failed", "unhealthy", "ineligible", "disconnected"}
FLEET_STYLE = (
    "<style>.fleet-inventory{min-width:860px}.fleet-inventory th[scope=row]{min-width:300px}"
    ".fleet-scroll-hint{display:none;font-size:12px;color:var(--text-faint)}"
    "@media(max-width:700px){.fleet-scroll-hint{display:block}}"
    ".fleet-keys{display:grid;gap:6px;font-size:12px;color:var(--text-muted)}"
    ".fleet-keys div{display:flex;flex-wrap:wrap;gap:10px;align-items:center}"
    ".fleet-keys b{color:var(--text);font-weight:600;min-width:74px}"
    ".fleet-adv-key{border:1px solid var(--mismatch);border-radius:4px;padding:0 5px}"
    ".fleet-filters{display:flex;flex-wrap:wrap;gap:6px;margin:14px 0;padding:0;list-style:none;max-width:none}"
    ".fleet-filters li{margin:0}"
    ".fleet-filters a{display:inline-flex;gap:6px;align-items:center;padding:5px 12px;border-radius:999px;"
    "border:1px solid var(--line-strong);color:var(--text-muted);text-decoration:none;font-size:13px}"
    ".fleet-filters a[aria-current=page]{border-color:var(--text);color:var(--text);font-weight:600}"
    ".fleet-filters .n{font-family:var(--mono);font-size:12px;color:var(--text-faint)}"
    ".fleet-id{display:block;font-family:var(--mono);font-size:12px;color:var(--text-muted);"
    "margin-top:3px;overflow-wrap:anywhere;-webkit-user-select:all;user-select:all}"
    ".fleet-src,.fleet-sub{display:block;font-size:12px;color:var(--text-faint);margin-top:2px}"
    ".fleet-dup{display:block;font-size:12px;color:var(--text-muted);margin-top:2px}"
    ".fleet-here{display:inline-flex;margin-top:4px;padding:1px 8px;border-radius:999px;font-size:12px;"
    "font-weight:600;color:var(--text);border:1px solid var(--line-strong)}"
    ".fleet-status{font-size:14px}.fleet-status .adv{font-weight:600}"
    ".fleet-summary{margin:4px 0 0;font-size:13px;color:var(--text-muted)}"
    ".fleet-inventory td.fleet-version{white-space:nowrap}</style>"
)


def _age(seconds):
    seconds = int(seconds)
    if seconds < 120:
        return f"{seconds} s"
    if seconds < 7200:
        return f"{seconds // 60} min"
    if seconds < 172800:
        return f"{seconds // 3600} h"
    return f"{seconds // 86400} days"


def _heartbeat_cell(row, heartbeat, now):
    shown = compact_time(row["heartbeat_at"])
    if shown is None:
        reason = HEARTBEAT_REASONS.get(row.get("heartbeat_reason"), "Unknown cached evidence")
        return ('<span class="ev ev-unknown">' + e(reason)
                + '</span><span class="fleet-sub">unknown · no usable heartbeat time</span>')
    sub = heartbeat
    # Age is measured against now, the same reference recency uses; recent rows need no age.
    gap = (timestamp(now) - timestamp(row["heartbeat_at"])).total_seconds()
    if heartbeat == "older" and gap >= 0:
        sub += " · " + _age(gap) + " ago (older than " + str(TTL // 60) + " min; account-reported, not live)"
    elif heartbeat == "unknown":
        sub += " · heartbeat time is ahead of this Mac’s clock"
    return ('<span class="ev ' + GLYPH[heartbeat] + ' mono">' + e(shown) + '</span><span class="fleet-sub">'
            + e(sub) + "</span>")


def _adverse(row):
    status = row["reported_status"]
    return bool(status) and status.lower() in ADVERSE_STATUSES


def reported_status_html(row, *, display_value=None):
    status = row["reported_status"] if display_value is None else display_value
    text = e(status) if status else '<span class="faint">status not reported</span>'
    if _adverse(row):
        text = '<span class="adv">' + text + "</span>"
    return text


def _report_cell(row, report):
    return ('<span class="fleet-status">' + reported_status_html(row)
            + '</span><span class="fleet-sub">' + report_freshness_html(report) + "</span>")


def report_freshness_html(report):
    return '<span class="ev ' + GLYPH[report] + '">report ' + e(report) + "</span>"


def render_fleet(
    view,
    inventory,
    evidence,
    local,
    alias,
    now,
    navigation,
    aliases=None,
    aliases_available=True,
    local_host_id=HOST,
    preview=False,
    lifecycle=None,
    peer_telemetry=None,
):
    from gargoyl.fleet_aliases import validate_aliases

    aliases = validate_aliases(aliases or {})
    if not fleet_mode(view):
        raise ValueError("unsupported fleet view")
    if inventory is not None:
        validate_inventory(inventory)
    matched = matching_provider(inventory, local, now, lifecycle=lifecycle)
    body = (
        '<div class="page-head"><div><h1>Your fleet</h1>'
        "<p>Provider records reported by your Darkbloom account. A <strong>coordinator report</strong> is "
        "what your Darkbloom account says about each provider (reported status, last heartbeat time); it is "
        "account-side reporting, not an independent observation of that remote machine. This Mac’s own "
        "observations stay separate below. Nothing here controls remote machines or repairs anything.</p>"
        "</div>"
        '<div class="fleet-keys" role="group" aria-label="Legend">'
        '<div><b>Report</b>'
        '<span class="ev ev-observed">current</span><span class="ev ev-stale">stale</span>'
        '<span class="ev ev-unknown">unknown</span></div>'
        '<div><b>Heartbeat</b><span class="ev ev-observed">recent (≤ ' + str(TTL // 60) + ' min)</span>'
        '<span class="ev ev-stale">older</span><span class="ev ev-unknown">unknown</span></div>'
        '<div><b>Value</b><span><span class="fleet-adv-key">outlined</span> = adverse reported value</span></div>'
        "</div></div>"
    )
    body += (
        '<p class="muted"><strong>Word guide:</strong> <em>coordinator report</em> — status and heartbeat time as reported by your '
        "Darkbloom account for a remote provider; not an independent check of that machine. <em>Heartbeat</em> — the last "
        "time the account reported the provider active; <em>recent</em> means within " + str(TTL // 60) + " minutes of now, "
        "<em>older</em> means older than that (age shown beside it) and <em>unknown</em> means no usable heartbeat time or "
        "one ahead of this Mac’s clock. Report: <em>current</em> — the account read is at most " + str(TTL // 60) + " min old, "
        "the session is connected and the account reader is running; <em>stale</em> — any other read: older than that, "
        "disconnected, or the reader stopped; <em>unknown</em> — the read time is ahead of this Mac’s clock, so its "
        "freshness cannot be judged. "
        "A <em>provider ID</em> is the opaque identifier your account assigns to a machine; it is not a host name. "
        "<em>This Mac</em> is the only row with direct local collector observations; other rows carry coordinator reports, "
        "plus live telemetry only where a row is marked Tailscale peer. "
        "Providers outside your account reports are not listed here. <a href=\"gargoyl-view://evidence/\">Local evidence</a> "
        "shows this Mac’s own direct observations.</p>"
    )
    if not aliases_available:
        body += '<div class="callout"><p>Local aliases unavailable. Actual provider IDs and source labels remain visible.</p></div>'
    local_body = (
        '<section id="this-mac" aria-labelledby="this-mac-title"><div class="section-head"><h2 id="this-mac-title">This Mac'
        + ("" if alias == "This Mac" else " · " + e(alias))
        + "</h2><p>Direct local observations, kept separate from the account report. This hostname is a "
        "local alias, not a provider name or ID.</p></div>"
    )
    facts = []
    if evidence is None or not evidence["snapshots"]:
        local_body += "<p>Direct local observations unavailable. Local provider health is unknown.</p>"
    else:
        host = build_dashboard(evidence["snapshots"][-1:], [local_host_id], now)["hosts"][0]
        for metric, label, source in [
            ("daemon_state", "Native provider process", "host"),
            ("model_state", "Model residency report", "daemon"),
            ("routing_eligible", "Eligibility report", "daemon"),
        ]:
            rows = [r for r in host["latest"][metric] if r["source"] == source]
            if not rows:
                facts.append((label, '<span class="ev ev-unknown">unknown</span> <span class="faint">· no report</span>'))
            for row in rows:
                state = row["state"] if row["state"] in ("observed", "stale", "unknown", "blocked") else "unknown"
                if row["value"] is None and state != "blocked":
                    state = "unknown"
                facts.append((label, '<span class="ev ev-' + state + '">'
                              + e(row["value"] if row["value"] is not None else "unknown") + '</span> <span class="faint">'
                              + e(state) + " · " + e(row["source"]) + " · "
                              + e(compact_time(row["timestamp"]) or "unknown time") + "</span>"))
    facts.append((
        "Account association",
        ('<span class="mono">' + e(matched) + '</span><span class="fleet-sub">unique matching public identity</span>'
         if matched else "unknown — no fresh unique account identity match"),
    ))
    local_body += ('<dl class="facts">' + "".join("<div><dt>" + e(k) + "</dt><dd>" + v + "</dd></div>" for k, v in facts)
                   + "</dl></section>")
    forbidden_text = "Darkbloom refused the request (HTTP 403) without establishing credential revocation."
    lifecycle_reason = lifecycle.get("exit_reason") if lifecycle is not None else None
    if inventory is None:
        if preview:
            body += (
                "<section id='fleet-overview'><h2>Account inventory unavailable</h2><p>Read-only preview mode: "
                "live account connection and saved-session recovery are disabled in preview mode. "
                "No provider grant fallback is accepted.</p>"
                '<p class="muted">This is not an empty fleet result. Other machines have not been queried.</p></section>'
            )
        elif lifecycle_reason == "forbidden":
            body += (
                "<section id='fleet-overview'><h2>Account inventory unavailable</h2><p>"
                + forbidden_text + " Connect again to confirm scope.</p></section>"
            )
        else:
            body += (
                "<section id='fleet-overview'><h2>Connect your account</h2><p>No verified account inventory is "
                "available. Choose <strong>Account → Connect fleet…</strong> in the toolbar, then complete "
                "Darkbloom’s read-only approval in your browser. No provider grant fallback is accepted.</p>"
                '<p class="muted">This is not an empty fleet result. Other machines have not been queried.</p></section>'
            )
    else:
        rows = inventory["providers"]
        count = str(len(rows)) + (" of " + str(inventory["reported_total"]) if inventory["reported_total"] is not None else "")
        read_gap = (timestamp(now) - timestamp(inventory["fetched_at"])).total_seconds()
        read_age = " (" + _age(read_gap) + " ago)" if read_gap >= 0 else ""
        body += (
            "<section id='fleet-overview' aria-labelledby='inventory-title'><div class='section-head'>"
            "<h2 id='inventory-title'>Owned provider inventory</h2><p>" + count + " reported records · read "
            + e(compact_time(inventory["fetched_at"])) + read_age + " · session last reported " + e(inventory["connection"])
            + ". This is account-reported inventory, not independent remote process verification.</p></div>"
        )
        if inventory["partial"]:
            body += '<div class="callout warn"><p>Partial inventory: some records or pages are unavailable. Missing machines must not be treated as absent or healthy.</p></div>'
        reader_stopped = lifecycle is not None and lifecycle.get("status") in {
            "exited",
            "stopped",
            "terminal_failure",
        }
        if inventory["connection"] != "connected" or reader_stopped:
            if preview:
                warn_text = (
                    "Read-only preview mode: account connection, saved-session recovery and provider controls are disabled. "
                    "These are cached records. Heartbeat timestamps are historical evidence."
                )
            elif reader_stopped:
                reason = lifecycle.get("exit_reason", "unknown")
                if reason == "intentional_disconnect":
                    warn_text = (
                        "Account collection was disconnected by user intent. "
                        "These are cached records; reconnect or resume saved sign-in for current reports. "
                        "Heartbeat timestamps are historical evidence."
                    )
                elif reason == "intentional_quit":
                    warn_text = (
                        "Application was quit by user intent; account reader stopped cleanly. "
                        "These are cached records; reopening Gargoyl will resume collection if a saved sign-in exists. "
                        "Heartbeat timestamps are historical evidence."
                    )
                elif reason == "pipe_eof":
                    warn_text = (
                        "Supervising pipe closed (cause unknown). "
                        "These are cached records; reopening Gargoyl will resume collection if a saved sign-in exists. "
                        "Heartbeat timestamps are historical evidence."
                    )
                elif reason == "forbidden":
                    warn_text = forbidden_text + " Connect again to confirm scope. These are cached records."
                elif reason == "auth_required" or inventory["connection"] == "auth_required":
                    warn_text = (
                        "Account authorization was rejected. Connect fleet to approve a new read-only session. "
                        "These are cached records. Heartbeat timestamps are historical evidence."
                    )
                elif inventory["connection"] == "forbidden":
                    warn_text = forbidden_text + " Connect again to confirm scope. These are cached records."
                elif reason == "retry_exhausted" or lifecycle.get("status") == "terminal_failure":
                    warn_text = (
                        "Account reader recovery stopped after reaching retry budget. "
                        "Saved sign-in is preserved; resume manually when available. "
                        "These are cached records; no credential rejection is inferred. "
                        "Heartbeat timestamps are historical evidence."
                    )
                else:
                    warn_text = (
                        f"Account reader has stopped ({reason}). "
                        "These are cached records; no credential rejection is inferred. "
                        "Heartbeat timestamps are historical evidence."
                    )
            elif (
                lifecycle is not None
                and lifecycle.get("status") == "transient_failure"
            ):
                warn_text = (
                    "Temporary account communication failure; collection is retrying with backoff. "
                    "These are cached records. Heartbeat timestamps are historical evidence."
                )
            elif inventory["connection"] == "auth_required":
                warn_text = (
                    "Account authorization was rejected. Connect fleet to approve a new read-only session. "
                    "These are cached records. Heartbeat timestamps are historical evidence."
                )
            elif inventory["connection"] == "forbidden":
                warn_text = forbidden_text + " Connect again to confirm scope. These are cached records."
            elif lifecycle is not None and lifecycle.get("status") == "starting":
                warn_text = (
                    "Account reader is starting. "
                    "These are cached records. Heartbeat timestamps are historical evidence."
                )
            elif lifecycle is not None and lifecycle.get("status") == "session_busy":
                warn_text = (
                    "Another account reader session is active. "
                    "These are cached records. Heartbeat timestamps are historical evidence."
                )
            else:
                warn_text = (
                    "Account collection is not active (cause unknown). "
                    "These are cached records; resume saved sign-in or connect fleet for current reports. "
                    "Heartbeat timestamps are historical evidence."
                )
            body += '<div class="callout warn"><p>' + e(warn_text) + '</p></div>'
        if view.startswith("fleet-node-"):
            selected = [
                r
                for r in rows
                if provider_key(r["id"]) == view.removeprefix("fleet-node-")
            ]
            if len(selected) != 1:
                body += "<p>Provider unavailable in this inventory. No substitute was selected.</p>"
            else:
                row = selected[0]
                report, heartbeat = evidence_state(inventory, row, now, lifecycle=lifecycle)
                body += (
                    "<h3>"
                    + e(aliases.get(row["id"], display_name(row)))
                    + '</h3><dl class="facts">'
                )
                peer_info = peer_telemetry.get(row["id"]) if peer_telemetry else None
                node_facts = [
                    ("Actual provider ID", row["id"]),
                    ("Provider ID note", "opaque account-assigned identifier; not a host name or a real machine name"),
                    ("Local friendly alias", aliases.get(row["id"], "not set")),
                    ("Source label", row["name"]),
                    ("Label source", LABEL_KINDS[row["name_kind"]]),
                    ("Reported status", row["reported_status"] or "unknown"),
                    ("Report freshness", report),
                    ("Last heartbeat", compact_time(row["heartbeat_at"]) or "unknown"),
                    ("Heartbeat recency", heartbeat),
                    (
                        "Heartbeat evidence",
                        row.get("heartbeat_reason", "unclassified cached evidence"),
                    ),
                    (
                        "Heartbeat source field",
                        row.get("heartbeat_source", "unclassified cached evidence"),
                    ),
                    (
                        "Source fractional digits",
                        row.get("heartbeat_precision")
                        if row.get("heartbeat_precision") is not None
                        else "unknown",
                    ),
                    ("Darkbloom version", row["version"] or "unknown"),
                    (
                        "Local association",
                        "This Mac: " + alias
                        if matched == row["id"]
                        else "not independently observed locally",
                    ),
                ]
                if peer_info:
                    p_node = peer_info.get("node") if isinstance(peer_info.get("node"), dict) else {}
                    p_host = p_node.get("hostname") or "unknown"
                    p_ip = p_node.get("tailscale_ipv4") or p_node.get("tailscale_ip") or "100.x"
                    d_raw = peer_info.get("daemon_state")
                    if isinstance(d_raw, dict):
                        d_val = d_raw.get("value", "unknown")
                    elif isinstance(d_raw, str):
                        d_val = d_raw
                    else:
                        d_val = "unknown"
                    models = peer_info.get("models") or {}
                    curr_m = models.get("current_model") or "none"
                    res_m = ", ".join(models.get("resident_models") or []) or "none"
                    gpu_mem = models.get("gpu_memory_active_gb")
                    t_put = peer_info.get("throughput") or {}
                    reqs = str(t_put.get("running_requests", 0))
                    tokens = str(t_put.get("tokens_generated", 0))
                    hist_len = str(len(peer_info.get("recent_history") or []))
                    node_facts.extend([
                        ("Tailscale peer", f"{p_host} ({p_ip})"),
                        ("Peer native daemon", d_val),
                        ("Current active model", curr_m),
                        ("Resident models", res_m),
                        ("Active GPU memory", f"{gpu_mem} GB" if gpu_mem is not None else "unknown"),
                        ("Real-time throughput", f"{reqs} running requests · {tokens} tokens"),
                        ("Rolling history", f"{hist_len} samples streaming"),
                        ("Operator workflow", "Pre-drained manual restart available over Tailscale"),
                    ])
                for label, value in node_facts:
                    body += (
                        "<div><dt>"
                        + e(label)
                        + '</dt><dd class="mono">'
                        + e(value)
                        + "</dd></div>"
                    )
                if peer_info:
                    body += '</dl><p>Online Tailscale peer node with live telemetry stream. <a href="gargoyl-view://peer-restart-' + provider_key(row["id"]) + '/">Initiate pre-drained manual restart over Tailscale</a> · <a href="gargoyl-view://management/">Inspect management coverage</a>.</p>'
                else:
                    body += '</dl><p>No restart, enrollment or remote command authority is granted by this record. <a href="gargoyl-view://management/">Inspect management and collector coverage</a>.</p>'
        else:
            states = {
                r["id"]: evidence_state(inventory, r, now, lifecycle=lifecycle)
                for r in rows
            }
            counts = {key: sum(1 for r in rows if FLEET_FILTERS[key] is None or states[r["id"]][1] == FLEET_FILTERS[key])
                      for key in FLEET_FILTERS}
            body += (
                '<nav aria-label="Fleet filters"><ul class="fleet-filters">'
                + "".join(
                    '<li><a href="gargoyl-view://' + key + '/"' + (' aria-current="page"' if key == view else "")
                    + ">" + label + ' <span class="n">' + str(counts[key]) + "</span></a></li>"
                    for key, label in [
                        ("fleet", "All records"),
                        ("fleet-recent", "Recent heartbeat"),
                        ("fleet-older", "Older heartbeat"),
                        ("fleet-unknown", "Unknown heartbeat"),
                    ]
                )
                + "</ul></nav>"
            )
            shown = [
                r
                for r in rows
                if FLEET_FILTERS[view] is None or states[r["id"]][1] == FLEET_FILTERS[view]
            ]
            noted = [
                (sum(1 for r in rows if _adverse(r)), "reported offline or failing"),
                (sum(1 for r in rows if not r["reported_status"]), "with no reported status"),
                (counts["fleet-older"], "with an older heartbeat"),
                (counts["fleet-unknown"], "with an unknown heartbeat"),
            ]
            noted = [str(n) + " " + text for n, text in noted if n]
            if rows:
                body += ('<p class="fleet-summary">' + (" · ".join(noted) if noted
                         else "Every returned record has a reported status and a recent heartbeat.") + "</p>")
            labels = [aliases.get(r["id"], display_name(r)) for r in rows]
            duplicated = {label for label in labels if labels.count(label) > 1}
            body += (
                '<p class="fleet-scroll-hint">Scroll the table sideways to see all evidence.</p>'
                '<div class="scroll" tabindex="0" role="region" aria-label="Account provider inventory">'
                '<table class="fleet-inventory"><thead><tr><th scope="col">Provider</th><th scope="col">Coordinator report</th>'
                '<th scope="col">Last heartbeat</th><th scope="col">Darkbloom version</th></tr></thead><tbody>'
            )
            for row in shown:
                report, heartbeat = states[row["id"]]
                label = aliases.get(row["id"], display_name(row))
                kind = LABEL_KINDS[row["name_kind"]]
                source = (
                    "Local alias · " + kind.lower() + " “" + row["name"] + "”"
                    if row["id"] in aliases
                    else kind
                )
                peer_badge = ""
                if matched == row["id"]:
                    peer_badge = ('<span class="fleet-here">This Mac</span><span class="fleet-sub">' + e(alias)
                                  + " · unique identity match</span>")
                elif peer_telemetry and row["id"] in peer_telemetry:
                    peer_h = peer_telemetry[row["id"]].get("node", {}).get("hostname") or "peer"
                    peer_badge = ('<span class="fleet-here">Tailscale peer</span><span class="fleet-sub">'
                                  + e(peer_h) + " · live telemetry</span>")
                body += (
                    '<tr><th scope="row"><a href="gargoyl-view://fleet-node-' + provider_key(row["id"]) + '/">'
                    + e(label) + '</a><span class="fleet-id">' + e(row["id"])
                    + '</span><span class="fleet-src">'
                    + e(source) + "</span>"
                    + ('<span class="fleet-dup">Same label as another record · use Aliases…</span>'
                       if label in duplicated else "")
                    + peer_badge
                    + "</th><td>" + _report_cell(row, report) + "</td><td>" + _heartbeat_cell(row, heartbeat, now)
                    + '</td><td class="fleet-version">' + ('<span class="mono">' + e(row["version"]) + "</span>" if row["version"] else '<span class="faint">not reported</span>') + "</td></tr>"
                )
            body += "</tbody></table></div>"
            if not shown:
                body += (
                    "<p>"
                    + (
                        "No records match this filter."
                        if rows
                        else "The account API returned no usable provider records; check connection and partial coverage above."
                    )
                    + "</p>"
                )
            body += '<p class="muted">Aliases stay on this Mac. They never rename source records or change identity matching or action targets.</p>'
        body += "</section>"
    body += local_body
    body += (
        '<section id="needs-attention" aria-labelledby="limits-title"><div class="section-head">'
        '<h2 id="limits-title">Coverage and limits</h2></div>'
        '<p class="muted">This screen shows your <strong>owned provider inventory</strong>: the providers your '
        'Darkbloom account reports. It is different from the <a href="gargoyl-view://evidence/">Local evidence</a> screen, '
        'which shows this Mac’s own direct observations. The two stay separate: this screen is account-side '
        'reporting, not independent remote health. No repair is inferred from these records. Account metadata is private to the Mac app: the public '
        'loopback dashboard and existing export remain local-telemetry-only, and fleet reads use no financial, '
        'model-name or provider-control endpoints.</p></section>'
    )
    html = (
        page_start(
            "Your fleet · Gargoyl", extra_nav=navigation, badge="Private fleet manager"
        )
        + body
        + PAGE_END
    )
    return html.replace("</head>", FLEET_STYLE + "</head>", 1)

"""Runs the offline acceptance evidence runner and pins genuinely new runner behavior."""
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
from unittest.mock import patch

from gargoyl.telemetry import decode_snapshot

ROOT = Path(__file__).resolve().parents[1]
RUNNER = ROOT / "tools" / "offline_acceptance_evidence.py"
_SPEC = importlib.util.spec_from_file_location("offline_acceptance_evidence", RUNNER)
RUNNER_MODULE = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(RUNNER_MODULE)
SCENARIO_NAMES = ("missing_offline_host", "stale_snapshot", "clock_skew_reference", "coordinator_disagreement")
CLOSE_STDERR = ("/bin/sh", "-c", 'exec "$@" 2>&-', "sh")


def run_runner(out, script=None, env_extra=None, *, cwd=ROOT, launcher=(), **streams):
    environment = {**os.environ, "PYTHONPATH": str(ROOT), "PYTHONWARNINGS": "ignore"}
    if env_extra:
        environment.update(env_extra)
    streams = {"stdout": subprocess.PIPE, "stderr": subprocess.PIPE, **streams}
    return subprocess.run([*launcher, sys.executable, str(script or RUNNER), "--out", str(out)],
                          cwd=cwd, text=True, timeout=60, env=environment, **streams)


def run_with_broken_stream(out, stream, script=None, **kwargs):
    reader, writer = os.pipe()
    os.close(reader)
    with os.fdopen(writer, "wb") as broken_pipe:
        return run_runner(out, script=script, **kwargs, **{stream: broken_pipe})


def runner_without_devnull(directory, runner=RUNNER):
    script = directory / "unavailable_devnull.py"
    script.write_text(f"""
import os
import runpy
import sys

def deny_devnull(event, args):
    if event == "open" and args[0] == os.devnull:
        raise PermissionError("discard device unavailable")

sys.addaudithook(deny_devnull)
runpy.run_path({str(runner)!r}, run_name="__main__")
""", encoding="utf-8")
    return script


class OfflineAcceptanceEvidenceRunnerTests(unittest.TestCase):
    def load(self, tmp):
        path = Path(tmp) / "offline_acceptance_evidence.json"
        self.assertTrue(path.is_file(), path)
        return json.loads(path.read_text(encoding="utf-8"))

    def check(self, scenario, label):
        return next(record for record in scenario["checks"] if record["label"] == label)

    def test_match_run_writes_marked_artifacts_with_fixed_reference_time(self):
        with tempfile.TemporaryDirectory(prefix="gargoyl-offline-evidence-") as tmp:
            result = run_runner(tmp)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stderr, "")
            self.assertIn(RUNNER_MODULE.MARKER, result.stdout)
            for name in SCENARIO_NAMES:
                page = (Path(tmp) / (name + ".html")).read_text(encoding="utf-8")
                self.assertIn(RUNNER_MODULE.MARKER, page)
                self.assertIn(f"<title>{RUNNER_MODULE.MARKER} — Gargoyl fleet evidence</title>", page)
                self.assertIn(f"{RUNNER_MODULE.MARKER} (PASS)", page)
                self.assertIn("<strong>", page)
            evidence = self.load(tmp)
            self.assertEqual(evidence["marker"], RUNNER_MODULE.MARKER)
            self.assertIn("OFFLINE FIXTURE SOFTWARE EVIDENCE", evidence["note"])
            self.assertIn("not live acceptance", evidence["note"].lower())
            self.assertEqual(evidence["reference_time"], RUNNER_MODULE.REFERENCE_TIME)
            self.assertTrue(evidence["all_matched"])
            self.assertEqual(sorted(evidence["scenarios"]), sorted(SCENARIO_NAMES))
            for scenario in evidence["scenarios"].values():
                self.assertTrue(scenario["all_matched"])
                for encoded in scenario["snapshots"]:
                    decode_snapshot(encoded.encode("utf-8"))

    def test_missing_offline_host_pins_unknown_labels_and_incident(self):
        with tempfile.TemporaryDirectory(prefix="gargoyl-offline-evidence-") as tmp:
            run_runner(tmp)
            scenario = self.load(tmp)["scenarios"]["missing_offline_host"]
            self.assertEqual(scenario["snapshots"], [])
            self.assertEqual(scenario["evaluated_at"], RUNNER_MODULE.REFERENCE_TIME)
            self.assertEqual(self.check(scenario, "incidents")["expected"], ["missing_collector_heartbeat"])
            self.assertEqual(self.check(scenario, "expected_host_has_no_metric_reports")["expected"], True)
            page = (Path(tmp) / "missing_offline_host.html").read_text(encoding="utf-8")
            self.assertIn("unknown · No report", page)
            self.assertIn(RUNNER_MODULE.MISSING_HOST, page)
            self.assertNotIn("<button", page)

    def test_stale_scenario_pins_effective_state_and_preserved_report(self):
        with tempfile.TemporaryDirectory(prefix="gargoyl-offline-evidence-") as tmp:
            run_runner(tmp)
            scenario = self.load(tmp)["scenarios"]["stale_snapshot"]
            self.assertEqual(self.check(scenario, "observed_reading_becomes_stale_after_ttl")["expected"], "stale")
            self.assertEqual(self.check(scenario, "observed_reported_state_preserved")["actual"], "observed")
            self.assertEqual(self.check(scenario, "observed_value_preserved_when_stale")["actual"], "running")
            self.assertEqual(self.check(scenario, "collector_heartbeat_incident_after_ttl")["actual"],
                             ["collector_heartbeat_not_current"])
            page = (Path(tmp) / "stale_snapshot.html").read_text(encoding="utf-8")
            self.assertIn("<th>daemon_state</th><td>stale (reported: observed)</td><td>running</td>", page)
            self.assertIn("daemon_state: stale daemon report", page)

    def test_clock_skew_scenario_pins_supplied_reference_and_future_unknown(self):
        with tempfile.TemporaryDirectory(prefix="gargoyl-offline-evidence-") as tmp:
            run_runner(tmp)
            scenario = self.load(tmp)["scenarios"]["clock_skew_reference"]
            skew = self.check(scenario, "skew_measured_against_supplied_reference")
            self.assertEqual(skew["expected"], 300)
            self.assertEqual(skew["actual"], skew["expected"])
            self.assertEqual(self.check(scenario, "future_collected_override_makes_fresh_report_unknown")["actual"], "unknown")
            self.assertEqual(self.check(scenario, "reported_state_preserved_under_future_override")["actual"], "observed")
            self.assertEqual(self.check(scenario, "future_collected_reports_all_unknown")["actual"], True)
            self.assertEqual(scenario["evaluated_at"], RUNNER_MODULE.REFERENCE_TIME)
            snapshot = decode_snapshot(scenario["snapshots"][0].encode("utf-8"))
            self.assertEqual(snapshot["fields"]["clock_skew_seconds"]["value"], 300)
            self.assertEqual(snapshot["collected_at"], RUNNER_MODULE.LATER_EVALUATION)
            page = (Path(tmp) / "clock_skew_reference.html").read_text(encoding="utf-8")
            self.assertIn("<th>daemon_state</th><td>unknown (reported: observed)</td><td>running</td>", page)
            self.assertIn("<th>clock_skew_seconds</th><td>unknown (reported: observed)</td><td>300</td>", page)

    def test_disagreement_scenario_pins_conflict_preservation_and_rendering(self):
        with tempfile.TemporaryDirectory(prefix="gargoyl-offline-evidence-") as tmp:
            run_runner(tmp)
            scenario = self.load(tmp)["scenarios"]["coordinator_disagreement"]
            self.assertEqual(self.check(scenario, "conflicting_originals_preserved")["actual"],
                             ["eligible", "ineligible"])
            self.assertEqual(self.check(scenario, "same_source_conflict_stays_unknown")["actual"], "unknown")
            self.assertEqual(self.check(scenario, "conflict_drives_cross_source_comparison_unknown")["actual"], "unknown")
            self.assertEqual(self.check(scenario, "local_coordinator_report_mismatch")["actual"], "mismatch")
            self.assertEqual(self.check(scenario, "mismatch_incident_recorded")["actual"],
                             ["daemon_state_mismatch"])
            page = (Path(tmp) / "coordinator_disagreement.html").read_text(encoding="utf-8")
            self.assertIn("routing_eligible: unknown — conflicting observations", page)
            self.assertIn("daemon_state: adverse reported value stopped", page)

    def test_deviation_from_hand_computed_labels_exits_nonzero(self):
        source = RUNNER.read_text(encoding="utf-8")
        # Preserve checkout import precedence in the scratch mutant copy.
        mutated = source.replace(
            "sys.path.insert(0, str(Path(__file__).resolve().parents[1]))",
            f"sys.path.insert(0, {repr(str(ROOT))})"
        ).replace('"stale"', '"observed"')
        self.assertNotEqual(mutated, source)
        self.assertNotIn('"stale"', mutated)
        with tempfile.TemporaryDirectory(prefix="gargoyl-offline-evidence-mutant-") as tmp:
            copy = Path(tmp) / "stale_snapshot" / "mutant_runner.py"
            copy.parent.mkdir()
            copy.write_text(mutated, encoding="utf-8")
            out = Path(tmp) / "out"
            result = run_runner(out, script=copy)
            self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
            self.assertEqual(result.stdout, "")
            self.assertIn("mismatch [stale_snapshot] observed_reading_becomes_stale_after_ttl", result.stderr)
            self.assertIn("expected 'observed', got 'stale'", result.stderr)
            evidence = json.loads((out / "offline_acceptance_evidence.json").read_text(encoding="utf-8"))
            self.assertFalse(evidence["all_matched"])
            stale_page = (out / "stale_snapshot.html").read_text(encoding="utf-8")
            self.assertIn(f"{RUNNER_MODULE.MARKER} (FAIL)", stale_page)
            self.assertNotIn(f"{RUNNER_MODULE.MARKER} (PASS)", stale_page)
            for name in ("missing_offline_host", "clock_skew_reference", "coordinator_disagreement"):
                unaffected_page = (out / f"{name}.html").read_text(encoding="utf-8")
                self.assertIn(f"{RUNNER_MODULE.MARKER} (PASS)", unaffected_page)
                self.assertNotIn(f"{RUNNER_MODULE.MARKER} (FAIL)", unaffected_page)

            broken_out = Path(tmp) / "broken-stderr"
            script = runner_without_devnull(Path(tmp), runner=copy)
            result = run_with_broken_stream(broken_out, "stderr", script=script)
            self.assertEqual(result.returncode, 1)
            self.assertEqual(result.stdout, "")
            for artifact in (out / RUNNER_MODULE.AGGREGATE, *out.glob("*.html")):
                self.assertEqual((broken_out / artifact.name).read_bytes(), artifact.read_bytes())

            missing_stderr_out = Path(tmp) / "missing-stderr"
            result = run_runner(missing_stderr_out, script=copy, launcher=CLOSE_STDERR)
            self.assertEqual(result.returncode, 1)
            self.assertEqual(result.stdout, "")
            for artifact in (out / RUNNER_MODULE.AGGREGATE, *out.glob("*.html")):
                self.assertEqual((missing_stderr_out / artifact.name).read_bytes(), artifact.read_bytes())

    def test_output_requirement_is_enforced(self):
        result = subprocess.run([sys.executable, str(RUNNER)], cwd=ROOT,
                                capture_output=True, text=True, timeout=60,
                                env={**os.environ, "PYTHONPATH": str(ROOT)})
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, "")

    def test_empty_out_rejects_seeded_cwd_and_dot_publishes_there(self):
        with tempfile.TemporaryDirectory() as tmp:
            cwd = Path(tmp)
            unrelated = cwd / "keep.txt"
            unrelated.write_text("keep this here", encoding="utf-8")

            result = run_runner("", cwd=cwd)
            self.assertEqual(result.returncode, 2, result.stderr)
            self.assertEqual(result.stdout, "")
            self.assertIn("--out must not be empty", result.stderr)
            self.assertEqual(list(cwd.iterdir()), [unrelated])
            self.assertEqual(unrelated.read_text(encoding="utf-8"), "keep this here")

            result = run_runner("", cwd=cwd, launcher=CLOSE_STDERR)
            self.assertEqual(result.returncode, 2)
            self.assertEqual(result.stdout, "")
            self.assertEqual(list(cwd.iterdir()), [unrelated])

            result = run_runner(".", cwd=cwd)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stderr, "")
            self.assertIn(f"artifacts written under {cwd.resolve()}", result.stdout)
            self.assertTrue(self.load(cwd)["all_matched"])
            self.assertEqual(unrelated.read_text(encoding="utf-8"), "keep this here")

    def test_broken_stdout_preserves_success_and_committed_artifacts(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            baseline = root / "baseline"
            out = root / "broken-stdout"
            self.assertEqual(run_runner(baseline).returncode, 0)
            script = runner_without_devnull(root)
            result = run_with_broken_stream(out, "stdout", script=script)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stderr, "")
            for artifact in (RUNNER_MODULE.AGGREGATE, *(f"{name}.html" for name in SCENARIO_NAMES)):
                self.assertEqual((out / artifact).read_bytes(), (baseline / artifact).read_bytes())

    def test_broken_stderr_preserves_argument_and_output_failure_status(self):
        with tempfile.TemporaryDirectory() as tmp:
            cwd = Path(tmp)
            seed = cwd / "keep.txt"
            seed.write_bytes(b"keep this here")
            for unbuffered in ("", "1"):
                for out in ("", seed.name):
                    with self.subTest(out=out, unbuffered=bool(unbuffered)):
                        result = run_with_broken_stream(
                            out, "stderr", cwd=cwd, env_extra={"PYTHONUNBUFFERED": unbuffered},
                        )
                        self.assertEqual(result.returncode, 2, result.stdout)
                        self.assertEqual(result.stdout, "")
                        self.assertEqual(list(cwd.iterdir()), [seed])
                        self.assertEqual(seed.read_bytes(), b"keep this here")

    def test_status_uses_supplied_path_when_resolution_fails(self):
        for error in (OSError, RuntimeError):
            with self.subTest(error=error.__name__), tempfile.TemporaryDirectory() as tmp:
                out = Path(os.path.relpath(tmp)) / "out"
                status = StringIO()
                with patch.object(Path, "resolve", side_effect=error), redirect_stdout(status):
                    self.assertEqual(RUNNER_MODULE.main(["--out", str(out)]), 0)
                self.assertIn(f"artifacts written under {out}", status.getvalue())
                self.assertTrue(self.load(out)["all_matched"])

    def test_renderer_heading_change_fails_closed_without_publishing_unmarked_html(self):
        source = RUNNER.read_text(encoding="utf-8")
        # Mutate the heading target in the runner to simulate production heading drift.
        mutated = source.replace(
            "sys.path.insert(0, str(Path(__file__).resolve().parents[1]))",
            f"sys.path.insert(0, {repr(str(ROOT))})"
        ).replace(
            'heading_target = "<h1>Fleet evidence</h1>"',
            'heading_target = "<h1>Drifted heading</h1>"'
        )
        self.assertNotEqual(mutated, source)
        with tempfile.TemporaryDirectory(prefix="gargoyl-heading-drift-") as tmp:
            copy = Path(tmp) / "mutant_runner.py"
            copy.write_text(mutated, encoding="utf-8")
            out = Path(tmp) / "out"
            result = run_runner(out, script=copy)
            self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
            self.assertEqual(result.stdout, "")
            self.assertIn("Offline fixture artifacts unavailable:", result.stderr)
            self.assertIn("Invalid fixture heading", result.stderr)
            self.assertFalse((out / "offline_acceptance_evidence.json").exists())

    def test_runner_imports_this_checkout_even_with_decoy_on_pythonpath_and_external_cwd(self):
        with tempfile.TemporaryDirectory(prefix="gargoyl-decoy-") as decoy_tmp:
            decoy_gargoyl = Path(decoy_tmp) / "gargoyl"
            decoy_gargoyl.mkdir()
            (decoy_gargoyl / "__init__.py").write_text('raise RuntimeError("decoy gargoyl imported")\n', encoding="utf-8")
            out = Path(decoy_tmp) / "out"
            env = {**os.environ, "PYTHONPATH": decoy_tmp, "PYTHONWARNINGS": "ignore"}
            result = subprocess.run([sys.executable, str(RUNNER), "--out", str(out)],
                                    cwd=decoy_tmp, capture_output=True, text=True, timeout=60, env=env)
            self.assertEqual(result.returncode, 0, f"stdout: {result.stdout}\nstderr: {result.stderr}")
            self.assertNotIn("decoy gargoyl imported", result.stderr)
            self.assertTrue((out / "offline_acceptance_evidence.json").is_file())

    # ---- Issue #75: atomic publication contract and error-path distinction ----

    def test_reused_output_directory_produces_a_single_coherent_run(self):
        # Issue #75: a repeated run over an existing output directory must still
        # publish exactly one coherent aggregate (not a prior passing aggregate
        # beside newer partial HTML) and exit 0.
        with tempfile.TemporaryDirectory(prefix="gargoyl-reuse-") as tmp:
            out = Path(tmp)
            first = run_runner(out)
            self.assertEqual(first.returncode, 0, first.stderr)
            second = run_runner(out)
            self.assertEqual(second.returncode, 0, second.stderr)
            self.assertEqual(second.stderr, "")
            self.assertIn(RUNNER_MODULE.MARKER, second.stdout)
            # Exactly one aggregate JSON and one HTML per scenario — no duplicates.
            self.assertEqual(list(out.glob("*.json")), [out / "offline_acceptance_evidence.json"])
            self.assertEqual(sorted(p.name for p in out.glob("*.html")),
                             sorted(name + ".html" for name in SCENARIO_NAMES))
            # No leftover staging directory.
            self.assertEqual(list(out.glob(".offline-evidence-staging-*")), [])
            evidence = self.load(out)
            self.assertTrue(evidence["all_matched"])
            self.assertEqual(sorted(evidence["scenarios"]), sorted(SCENARIO_NAMES))

    def test_out_named_by_existing_regular_file_exits_generation_error(self):
        # Issue #75: --out naming an existing regular file must fail closed with a
        # generation/output error (exit 2), not a label mismatch (exit 1).
        with tempfile.TemporaryDirectory(prefix="gargoyl-file-out-") as tmp:
            file_path = Path(tmp) / "out"
            file_path.write_text("not a directory", encoding="utf-8")
            result = run_runner(file_path)
            self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
            self.assertIn("Output path must be a directory", result.stderr)
            self.assertNotIn("mismatch [", result.stderr)
            self.assertEqual(file_path.read_text(encoding="utf-8"), "not a directory")

    def test_injected_mid_run_generation_failure_publishes_no_aggregate(self):
        # Issue #75: an injected mid-run generation failure must exit with the
        # generation-error code (2), print the bounded message, and leave NO
        # aggregate JSON (a prior passing aggregate must not be presented as the
        # new run) and no leftover staging directory.
        source = RUNNER.read_text(encoding="utf-8")
        # Inject a crash into the second scenario's build() call, after the first
        # scenario's artifacts have been staged.
        anchor = "            snapshots, host, evaluated, dashboard, page, records = build()"
        injected = (
            "            if name == 'stale_snapshot':\n"
            "                raise RuntimeError('injected mid-run generation failure')\n"
            + anchor
        )
        mutated = source.replace(anchor, injected, 1)
        self.assertNotEqual(mutated, source)
        # Preserve checkout import precedence in the scratch mutant copy.
        mutated = mutated.replace(
            "sys.path.insert(0, str(Path(__file__).resolve().parents[1]))",
            f"sys.path.insert(0, {repr(str(ROOT))})"
        )
        with tempfile.TemporaryDirectory(prefix="gargoyl-midrun-") as tmp:
            copy = Path(tmp) / "mutant_runner.py"
            copy.write_text(mutated, encoding="utf-8")
            out = Path(tmp) / "out"
            self.assertEqual(run_runner(out).returncode, 0)
            result = run_runner(out, script=copy)
            self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
            self.assertEqual(result.stdout, "")
            self.assertIn("Offline fixture artifacts unavailable:", result.stderr)
            self.assertNotIn("injected mid-run generation failure", result.stderr)
            self.assertNotIn("mismatch [", result.stderr)
            # No aggregate JSON was published, and no partial HTML was promoted.
            self.assertFalse((out / "offline_acceptance_evidence.json").exists())
            self.assertFalse(any(page.is_file() for page in out.glob("*.html")))
            self.assertEqual(list(out.glob(".offline-evidence-staging-*")), [])

    def test_publication_failure_removes_runner_output_but_keeps_unrelated_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            self.assertEqual(run_runner(out).returncode, 0)
            unrelated = out / "unrelated.html"
            unrelated.write_text("leave this alone", encoding="utf-8")
            (out / "stale_snapshot.html").unlink()
            symlink_to = Path.symlink_to

            def fail_link(link, target):
                if link.name == "stale_snapshot.html":
                    raise OSError("private synthetic path\nsecond line")
                symlink_to(link, target)

            with patch.object(Path, "symlink_to", fail_link):
                self.assertEqual(RUNNER_MODULE.main(["--out", str(out)]), 2)
            self.assertEqual([path for path in out.iterdir() if path.exists()], [unrelated])

    def test_rerun_reuses_existing_public_links_without_unlinking_them(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            self.assertEqual(run_runner(out).returncode, 0)
            unlink = Path.unlink

            def deny_public_unlink(path, *args, **kwargs):
                if path.parent == out:
                    raise PermissionError("public alias unlink denied")
                return unlink(path, *args, **kwargs)

            with patch.object(Path, "unlink", deny_public_unlink):
                self.assertEqual(RUNNER_MODULE.main(["--out", str(out)]), 0)
            self.assertTrue(self.load(out)["all_matched"])
            for name in SCENARIO_NAMES:
                self.assertTrue((out / (name + ".html")).is_file(), name)

    def test_abrupt_exit_during_publication_exposes_no_artifacts_and_can_retry(self):
        crash_runner = f"""
import os
import runpy
import sys
from pathlib import Path

def interrupt(event, args):
    if event == "os.rename" and Path(args[1]).name == ".offline-evidence-current":
        os._exit(77)

sys.addaudithook(interrupt)
runpy.run_path({str(RUNNER)!r}, run_name="__main__")
"""
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "out"
            self.assertEqual(run_runner(out).returncode, 0)
            script = Path(tmp) / "interrupt.py"
            script.write_text(crash_runner, encoding="utf-8")
            interrupted = run_runner(out, script=script)
            self.assertEqual(interrupted.returncode, 77, interrupted.stderr)
            for name in ("offline_acceptance_evidence.json", *(n + ".html" for n in SCENARIO_NAMES)):
                self.assertFalse((out / name).exists(), name)

            retry = run_runner(out)
            self.assertEqual(retry.returncode, 0, retry.stderr)
            self.assertTrue(self.load(out)["all_matched"])
            for name in SCENARIO_NAMES:
                self.assertTrue((out / (name + ".html")).is_file(), name)

    def test_blocked_invalidation_does_not_start_a_new_run(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            self.assertEqual(run_runner(out).returncode, 0)
            aggregate = out / "offline_acceptance_evidence.json"
            prior = aggregate.read_bytes()
            diagnostics = StringIO()
            with (
                patch.object(Path, "rename", side_effect=PermissionError("private fixture path")),
                patch.object(RUNNER_MODULE, "_build_and_publish") as build,
                redirect_stderr(diagnostics),
            ):
                self.assertEqual(RUNNER_MODULE.main(["--out", str(out)]), 2)
            build.assert_not_called()
            self.assertIn("Output may belong to an earlier run", diagnostics.getvalue())
            self.assertNotIn("private fixture path", diagnostics.getvalue())
            self.assertEqual(aggregate.read_bytes(), prior)

    def test_publication_directory_collision_preserves_unrelated_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            reserved = out / ".offline-evidence-current"
            reserved.mkdir()
            unrelated = reserved / "stale_snapshot.html"
            unrelated.write_bytes(b"keep this here")
            result = run_runner(out)
            self.assertEqual(result.returncode, 2, result.stderr)
            self.assertEqual(list(out.iterdir()), [reserved])
            self.assertEqual(unrelated.read_bytes(), b"keep this here")

    def test_unrelated_fixed_staging_directory_is_not_used(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            reserved = out / ".offline-evidence-staging"
            reserved.mkdir()
            unrelated = reserved / "stale_snapshot.html"
            unrelated.write_bytes(b"keep this here")
            for _ in range(2):
                result = run_runner(out)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertTrue(self.load(out)["all_matched"])
                self.assertEqual(unrelated.read_bytes(), b"keep this here")

    def test_legacy_output_requires_fresh_directory_without_touching_files(self):
        for names in (("offline_acceptance_evidence.json", "stale_snapshot.html"),
                      ("stale_snapshot.html",)):
            with self.subTest(names=names), tempfile.TemporaryDirectory() as tmp:
                out = Path(tmp)
                for name in names:
                    (out / name).write_bytes(b"previous evidence")
                result = run_runner(out)
                self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                self.assertIn("No new run started", result.stderr)
                self.assertIn("fresh output directory", result.stderr)
                self.assertEqual(sorted(path.name for path in out.iterdir()), sorted(names))
                for name in names:
                    self.assertEqual((out / name).read_bytes(), b"previous evidence")

    def test_renderer_title_change_fails_closed(self):
        source = RUNNER.read_text(encoding="utf-8")
        target = 'title_target = "<title>Gargoyl fleet evidence</title>"'
        self.assertIn(target, source)
        mutated = source.replace(target, 'title_target = "<title>Drifted title</title>"').replace(
            "sys.path.insert(0, str(Path(__file__).resolve().parents[1]))",
            f"sys.path.insert(0, {str(ROOT)!r})",
        )
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "out"
            self.assertEqual(run_runner(out).returncode, 0)
            copy = Path(tmp) / "mutant_runner.py"
            copy.write_text(mutated, encoding="utf-8")
            result = run_runner(out, script=copy)
            self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
            self.assertIn("Invalid fixture title", result.stderr)
            self.assertFalse(any(path.exists() for path in out.iterdir()))


if __name__ == "__main__":
    unittest.main()

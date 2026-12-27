"""Compile real native gate/navigation fixtures without starting AppKit or auth."""

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from textwrap import dedent

ALTERNATE_READER_BUDGET = 7


def run_with_alternate_reader_budget(script):
    package = Path(__file__).resolve().parents[1] / "gargoyl"
    with tempfile.TemporaryDirectory(dir=Path.cwd()) as directory:
        fixture_package = Path(directory) / "gargoyl"
        shutil.copytree(
            package, fixture_package, ignore=shutil.ignore_patterns("__pycache__")
        )
        session = fixture_package / "fleet_session.py"
        source, replacements = re.subn(
            r"^RETRY_BUDGET = \d+$",
            f"RETRY_BUDGET = {ALTERNATE_READER_BUDGET}",
            session.read_text(),
            flags=re.MULTILINE,
        )
        if replacements != 1:
            raise AssertionError("Expected one RETRY_BUDGET definition in fleet_session.py")
        session.write_text(source)
        return subprocess.check_output(
            [sys.executable, "-E", "-B", "-c", dedent(script)],
            cwd=directory,
            text=True,
            timeout=15,
        )


def swift_with_alternate_reader_budget():
    return run_with_alternate_reader_budget("""
        from gargoyl.native_app import SWIFT

        print(SWIFT, end="")
    """)


class ReaderBudgetTests(unittest.TestCase):
    def test_lifecycle_persists_the_alternate_reader_budget(self):
        output = run_with_alternate_reader_budget("""
            import json
            import os
            from pathlib import Path
            from unittest.mock import Mock

            from gargoyl.fleet_session import SessionClosed, run_session
            from gargoyl.fleet_state import FleetCache

            def disconnect(_seconds):
                raise SessionClosed("intentional_disconnect")

            cache = FleetCache(Path.cwd() / "cache", os.getuid())
            run_session(
                cache, owner=lambda: True, wait=disconnect, send=lambda _: None,
                client=Mock(),
            )
            print(json.dumps(cache.read_lifecycle()))
        """)
        lifecycle = json.loads(output)
        self.assertEqual(lifecycle["exit_reason"], "intentional_disconnect")
        self.assertEqual(lifecycle["retry_budget"], ALTERNATE_READER_BUDGET)

    def test_embedded_swift_uses_the_alternate_reader_budget(self):
        swift = swift_with_alternate_reader_budget()
        declaration_prefix = "let kFleetReaderRetryBudget = "
        declaration_pattern = re.compile(
            r"\s*(?:(?:private|fileprivate|internal|package|public)\s+)?"
            r"let\s+kFleetReaderRetryBudget\b"
        )
        declarations = [
            line for line in swift.splitlines() if declaration_pattern.match(line)
        ]
        self.assertEqual(
            declarations, [f"{declaration_prefix}{ALTERNATE_READER_BUDGET}"]
        )
        status_marker = r"attempt \(attempt)/\(kFleetReaderRetryBudget)"
        self.assertTrue(
            status_marker in swift, f"Swift retry status is missing {status_marker!r}"
        )


@unittest.skipUnless(
    sys.platform == "darwin" and shutil.which("xcrun"), "Apple SDK required"
)
class NativeGateTests(unittest.TestCase):
    def test_compiled_native_authorization_and_navigation_boundaries(self):
        with tempfile.TemporaryDirectory(dir=Path.cwd()) as directory:
            root = Path(directory)
            source = root / "Gargoyl.swift"
            source.write_text(swift_with_alternate_reader_budget())
            binary = root / "fixture"
            compiled = subprocess.run(
                [
                    "/usr/bin/xcrun",
                    "swiftc",
                    "-swift-version",
                    "5",
                    "-D",
                    "GARGOYL_NATIVE_TESTS",
                    "-module-cache-path",
                    str(root / "cache"),
                    "-framework",
                    "AppKit",
                    "-framework",
                    "WebKit",
                    "-framework",
                    "LocalAuthentication",
                    "-framework",
                    "Security",
                    "-framework",
                    "SystemConfiguration",
                    str(source),
                    "-o",
                    str(binary),
                ],
                check=False,
                capture_output=True,
                timeout=120,
            )
            self.assertEqual(
                compiled.returncode,
                0,
                compiled.stdout.decode() + compiled.stderr.decode(),
            )
            fake = root / ".venv/bin/python"
            fake.parent.mkdir(parents=True)
            payload = (
                json.dumps(dict(kind="view", view="tools", html="x" * 23000)) + "\n"
            )
            logs = root / "logs"
            logs.mkdir(mode=0o700)
            home = root / "home"
            home.mkdir(mode=0o700)
            fake.write_text(
                "#!/usr/bin/python3\n"
                "import os, sys\n"
                "logs = os.path.join(os.path.dirname(os.path.dirname("
                "os.path.dirname(os.path.abspath(__file__)))), 'logs')\n"
                "def sink(name, flags):\n"
                "    fd = os.open(os.path.join(logs, name),"
                " flags | os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)\n"
                "    return os.fdopen(fd, 'w')\n"
                "mode = sys.argv[-1] if len(sys.argv) > 1 else ''\n"
                "if mode == 'view-tools':\n"
                "    sys.stdout.write(" + repr(payload) + ")\n"
                "    sys.stdout.flush()\n"
                "else:\n"
                "    env_val = os.environ.get('GARGOYL_PREVIEW', '')\n"
                "    with sink('child_env.log', os.O_TRUNC) as f:\n"
                "        f.write(env_val)\n"
                "    with sink('child_stdin.log', os.O_APPEND) as f:\n"
                "        for line in sys.stdin:\n"
                "            f.write(line)\n"
                "            f.flush()\n"
                "            if line == 'exit-now\\n':\n"
                "                break\n"
            )
            fake.chmod(0o700)
            from test_fleet_state import NOW, response

            from gargoyl.fleet_state import normalize_inventory
            from gargoyl.native_views import render_view

            fixture_html = root / "fleet.html"
            fixture_html.write_text(
                render_view(
                    "fleet",
                    None,
                    None,
                    inventory=normalize_inventory(response(), NOW),
                    aliases={"provider-real-format-test-only": "Studio One"},
                    now=NOW,
                )
            )

            hits = []

            class Handler(BaseHTTPRequestHandler):
                def do_GET(self):
                    hits.append(self.path)
                    self.send_response(200)
                    self.end_headers()

                def log_message(self, *_args):
                    pass

            server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                environment = dict(
                    os.environ,
                    HOME=str(home),
                    GARGOYL_TEST_OWNER="1",
                    GARGOYL_FIXTURE_PYTHON=str(fake),
                    GARGOYL_TEST_FLEET_HTML=str(fixture_html),
                    GARGOYL_TEST_BLOCKED_RESOURCE=f"http://127.0.0.1:{server.server_port}",
                )
                result = subprocess.run(
                    [str(binary), "--self-test"],
                    check=False,
                    capture_output=True,
                    text=True,
                    timeout=15,
                    env=environment,
                )
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=2)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("fixtures passed", result.stdout)
            self.assertEqual(hits, [], "hostile page leaked blocked subresources")

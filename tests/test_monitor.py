import contextlib
import copy
import errno
import gc
import http.client
import io
import json
import os
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.parse
import uuid
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from gargoyl.cli import main
from gargoyl.monitor import (
    LocalMonitor,
    MonitorViewer,
    run_monitor,
    status,
    traffic_window,
)
from gargoyl.operator_console import OperatorTools

HOST = '00000000-0000-4000-8000-000000000001'
NOW = '2026-10-30T12:00:00Z'
EPOCH = datetime.fromisoformat(NOW.replace('Z', '+00:00')).timestamp()


class MonitorTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.directory = Path(self.temp.name).resolve()
        self.directory.chmod(0o700)
        self.path = self.directory / 'state.json'
        self.write()
        self.monitor = LocalMonitor(str(self.path), os.getuid(), HOST, interval=1, clock=lambda: NOW)

    def tearDown(self):
        self.temp.cleanup()

    def write(self, requests=7, epoch=EPOCH):
        data = dict(schema=1, pid=123, version='fixture', written_at=epoch,
                    started_at=epoch-100, inference_active=False, warm_models=[],
                    stats=dict(requests_served=requests, tokens_generated=42),
                    secret='MUST_NEVER_APPEAR')
        new = self.directory / 'replacement'
        new.write_text(json.dumps(data))
        new.replace(self.path)

    def test_updates_bounded_history_and_current_failure_recovers(self):
        for i in range(70):
            self.write(i)
            self.monitor.tick()
        page = self.monitor.render_page(NOW)
        self.assertIn('70 completed polls', page)
        self.assertNotIn('MUST_NEVER_APPEAR', page)
        self.assertEqual(len(self.monitor._history), 64)
        self.path.unlink()
        failed = self.monitor.tick()
        self.assertIsNone(failed['fields']['requests_total']['value'])
        self.assertEqual(self.monitor.snapshots(now=NOW), [failed])
        self.assertIn('unavailable', self.monitor.render_page(NOW))
        self.path.write_text('{malformed')
        self.assertEqual(self.monitor.tick()['fields']['error_code']['value'], 'invalid_state')
        self.write(99)
        self.assertEqual(self.monitor.tick()['fields']['requests_total']['value'], 99)
        self.assertEqual(self.monitor.tick()['fields']['error_code']['value'], 'none')

    def test_repair_explanations_ignore_telemetry_authorization_claims(self):
        # Daemon 0.10.5 lifecycle fields are unsigned local observations, not
        # v2 target/drain/replay authority. Even apparently healthy/drained
        # source content must not expose a repair action.
        data = json.loads(self.path.read_text())
        data.update(process_identity=dict(pid=123, start_time_micros=1),
                    lifecycle=dict(request_id="fixture", outcome="drained",
                                   remaining=0, coordinator_acknowledged=True),
                    repair_available=True)
        self.path.write_text(json.dumps(data))
        for state in ("fresh", "stale", "missing"):
            with self.subTest(state=state):
                if state == "stale":
                    data["written_at"] = EPOCH - 61
                    data["started_at"] = EPOCH - 100
                    self.path.write_text(json.dumps(data))
                elif state == "missing":
                    self.path.unlink()
                self.monitor.tick()
                page = self.monitor.render_page(NOW)
                for reason in ("Target unverified", "Drain unverified",
                               "Repeat safety unverified", "Repair authorization unavailable",
                               "read-only reconciliation", "Provider restart unavailable"):
                    self.assertIn(reason, page)
                for control in ("<form", "<button", "<input", "onclick=", "repair_available"):
                    self.assertNotIn(control, page)

    def test_source_time_stays_stale_and_future_rejected(self):
        self.write(epoch=EPOCH-61)
        snapshot = self.monitor.tick()
        self.assertEqual(snapshot['fields']['requests_total']['state'], 'stale')
        self.assertNotEqual(snapshot['fields']['requests_total']['timestamp'], NOW)
        self.assertEqual(snapshot['fields']['heartbeat_age_seconds']['state'], 'observed')
        self.write(epoch=EPOCH+1)
        self.assertEqual(self.monitor.tick()['fields']['error_code']['value'], 'invalid_state')

    def test_recent_counter_change_requires_fresh_continuous_evidence(self):
        self.write(requests=7, epoch=EPOCH-10)
        self.monitor.tick()
        self.write(requests=11, epoch=EPOCH)
        self.monitor.tick()
        page = self.monitor.render_page(NOW)
        self.assertIn('Recent counter change: 4 requests · 0 tokens over 10s', page)
        self.assertIn('not confirmed paid work', page)
        self.write(requests=1, epoch=EPOCH)
        self.monitor.tick()
        self.assertIn('Recent counter change: unknown', self.monitor.render_page(NOW))
        self.path.unlink()
        self.monitor.tick()
        self.assertIn('Recent counter change: unknown', self.monitor.render_page(NOW))
        self.assertIn('Recent counter change: unknown', self.monitor.render_page('2026-10-30T12:02:00Z'))

    def test_recent_counter_change_can_show_zero_without_fabricating_traffic(self):
        self.write(requests=7, epoch=EPOCH-10)
        self.monitor.tick()
        self.write(requests=7, epoch=EPOCH)
        self.monitor.tick()
        self.assertIn('Recent counter change: 0 requests · 0 tokens over 10s',
                      self.monitor.render_page(NOW))
        self.assertIn('Recent counter change: unknown',
                      self.monitor.render_page('2026-10-30T12:02:00Z'))

    def test_counter_window_rejects_inconsistent_tokens_and_times(self):
        self.write(requests=7, epoch=EPOCH-10)
        first = self.monitor.tick()
        self.write(requests=11, epoch=EPOCH)
        last = self.monitor.tick()
        self.assertEqual(traffic_window([first, last], NOW), (4, 0, 10))
        for field, changes in (
            ('tokens_total', dict(value=41)),
            ('tokens_total', dict(timestamp='2026-10-30T11:59:59Z')),
            ('requests_total', dict(timestamp=first['fields']['requests_total']['timestamp'])),
        ):
            with self.subTest(field=field, changes=changes):
                altered = copy.deepcopy(last)
                altered['fields'][field].update(changes)
                self.assertIsNone(traffic_window([first, altered], NOW))
        self.assertIsNone(traffic_window([last, first], NOW))

    def test_counter_window_recovers_after_missing_observation(self):
        self.write(requests=7, epoch=EPOCH-20)
        self.monitor.tick()
        self.path.unlink()
        self.monitor.tick()
        self.write(requests=100, epoch=EPOCH-10)
        self.monitor.tick()
        self.assertIn('Recent counter change: unknown', self.monitor.render_page(NOW))
        self.write(requests=103, epoch=EPOCH)
        self.monitor.tick()
        page = self.monitor.render_page(NOW)
        self.assertIn('Recent counter change: 3 requests · 0 tokens over 10s', page)
        self.assertIn('Coordinator error query', page)
        self.assertIn('Provider restart unavailable', page)
        self.assertIn('Repairs disabled', page)

    def test_protections_preserved(self):
        self.directory.chmod(0o755)
        self.assertEqual(self.monitor.tick()['fields']['error_code']['value'], 'permission_denied')
        self.directory.chmod(0o700)
        self.path.unlink()
        self.path.symlink_to(self.directory / 'absent')
        self.assertEqual(self.monitor.tick()['fields']['error_code']['value'], 'unavailable')

    def test_live_http_repeated_updates_stop_restart_and_host_guard(self):
        for _ in range(2):
            stop = threading.Event()
            ready = threading.Event()
            ports = []
            errors = []

            def started(port):
                ports.append(port)
                ready.set()

            def run():
                try:
                    run_monitor(self.monitor, port=0, stop=stop, ready=started)
                except BaseException as error:
                    errors.append(error)

            thread = threading.Thread(target=run)
            thread.start()
            self.assertTrue(ready.wait(5))
            try:
                connection = http.client.HTTPConnection('127.0.0.1', ports[0], timeout=3)
                connection.request('GET', '/', headers={'Host': 'evil.example'})
                response = connection.getresponse()
                self.assertEqual(response.status, 403)
                response.read()
                connection.close()
                with contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(status(ports[0]), 0)
                first = self.monitor._collections
                self.write(100)
                deadline = threading.Event()
                # Real scheduler must acquire again without a browser request.
                for attempt in range(30):
                    if self.monitor._collections > first:
                        break
                    deadline.wait(0.1)
                self.assertGreater(self.monitor._collections, first)
                connection = http.client.HTTPConnection('127.0.0.1', ports[0], timeout=3)
                connection.request('GET', '/')
                response = connection.getresponse()
                body = response.read().decode()
                self.assertEqual(response.status, 200)
                self.assertIn('http-equiv="refresh"', body)
                self.assertIn('100', body)
                self.assertIn('Read-only collection · Memory only', body)
                self.assertEqual(body.count('Repairs disabled'), 1)
                self.assertIn('Provider restart unavailable', body)
                self.assertIn('Repeat safety unverified', body)
                for method, target, expected in (("POST", "/", 501),
                                                 ("POST", "/repair/restart", 501),
                                                 ("GET", "/repair/restart", 404)):
                    connection.close()
                    connection = http.client.HTTPConnection('127.0.0.1', ports[0], timeout=3)
                    connection.request(method, target)
                    rejected = connection.getresponse()
                    self.assertEqual(rejected.status, expected)
                    rejected.read()
                self.assertNotIn('MUST_NEVER_APPEAR', body)
                connection.close()
            finally:
                stop.set()
                thread.join(8)
            self.assertFalse(thread.is_alive())
            self.assertEqual(errors, [])
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(status(ports[0]), 1)

    def test_cli_sigterm_and_sigint_cleanup(self):
        for sig in (signal.SIGTERM, signal.SIGINT):
            process = subprocess.Popen([sys.executable, '-m', 'gargoyl', 'monitor',
                '--input', str(self.path), '--owner-uid', str(os.getuid()),
                '--host', HOST, '--port', '0', '--interval', '1'],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            try:
                line = process.stdout.readline()
                self.assertIn('Gargoyl listening on http://127.0.0.1:', line)
                port = int(line.split('127.0.0.1:')[1].split('/')[0])
                process.send_signal(sig)
                out, err = process.communicate(timeout=8)
                self.assertEqual(process.returncode, 0, err)
                with contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(status(port), 1)
            finally:
                if process.poll() is None:
                    process.kill()
                    process.communicate()

    def test_cli_monitor_defaults_to_read_only_owner_local_state(self):
        state_dir = self.directory / '.darkbloom'
        state_dir.mkdir(mode=0o700)
        source = state_dir / 'daemon-state.json'
        self.write(epoch=datetime.now().timestamp())
        self.path.rename(source)
        identities = []

        def check_monitor(monitor, *, port, stop, ready, tools):
            self.assertEqual(port, 8765)
            self.assertEqual(monitor.source, str(source))
            self.assertEqual(monitor.owner_uid, os.getuid())
            self.assertIsNone(monitor.diagnostics)
            self.assertIsNone(tools)
            snapshot = monitor.tick()
            self.assertEqual(snapshot['fields']['requests_total']['value'], 7)
            identities.append(uuid.UUID(monitor.identity))
            return 0

        with patch('gargoyl.manual_restart.pwd.getpwuid',
                   return_value=SimpleNamespace(pw_dir=str(self.directory))), \
             patch('gargoyl.monitor.run_monitor', side_effect=check_monitor):
            self.assertEqual(main(['monitor']), 0)
            self.assertEqual(main(['monitor']), 0)
        self.assertNotEqual(identities[0], identities[1])

    def test_cli_monitor_rejects_invalid_account_home_before_startup(self):
        loop = self.directory / 'account-home-loop'
        loop.symlink_to(loop)
        relative_home = os.path.relpath(self.directory)
        # A home pointing at a regular file passes strict resolution but cannot
        # hold a source; it must be refused before monitor startup (issue #148).
        file_home = self.directory / 'account-home-file'
        file_home.write_text('not a directory')
        missing_home = self.directory / 'account-home-missing'
        for home in ('', relative_home, str(loop), str(file_home), str(missing_home)):
            with self.subTest(home=home), \
                 patch('gargoyl.manual_restart.pwd.getpwuid',
                       return_value=SimpleNamespace(pw_dir=home)), \
                 patch('gargoyl.monitor.main') as monitor_main, \
                 contextlib.redirect_stderr(io.StringIO()) as err:
                self.assertEqual(main(['monitor']), 2)
                self.assertEqual(err.getvalue(), 'CLI input or configuration unavailable or invalid.\n')
                monitor_main.assert_not_called()

    def test_cli_monitor_reports_missing_operator_account_before_startup(self):
        executable = self.directory / 'provider'
        executable.touch(mode=0o700)
        with patch('gargoyl.collector_local_diagnostics.MacOSProcessVerifier'), \
             patch('gargoyl.darkbloom_cli.pwd.getpwuid', side_effect=KeyError) as lookup, \
             patch('gargoyl.monitor.run_monitor') as start, \
             contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(main(['monitor', '--input', str(self.path),
                                   '--provider-executable', str(executable),
                                   '--operator-tools', '--enable-restart']), 2)
        self.assertEqual(err.getvalue(), 'CLI input or configuration unavailable or invalid.\n')
        lookup.assert_called_once_with(os.getuid())
        start.assert_not_called()

    def test_cli_monitor_rejects_operator_account_home_that_is_not_a_directory(self):
        executable = self.directory / 'provider'
        executable.touch(mode=0o700)
        not_directory = self.directory / 'home-file'
        not_directory.touch()
        for home in (str(not_directory), str(self.directory / 'absent'), '.'):
            with self.subTest(home=home), \
                 patch('gargoyl.collector_local_diagnostics.MacOSProcessVerifier'), \
                 patch('gargoyl.darkbloom_cli.pwd.getpwuid',
                       return_value=SimpleNamespace(pw_dir=home, pw_name='owner')) as lookup, \
                 patch('gargoyl.operator_console.inspect_executable') as inspect, \
                 patch('gargoyl.monitor.run_monitor') as start, \
                 contextlib.redirect_stderr(io.StringIO()) as err:
                self.assertEqual(main(['monitor', '--input', str(self.path),
                                       '--provider-executable', str(executable),
                                       '--operator-tools']), 2)
                self.assertEqual(err.getvalue(), 'CLI input or configuration unavailable or invalid.\n')
                lookup.assert_called_once_with(os.getuid())
                inspect.assert_not_called()
                start.assert_not_called()

    def test_cli_monitor_rejects_missing_account_record_before_startup(self):
        with patch('gargoyl.manual_restart.pwd.getpwuid', side_effect=KeyError), \
             patch('gargoyl.monitor.main') as monitor_main, \
             contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(main(['monitor']), 2)
            self.assertEqual(err.getvalue(), 'CLI input or configuration unavailable or invalid.\n')
            monitor_main.assert_not_called()

    def test_runtime_failure_closes_listener_and_staleness_ages_without_poll(self):
        self.monitor.tick()
        page = self.monitor.render_page('2026-10-30T12:02:00Z')
        self.assertIn('collector_heartbeat_not_current', page)
        self.assertIn('stale', page)
        stop = threading.Event()
        ports = []
        original = self.monitor.tick
        calls = 0

        def fail_second(**kwargs):
            nonlocal calls
            calls += 1
            if calls == 2:
                raise OSError('PRIVATE_FAILURE_MUST_NOT_APPEAR')
            return original(**kwargs)

        self.monitor.tick = fail_second
        with self.assertRaises(OSError):
            run_monitor(self.monitor, port=0, stop=stop, ready=ports.append)
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(status(ports[0]), 1)

    def test_cli_poll_failure_after_private_restart_submission(self):
        restart = Mock()
        poll = Mock(side_effect=[None, OSError(errno.EADDRINUSE, 'fixture poll failure')])
        submissions = []

        def build_tools(args, monitor):
            return OperatorTools(monitor, executable=None, executable_info={},
                                 environment={}, restart=restart)

        def run_with_submission(monitor, *, port, stop, ready, tools):
            def submit_restart(bound_port):
                ready(bound_port)
                authority = f'127.0.0.1:{bound_port}'
                form = urllib.parse.urlencode(dict(nonce=tools.issue('restart'),
                                                   target='fixture-target', confirm=HOST[:8]))
                connection = http.client.HTTPConnection(authority, timeout=5)
                with contextlib.closing(connection):
                    connection.request('POST', tools.base + '/restart', body=form, headers={
                        'Content-Type': 'application/x-www-form-urlencoded', 'Origin': f'http://{authority}',
                    })
                    response = connection.getresponse()
                    response.read()
                    submissions.append(response.status)
                monitor.request_poll()

            with patch.object(monitor, 'tick', poll):
                return run_monitor(monitor, port=port, stop=stop, ready=submit_restart, tools=tools)

        with patch('gargoyl.monitor.build_operator_tools', side_effect=build_tools), \
             patch('gargoyl.monitor.run_monitor', side_effect=run_with_submission), \
             contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()) as err:
            code = main(['monitor', '--input', str(self.path), '--owner-uid', str(os.getuid()),
                         '--host', HOST, '--port', '0', '--operator-tools', '--enable-restart'])
        self.assertEqual(code, 1)
        self.assertEqual(submissions, [303])
        restart.start.assert_called_once()
        self.assertEqual(restart.start.call_args.kwargs['confirmed_token'], 'fixture-target')
        self.assertEqual(poll.call_count, 2)
        self.assertEqual(err.getvalue(), 'Local monitoring failed.\n')

    def test_invalid_source_configuration_exits_two_before_read_or_bind(self):
        # Finalize unrelated earlier tests before capturing exact CLI stderr.
        gc.collect()
        invalid = [('/source.json', str(2**32-1)), ('/source.json', str(2**32)),
                   ('/source.json', '-1'), ('relative.json', '501'),
                   ('/private//source.json', '501'), ('/private/./source.json', '501'),
                   ('/private/../source.json', '501'), ('/', '501'),
                   ('/private/source.json/', '501'), ('/' + 'x' * 4096, '501'),
                   ('/private/\0source.json', '501'), ('/private/\ud800source.json', '501')]
        for source, uid in invalid:
            with self.subTest(source=repr(source), uid=uid):
                output, error = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(output), contextlib.redirect_stderr(error), \
                     patch('gargoyl.monitor.read_daemon_state') as read, \
                     patch('gargoyl.monitor.MonitorViewer') as viewer:
                    code = main(['monitor', '--input', source, '--owner-uid', uid,
                                 '--host', HOST])
                self.assertEqual(code, 2)
                self.assertEqual(output.getvalue(), '')
                self.assertEqual(error.getvalue(), 'CLI input or configuration unavailable or invalid.\n')
                read.assert_not_called()
                viewer.assert_not_called()

    def test_largest_valid_uid_is_configuration_without_access(self):
        with patch('gargoyl.monitor.read_daemon_state') as read:
            monitor = LocalMonitor('/private/source.json', 2**32-2, HOST)
        self.assertEqual(monitor.owner_uid, 2**32-2)
        read.assert_not_called()

    def exchange(self, viewer, *, host=None, origin=None, path='/'):
        viewer.timeout = 3
        worker = threading.Thread(target=viewer.handle_request)
        worker.start()
        payload = bytearray()
        try:
            with socket.create_connection(('127.0.0.1', viewer.server_port), timeout=3) as client:
                authority = host or f'127.0.0.1:{viewer.server_port}'
                request = f'GET {path} HTTP/1.1\r\nHost: {authority}\r\n'
                if origin is not None:
                    request += f'Origin: {origin}\r\n'
                client.sendall((request + '\r\n').encode('ascii'))
                # Read through the server FIN before closing the client, leaving
                # the server endpoint in TIME_WAIT rather than relying on a race.
                while block := client.recv(65536):
                    payload.extend(block)
                    self.assertLess(len(payload), 1048576)
        finally:
            worker.join(6)
        self.assertFalse(worker.is_alive())
        return bytes(payload)

    def test_normalized_export_uses_memory_preserves_freshness_and_http_guards(self):
        for count in range(70):
            self.write(requests=count)
            self.monitor.tick()
        with patch.object(self.monitor, 'tick', side_effect=AssertionError('must not collect')):
            data = json.loads(self.monitor.export_report('2026-10-30T12:02:00Z'))
        self.assertEqual(len(data['snapshots']), 64)
        self.assertEqual(data['dashboard']['hosts'][0]['latest']['requests_total'][0]['state'], 'stale')
        self.assertFalse(data['automatic_repair_enabled'])
        self.assertNotIn('MUST_NEVER_APPEAR', json.dumps(data))
        with MonitorViewer(self.monitor, [HOST], clock=lambda: NOW) as viewer:
            response = self.exchange(viewer, path='/report.json')
            head, body = response.split(b'\r\n\r\n', 1)
            self.assertIn(b'200 OK', head)
            self.assertIn(b'application/json', head)
            self.assertEqual(len(json.loads(body)['snapshots']), 64)
            self.assertNotIn(b'http-equiv', body)
            self.assertTrue(self.exchange(viewer, path='/report.json', host='evil.invalid').startswith(b'HTTP/1.0 403'))
            self.assertTrue(self.exchange(viewer, path='/report.json', origin='https://evil.invalid').startswith(b'HTTP/1.0 403'))

    def test_immediate_same_port_restart_after_real_http_exchange(self):
        self.monitor.tick()
        with MonitorViewer(self.monitor, [HOST], clock=lambda: NOW) as first:
            port = first.server_port
            self.assertTrue(self.exchange(first).startswith(b'HTTP/1.0 200'))
        # No sleep, alternate port, or system TCP tuning: restart the same
        # listener immediately after an actual server-closed HTTP connection.
        with MonitorViewer(self.monitor, [HOST], clock=lambda: NOW, port=port) as restarted:
            self.assertTrue(self.exchange(restarted).startswith(b'HTTP/1.0 200'))

    def test_active_listener_cannot_be_displaced_and_guards_remain(self):
        self.monitor.tick()
        with MonitorViewer(self.monitor, [HOST], clock=lambda: NOW) as viewer:
            with self.assertRaises(OSError) as refused:
                MonitorViewer(self.monitor, [HOST], clock=lambda: NOW, port=viewer.server_port)
            self.assertEqual(refused.exception.errno, errno.EADDRINUSE)
            self.assertTrue(self.exchange(viewer, host='evil.invalid').startswith(b'HTTP/1.0 403'))
            self.assertTrue(self.exchange(viewer, origin='https://evil.invalid').startswith(b'HTTP/1.0 403'))
            self.assertTrue(self.exchange(viewer).startswith(b'HTTP/1.0 200'))
            self.assertEqual(viewer.server_address[0], '127.0.0.1')
            self.assertEqual(viewer.socket.getsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT), 0)

    def test_cli_bind_failure_reports_monitor_failure_with_incumbent_still_reachable(self):
        self.monitor.tick()
        with MonitorViewer(self.monitor, [HOST], clock=lambda: NOW) as viewer:
            with contextlib.redirect_stderr(io.StringIO()) as err:
                code = main(['monitor', '--input', str(self.path), '--owner-uid', str(os.getuid()),
                             '--host', HOST, '--port', str(viewer.server_port)])
            self.assertEqual(code, 1)
            self.assertEqual(err.getvalue(), 'Local monitoring failed: the port is already in use.\n')
            self.assertTrue(self.exchange(viewer).startswith(b'HTTP/1.0 200'))

    def test_cli_bind_failure_other_than_occupied_port_keeps_the_general_message(self):
        denied = PermissionError(errno.EACCES, 'fixture bind failure')
        with patch.object(MonitorViewer, 'server_bind', side_effect=denied), \
             contextlib.redirect_stderr(io.StringIO()) as err:
            code = main(['monitor', '--input', str(self.path), '--owner-uid', str(os.getuid()),
                         '--host', HOST, '--port', '0'])
        self.assertEqual(code, 1)
        self.assertEqual(err.getvalue(), 'Local monitoring failed.\n')

    def test_configuration_and_restart_clear_memory(self):
        self.monitor.tick()
        restarted = LocalMonitor(str(self.path), os.getuid(), HOST)
        self.assertEqual(restarted.snapshots(now=NOW), [])
        for interval in (0, 61, float('nan'), True):
            with self.assertRaises(ValueError):
                LocalMonitor(str(self.path), os.getuid(), HOST, interval=interval)

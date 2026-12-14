import contextlib
import io
import json
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

from main import Honeypot
from web_dashboard import dashboard
from analyze_logs import analyze_logs


class LogContractTests(unittest.TestCase):
    def test_concurrent_writes_retain_every_record_and_render(self):
        with tempfile.TemporaryDirectory() as folder:
            listener = Honeypot(log_dir=folder)
            with ThreadPoolExecutor(max_workers=8) as pool:
                list(pool.map(lambda n: listener.log_activity(2121, '192.0.2.1', str(n).encode()), range(60)))
            rows = json.loads(listener.log_file.read_text())
            self.assertEqual(len(rows), 60)
            self.assertEqual({r['data'] for r in rows}, {str(n) for n in range(60)})
            with patch.object(dashboard, 'LOG_FOLDER', folder):
                client = dashboard.app.test_client()
                response = client.get('/ipinfo/192.0.2.1')
                self.assertEqual(response.status_code, 200)
                self.assertEqual(response.json['total_hits'], 60)
                self.assertEqual(client.get('/data').json['summary']['total'], 60)
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                analyze_logs(listener.log_file)
            self.assertIn('Total Attempts: 60', output.getvalue())

    def test_historical_timestamp_and_empty_dashboard(self):
        row = dict(remote_ip='192.0.2.1', timestamp='2025-01-01 12:00:00', port=8080, data='GET /')
        self.assertEqual(dashboard.compute_ip_details('192.0.2.1', [row])['first_seen'], row['timestamp'])
        with tempfile.TemporaryDirectory() as folder, patch.object(dashboard, 'LOG_FOLDER', folder):
            client = dashboard.app.test_client()
            self.assertEqual(client.get('/data').json['summary']['total'], 0)
            self.assertIn('/static/dashboard.js', client.get('/').get_data(as_text=True))
            script = client.get('/static/dashboard.js')
            self.assertEqual(script.status_code, 200)
            self.assertIn('cell.textContent', script.get_data(as_text=True))

    def test_default_banner_matches_listener_port(self):
        from unittest.mock import Mock
        with tempfile.TemporaryDirectory() as folder:
            listener = Honeypot(log_dir=folder)
            self.assertEqual(listener.bind_ip, '127.0.0.1')
            connection = Mock()
            connection.recv.return_value = b''
            listener.handle_connection(connection, '192.0.2.1', 2121)
            self.assertTrue(connection.send.call_args.args[0].startswith(b'220'))
            connection.close.assert_called_once()

    def test_offline_analysis_accepts_one_legacy_record(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'legacy.json'
            path.write_text(json.dumps(dict(remote_ip='192.0.2.1', timestamp='2025-01-01T12:00:00', port=2121, data='USER demo')))
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                analyze_logs(path)
            self.assertIn('Total Attempts: 1', output.getvalue())

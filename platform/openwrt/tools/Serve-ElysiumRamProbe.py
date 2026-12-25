"""Expose only the fixed, redacted result of an isolated RAM handoff probe."""
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import re

ROOT = Path('/tmp/elysium-ram-layout')


def main():
    session = json.loads((ROOT / 'session.json').read_text())
    probe_id = session.get('probeId', '')
    if session.get('mode') != 'probe' or not re.fullmatch('[a-f0-9]{32}', probe_id):
        raise ValueError('isolated probe session identifier required')
    result = json.loads((ROOT / 'result.json').read_text())
    permitted = ('status', 'root', 'blockMounts', 'privateRuntimeVerified',
                 'rootFilesystemTypes', 'diskMounts', 'serial', 'driver',
                 'capacityBytes', 'exclusiveBlockClaim', 'diskWrites',
                 'migrationPerformed', 'physicalWrites')
    encoded = json.dumps({key: result[key] for key in permitted if key in result}).encode()
    endpoint = f'/probe/{probe_id}/result'

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path != endpoint:
                self.send_response(404)
                self.send_header('Content-Length', '0')
                self.end_headers()
                return
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(encoded)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(encoded)

        def log_message(self, *_args):
            pass

    HTTPServer(('10.0.11.11', 8766), Handler).serve_forever()


if __name__ == '__main__':
    main()

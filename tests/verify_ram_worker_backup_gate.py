"""Small protocol tests: no VM, disk images, devices or real sockets are used."""
import hashlib
import hmac
import importlib.util
import json
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch, Mock

PROJECT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('ram_worker', PROJECT / 'platform/openwrt/tools/Run-ElysiumRamLayoutWorker.py')
worker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(worker)
DER = b'fixture-certificate-DER'
TOKEN = '12' * 32
NONCE = 'a' * 32


class Stream:
    def __init__(self, response=b''):
        self.response = response
        self.sent = []
    def __enter__(self): return self
    def __exit__(self, *args): return False
    def settimeout(self, value): pass
    def getpeercert(self, binary_form): return DER
    def sendall(self, value): self.sent.append(value)
    def recv(self, length):
        value, self.response = self.response[:length], self.response[length:]
        return value


class BackupGate(unittest.TestCase):
    def exercise(self, mutation=None, bad_pin=False, bad_host=False):
        with tempfile.TemporaryDirectory(prefix='elysium-backup-gate-') as temporary:
            root = Path(temporary)
            backup = root / 'backup'; backup.mkdir(mode=0o700)
            regions = []
            for filename, content in [('occupied-prefix.bin', b'abc'), ('physical-tail.bin', b'tail')]:
                path = backup / filename; path.write_bytes(content); path.chmod(0o600)
                regions.append({'file': filename, 'offset': 0, 'bytes': len(content), 'sha256': hashlib.sha256(content).hexdigest()})
            manifest = {'schemaVersion': 1, 'regions': regions}
            text = json.dumps(manifest, indent=2) + '\n'
            (backup / 'backup.json').write_text(text); (backup / 'backup.json').chmod(0o600)
            receipt = {'schemaVersion': 1, 'status': 'OFFDISK_BACKUP_VERIFIED',
                       'sessionId': 'b' * 32, 'nonce': NONCE,
                       'manifestSha256': hashlib.sha256(text.encode()).hexdigest(),
                       'regions': [{key: item[key] for key in ('file', 'bytes', 'sha256')} for item in regions],
                       'persisted': True, 'filesFsynced': True}
            if mutation: mutation(receipt)
            receipt['mac'] = hmac.new(bytes.fromhex(TOKEN), worker.canonical(receipt), hashlib.sha256).hexdigest()
            if mutation and mutation.__name__ == 'bad_mac': receipt['mac'] = '0' * 64
            encoded = worker.canonical(receipt)
            tls = Stream(struct.pack('<I', len(encoded)) + encoded)
            context = Mock(); context.wrap_socket.return_value = tls
            settings = {'host': '127.0.0.1' if bad_host else '10.0.11.1', 'port': 8765,
                        'token': TOKEN, 'sessionId': 'b' * 32,
                        'certificateSha256': '0' * 64 if bad_pin else hashlib.sha256(DER).hexdigest()}
            core = Mock()
            core.file_hash.side_effect = lambda path: hashlib.sha256(path.read_bytes()).hexdigest()
            with patch.object(worker, 'ROOT', root), patch.object(worker.ssl, 'SSLContext', return_value=context), \
                 patch.object(worker.socket, 'create_connection', return_value=Stream()) as connect, \
                 patch.object(worker.secrets, 'token_hex', return_value=NONCE):
                if bad_pin or bad_host or mutation:
                    with self.assertRaises(ValueError): worker.send_backup(backup, manifest, settings, core)
                    core.persist.assert_not_called()
                else:
                    result = worker.send_backup(backup, manifest, settings, core)
                    self.assertEqual(result, receipt)
                    self.assertEqual(context.minimum_version, worker.ssl.TLSVersion.TLSv1_3)
                    self.assertEqual(context.maximum_version, worker.ssl.TLSVersion.TLSv1_3)
                    self.assertEqual(tls.sent[0][:8], b'ELYRAM1\0')
                    self.assertEqual(b''.join(tls.sent[1:]), b'abctail')
                    core.persist.assert_called_once()
                if bad_pin: self.assertEqual(tls.sent, [])
                if bad_host: connect.assert_not_called()

    def test_exact_durable_receipt(self): self.exercise()
    def test_pin_refuses_before_any_backup_byte(self): self.exercise(bad_pin=True)
    def test_other_host_refuses_before_connect(self): self.exercise(bad_host=True)
    def test_bad_mac(self):
        def bad_mac(receipt): pass
        self.exercise(bad_mac)
    def test_wrong_nonce(self): self.exercise(lambda receipt: receipt.update(nonce='c' * 32))
    def test_missing_fsync(self): self.exercise(lambda receipt: receipt.update(filesFsynced=False))
    def test_wrong_region_digest(self): self.exercise(lambda receipt: receipt['regions'][0].update(sha256='0' * 64))
    def test_non_ram_host_refuses_before_device_open(self):
        with patch.object(worker, 'ram_context', side_effect=ValueError('RAM root required')), \
             patch.object(worker, 'open_virtual_disk') as opened:
            with self.assertRaises(ValueError):
                worker.run({'schemaVersion': 1, 'physicalWrites': False, 'mode': 'probe', 'action': 'probe', 'lanInterface': 'br-lan'})
            opened.assert_not_called()


if __name__ == '__main__':
    unittest.main()

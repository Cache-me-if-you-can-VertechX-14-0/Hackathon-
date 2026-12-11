import csv
import io
import tempfile
import unittest
import zipfile
from pathlib import Path
from ghostpaper import core


class AdversaryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.store = core.Store(Path(cls.tmp.name) / 'central')
        cls.store.initialize(1, 1, 0, 3600)
        with (cls.store.path / 'DEMO_CREDENTIALS.csv').open() as handle:
            cls.creds = {row['username']: row['password'] for row in csv.DictReader(handle)}
        for i in range(1, 6):
            cls.store.review(f'trustee{i}', True)
        cls.store.build()
        for scope in (0, 1, 2):
            for i in range(1, 4):
                user, vault = cls.store.login(f'trustee{i}', cls.creds[f'trustee{i}'])
                cls.store.approve(user['name'], vault, scope)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_01_broadcast_dispatch_is_one_event(self):
        result = self.store.dispatch_all()
        self.assertEqual(result['centres'], 1)
        with zipfile.ZipFile(io.BytesIO(self.store.dispatch_bundle_zip())) as archive:
            names = set(archive.namelist())
            self.assertIn('centre001/transfer.json', names)
            self.assertIn('centre001/code.txt', names)
        # A second broadcast would silently replace one-time keys, so it is refused.
        with self.assertRaises(ValueError):
            self.store.dispatch_all()
        self.assertEqual(self.store.transfers()[0]['status'], 'issued')

    def test_02_attacker_a_is_blocked_by_real_checks(self):
        from ghostpaper.web import create_app
        self.store.release(0)
        client = create_app(self.store).test_client()
        login = client.post('/api/login', json={'username': 'admin', 'password': self.creds['admin']})
        response = client.post('/api/action', json={'op': 'redteam_probe'},
                               headers={'X-CSRF-Token': login.json['csrf']})
        self.assertEqual(response.status_code, 200)
        result = response.json
        self.assertGreaterEqual(len(result['checks']), 5)
        self.assertEqual(result['allowed'], 0)
        attacks = ' '.join(check['attack'] for check in result['checks'])
        self.assertIn('signature', attacks)
        self.assertIn('bundle', attacks)
        self.assertLessEqual(result['blocked'], len(result['checks']))

    def test_03_insider_breach_rotates_to_backup(self):
        # Rotating before the leak is analysed is refused, not silently applied.
        with self.assertRaises(ValueError):
            self.store.rotate_after_compromise('admin')
        result = self.store.rotate_after_compromise('admin', simulated=True, note='test scenario')
        incident = result['incident']
        self.assertEqual(incident['type'], 'MAIN_PAPER_COMPROMISE')
        self.assertEqual(incident['replacement'], 'E–G')
        self.assertEqual(self.store.get('active_scope:1'), 1)
        self.assertIsNone(self.store.get('release:0'))
        with self.assertRaises(ValueError):
            self.store.release(0)
        centre, vault = self.store.login('centre001', self.creds['centre001'])
        with self.assertRaises(PermissionError):
            self.store.unlock(1, vault, 'x' * 184)
        packet = self.store.release(1)
        self.assertEqual(len(packet), 184)
        unlocked = self.store.unlock(1, vault, packet, 1)
        self.assertEqual(set(unlocked['papers']), {'C001-E', 'C001-F', 'C001-G'})
        candidate, candidate_vault = self.store.login('c001s001', self.creds['c001s001'])
        view = self.store.candidate_view(candidate, candidate_vault)
        self.assertIn(view['paper'], ('C001-E', 'C001-F', 'C001-G'))
        self.assertEqual(len(view['questions']), 90)
        # One-way: repeating the rotation is refused.
        with self.assertRaises(ValueError):
            self.store.rotate_after_compromise('admin', simulated=True)
        # And the signed incident is preserved for the audit trail.
        self.assertTrue(self.store.get('compromise')['signature'])
        # Staff screens receive the rotation state and the active backup scope.
        from ghostpaper.web import create_app
        client = create_app(self.store).test_client()
        client.post('/api/login', json={'username': 'centre001', 'password': self.creds['centre001']})
        status = client.get('/api/status')
        self.assertEqual(status.status_code, 200)
        self.assertEqual(status.json['active_scope'], 1)
        self.assertEqual(status.json['compromise']['replacement'], 'E–G')


if __name__ == '__main__':
    unittest.main()

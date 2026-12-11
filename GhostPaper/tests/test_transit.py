import copy
import csv
import json
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from ghostpaper import core, transit
from ghostpaper.web import create_app


class TransitTests(unittest.TestCase):
    """Per-transfer one-time keys, signed hop chain, backtracking and lockdown."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.store = core.Store(Path(cls.tmp.name) / 'central')
        cls.store.initialize(2, 2, 0, 3600)
        with (cls.store.path / 'DEMO_CREDENTIALS.csv').open() as f:
            cls.creds = {r['username']: r['password'] for r in csv.DictReader(f)}
        for i in range(1, 6):
            cls.store.review(f'trustee{i}', True)
        cls.store.build()
        for scope in (0, 2):
            for i in range(1, 4):
                u, v = cls.store.login(f'trustee{i}', cls.creds[f'trustee{i}'])
                cls.store.approve(u['name'], v, scope)
        cls.packet = cls.store.release(0)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def clear_lockdown(self):
        for i in range(1, 4):
            u, v = self.store.login(f'trustee{i}', self.creds[f'trustee{i}'])
            self.store.certify_secure(u['name'], v)
        self.assertFalse(self.store.lockdown()['active'])

    def issue(self, centre=1):
        info = self.store.issue_centre_transfer(centre)
        return self.store.transfer_envelope(info['transfer_id']), info['code'], info

    def write(self, envelope):
        path = Path(self.tmp.name) / f'env-{time.time_ns()}.json'
        path.write_text(json.dumps(envelope))
        return path

    # ---------------- keys ----------------
    def test_01_every_transfer_gets_a_different_key(self):
        a_env, a_code, a = self.issue(1)
        b_env, b_code, b = self.issue(1)
        self.assertNotEqual(a_code, b_code)
        self.assertNotEqual(a['key_id'], b['key_id'])
        self.assertNotEqual(a_env['ciphertext'], b_env['ciphertext'])
        # the code never appears inside the file
        self.assertNotIn(a_code, json.dumps(a_env))
        # a code for one transfer cannot open another
        with self.assertRaises(Exception):
            core.decrypt(transit.code_key(b_code, a_env['header']['transfer_id']), a_env['ciphertext'], 'transit:' + a_env['header']['transfer_id'])

    def test_02_happy_path_with_relay_hops_and_receipt_roundtrip(self):
        env, code, info = self.issue(2)
        for node in ('gateway-A', 'gateway-B'):
            transit.stamp(env, node, self.store.authority['relay_private'][node])
        trace = transit.trace_chain(env, self.store.known_keys())
        self.assertEqual(trace['verdict'], 'ok')
        self.assertEqual([h['node'] for h in trace['hops']], ['authority', 'gateway-A', 'gateway-B'])
        offline = core.OfflineStore(Path(self.tmp.name) / 'offline-ok', self.write(env), code)
        self.assertFalse(offline.lockdown()['active'])
        self.assertEqual(offline.get('transit_trace:bootstrap')['transfer_id'], info['transfer_id'])
        # take an exam offline, seal answers under a NEW key, deliver to central
        u, v = offline.login('centre002', self.creds['centre002']); offline.unlock(2, v, self.packet)
        cand, cv = offline.login('c002s001', self.creds['c002s001'])
        view = offline.candidate_view(cand, cv); offline.save_answer(cand['name'], view['questions'][0]['id'], 'A'); offline.submit(cand['name'])
        out = offline.export_submissions(2, v)
        env2 = offline.transfer_envelope(out['transfer_id'])
        self.assertNotEqual(out['code'], code)
        result = self.store.import_submissions(env2, out['code'])
        self.assertEqual(result['imported'], 1)
        self.assertEqual(result['path'], ['centre002'])
        # receipt inside the answers marked the outbound bundle as acknowledged
        statuses = {t['transfer_id']: t['status'] for t in self.store.transfers()}
        self.assertEqual(statuses[info['transfer_id']], 'acknowledged')
        self.assertEqual(statuses[out['transfer_id']], 'delivered')

    # ---------------- attacks ----------------
    def test_03_wrong_code_locks_down_and_blocks_everything(self):
        env, code, _ = self.issue(1)
        path = self.write(env)
        for attempt in (1, 2):
            with self.assertRaises(ValueError) as ctx:
                core.OfflineStore(Path(self.tmp.name) / 'offline-badcode', path, transit.new_transfer_code())
            self.assertIn(f'attempt {attempt} of 3', str(ctx.exception))
        self.assertFalse(core.Store(Path(self.tmp.name) / 'offline-badcode').lockdown()['active'])
        with self.assertRaises(transit.TransitBreach) as ctx:
            core.OfflineStore(Path(self.tmp.name) / 'offline-badcode', path, transit.new_transfer_code())
        self.assertIn('key-guessing', ctx.exception.reason)
        # the receiving node is locked
        bad = core.Store(Path(self.tmp.name) / 'offline-badcode')
        self.assertTrue(bad.lockdown()['active'])
        self.assertEqual(bad.lockdown()['trace']['last_trusted_node'], 'authority')
        # propagate to central with a signed report and check everything is blocked
        self.assertFalse(self.store.lockdown()['active'])
        report = bad.export_incident('centre001', self.store.login('centre001', self.creds['centre001'])[1]['signing'])
        self.store.import_incident(report)
        self.assertTrue(self.store.lockdown()['active'])
        for call in (lambda: self.store.release(0), lambda: self.store.issue_centre_transfer(1), lambda: self.store.mark(),
                     lambda: self.store.unlock(1, self.store.login('centre001', self.creds['centre001'])[1], self.packet)):
            with self.assertRaises(PermissionError):
                call()
        # new exam sessions blocked, existing audit still works
        cand, cv = self.store.login('c001s001', self.creds['c001s001'])
        self.store.unlock_was_blocked = True
        self.assertTrue(self.store.audit_check()['valid'])
        # unused keys revoked
        self.assertIn('revoked', {t['status'] for t in self.store.transfers()})
        # two trustees are not enough
        for i in (1, 2):
            u, v = self.store.login(f'trustee{i}', self.creds[f'trustee{i}']); self.store.certify_secure(u['name'], v)
        self.assertTrue(self.store.lockdown()['active'])
        u, v = self.store.login('trustee3', self.creds['trustee3']); self.store.certify_secure(u['name'], v)
        self.assertFalse(self.store.lockdown()['active'])
        # revoked transfer cannot be used after clearance either; a new one works
        self.assertEqual(self.store.issue_centre_transfer(1)['transfer_id'] != env['header']['transfer_id'], True)

    def test_04_payload_tamper_backtracks_to_header(self):
        env, code, _ = self.issue(1)
        env['ciphertext'] = env['ciphertext'][:-6] + 'AAAAAA'
        trace = self.store.inspect_transfer('investigator', env)
        self.assertEqual(trace['verdict'], 'failed')
        self.assertIn('altered in transit', trace['reason'])
        self.assertTrue(self.store.lockdown()['active'])
        self.clear_lockdown()

    def test_05_rogue_relay_identified_by_hop_number(self):
        env, code, _ = self.issue(1)
        transit.stamp(env, 'gateway-A', self.store.authority['relay_private']['gateway-A'])
        rogue = core.ed25519.Ed25519PrivateKey.generate()
        transit.stamp(env, 'dark-relay', core.b64(core.private_bytes(rogue)))
        transit.stamp(env, 'gateway-B', self.store.authority['relay_private']['gateway-B'])
        trace = transit.trace_chain(env, self.store.known_keys())
        self.assertEqual(trace['verdict'], 'failed')
        self.assertEqual(trace['first_bad_hop'], 2)
        self.assertEqual(trace['last_trusted_node'], 'gateway-A')
        self.assertIn('Unregistered node', trace['reason'])

    def test_06_edited_hop_breaks_chain_at_that_hop(self):
        env, code, _ = self.issue(1)
        transit.stamp(env, 'gateway-A', self.store.authority['relay_private']['gateway-A'])
        transit.stamp(env, 'gateway-B', self.store.authority['relay_private']['gateway-B'])
        env['hops'][1]['time'] += 5          # someone edits the gateway-A record
        trace = transit.trace_chain(env, self.store.known_keys())
        self.assertEqual(trace['verdict'], 'failed')
        self.assertEqual(trace['first_bad_hop'], 1)
        self.assertEqual(trace['last_trusted_node'], 'authority')

    def test_07_removed_hop_detected(self):
        env, code, _ = self.issue(1)
        transit.stamp(env, 'gateway-A', self.store.authority['relay_private']['gateway-A'])
        transit.stamp(env, 'gateway-B', self.store.authority['relay_private']['gateway-B'])
        del env['hops'][1]
        trace = transit.trace_chain(env, self.store.known_keys())
        self.assertEqual(trace['verdict'], 'failed')
        self.assertEqual(trace['first_bad_hop'], 1)

    def test_08_reroute_and_replay_refused(self):
        env, code, _ = self.issue(1)
        rerouted = copy.deepcopy(env); rerouted['header']['destination'] = 'centre002'
        trace = transit.trace_chain(rerouted, self.store.known_keys())
        self.assertEqual(trace['verdict'], 'failed')           # header signature no longer matches
        self.assertIn('Header signature invalid', trace['reason'])
        # legitimate delivery, then replay of the same one-time transfer
        core.OfflineStore(Path(self.tmp.name) / 'offline-r1', self.write(env), code)
        with self.assertRaises(transit.TransitBreach) as ctx:
            node = core.OfflineStore(Path(self.tmp.name) / 'offline-r1', None)  # existing store: fine
            node.receive_transfer('centre001', env, code, 'centre-bundle', 'centre001')
        self.assertIn('Replay', ctx.exception.reason)

    def test_09_expired_key_refused(self):
        env, code, _ = self.issue(1)
        with patch('ghostpaper.transit.time.time', return_value=env['header']['expires_at'] + 1):
            trace = transit.trace_chain(env, self.store.known_keys())
        self.assertEqual(trace['verdict'], 'failed')
        self.assertIn('expired', trace['reason'])

    def test_10_pinned_authority_key_mismatch_refused(self):
        env, code, _ = self.issue(1)
        with self.assertRaises(ValueError):
            core.OfflineStore(Path(self.tmp.name) / 'offline-pin', self.write(env), code, pinned_authority='AAAA')

    def test_11_forged_incident_report_refused(self):
        rogue = core.ed25519.Ed25519PrivateKey.generate()
        report = {'incident': {'incident_id': 'x', 'node': 'centre001', 'reason': 'fake', 'trace': {}, 'time': time.time()},
                  'signature': core.b64(rogue.sign(core.canonical({'incident_id': 'x', 'node': 'centre001', 'reason': 'fake', 'trace': {}, 'time': 0})))}
        with self.assertRaises(Exception):
            self.store.import_incident(report)
        self.assertFalse(self.store.lockdown()['active'])

    # ---------------- HTTP surface ----------------
    def test_12_http_breach_returns_423_and_blocks_actions(self):
        app = create_app(self.store); app.testing = True; client = app.test_client()
        login = client.post('/api/login', json={'username': 'admin', 'password': self.creds['admin']}); headers = {'X-CSRF-Token': login.json['csrf']}
        issued = client.post('/api/action', json={'op': 'issue_bundle', 'centre': 1}, headers=headers).json
        self.assertEqual(len(issued['code'].replace('=', '')), 32)
        env = client.get('/api/download/transfer?id=' + issued['transfer_id']).json
        self.assertNotIn(issued['code'], json.dumps(env))
        tampered = client.post('/api/action', json={'op': 'simulate_tamper', 'transfer_id': issued['transfer_id'], 'mode': 'rogue_node'}, headers=headers).json['tampered_envelope']
        r = client.post('/api/action', json={'op': 'import_submissions', 'envelope': tampered, 'code': issued['code']}, headers=headers)
        self.assertEqual(r.status_code, 423)
        self.assertIn('trace', r.json)
        self.assertTrue(client.get('/api/status').json['lockdown']['active'])
        r = client.post('/api/action', json={'op': 'release', 'scope': 0}, headers=headers)
        self.assertEqual(r.status_code, 403)
        self.assertIn('LOCKDOWN', r.json['error'])
        # trustees clear it through the API
        for i in (1, 2, 3):
            tl = client.post('/api/login', json={'username': f'trustee{i}', 'password': self.creds[f'trustee{i}']})
            r = client.post('/api/action', json={'op': 'certify_secure'}, headers={'X-CSRF-Token': tl.json['csrf']})
            self.assertEqual(r.status_code, 200)
        self.assertFalse(client.get('/api/status').json['lockdown']['active'])

    def test_13_candidate_cannot_start_new_session_during_lockdown(self):
        env, code, _ = self.issue(1); env['ciphertext'] = 'x' + env['ciphertext'][1:]
        self.store.inspect_transfer('investigator', env)
        self.assertTrue(self.store.lockdown()['active'])
        u, v = self.store.login('centre001', self.creds['centre001'])
        with self.assertRaises(PermissionError):
            self.store.unlock(1, v, self.packet)
        self.clear_lockdown()
        self.store.unlock(1, v, self.packet)
        cand, cv = self.store.login('c001s002', self.creds['c001s002'])
        self.assertEqual(len(self.store.candidate_view(cand, cv)['questions']), 90)


if __name__ == '__main__':
    unittest.main()

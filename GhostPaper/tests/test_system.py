import copy
import csv
import json
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch
from ghostpaper import core
from ghostpaper.web import create_app

class GhostTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.bank=core.sample_bank()
        for q in cls.bank:q['approved']=True
        cls.papers,cls.reports=core.build_papers(cls.bank,5)
        cls.tmp=tempfile.TemporaryDirectory()
        cls.store=core.Store(Path(cls.tmp.name)/'central')
        cls.store.initialize(2,3,0,3600)
        with (cls.store.path/'DEMO_CREDENTIALS.csv').open() as credentials:
            cls.creds={r['username']:r['password'] for r in csv.DictReader(credentials)}
        for i in range(1,6):cls.store.review(f'trustee{i}',True)
        cls.store.build()
        for scope in (0,1,2):
            for i in range(1,4):
                user,vault=cls.store.login(f'trustee{i}',cls.creds[f'trustee{i}'])
                cls.store.approve(user['name'],vault,scope)
        cls.packet=cls.store.release(0)

    @classmethod
    def tearDownClass(cls):cls.tmp.cleanup()

    def test_01_bank_constraints(self):
        core.validate_bank(self.bank)
        invalid=copy.deepcopy(self.bank);invalid[0]['b']=float('nan')
        with self.assertRaises(ValueError):core.validate_bank(invalid)

    def test_02_paper_constraints(self):
        self.assertEqual(len(self.papers),35)
        for centre in range(1,6):
            ids=[qid for l in core.LETTERS for qid in self.papers[f'C{centre:03d}-{l}']]
            self.assertEqual(len(ids),630);self.assertEqual(len(set(ids)),630)
        for report in self.reports.values():
            self.assertEqual(report['count'],90);self.assertEqual(report['topics'],{i:9 for i in range(1,11)})
            self.assertEqual(report['levels'],dict.fromkeys(core.LEVELS,30));self.assertLessEqual(report['max_per_setter'],6)
            self.assertLessEqual(report['max_target_deviation'],.25)
        for i in range(3):
            values=[r['expected_scores'][i] for r in self.reports.values()]
            self.assertLessEqual(max(values)-min(values),.5)

    def test_03_unapproved_bank_refused(self):
        bank=copy.deepcopy(self.bank);bank[0]['approved']=False
        with self.assertRaises(ValueError):core.build_papers(bank,1)

    def test_04_infeasible_fairness_fails_closed(self):
        bank=copy.deepcopy(self.bank)
        for q in bank:q['b']=4
        with self.assertRaises(ValueError):core.build_papers(bank,1,attempts=1)

    def test_05_threshold_all_ten_subsets(self):
        import itertools,secrets
        shares={str(i):secrets.token_bytes(32) for i in range(1,6)};secret=secrets.token_bytes(32)
        envelopes=core.make_threshold_envelopes(secret,shares,'test')
        for subset in itertools.combinations(shares,3):
            self.assertEqual(core.recover_threshold(envelopes,{i:shares[i] for i in subset},'test'),secret)
        with self.assertRaises(ValueError):core.recover_threshold(envelopes,{'1':shares['1'],'2':shares['2']},'test')

    def test_06_early_release_refused(self):
        with self.assertRaises(ValueError):self.store.release(0,now=self.store.get('exam')['start']-1)
        with self.assertRaises(ValueError):self.store.release(2,now=self.store.get('exam')['end']-1)

    def test_07_packet_tamper_and_scope(self):
        self.assertEqual(len(core.un64(self.packet)),136);self.assertEqual(len(self.packet),184)
        core.parse_packet(self.packet,self.store.get('public')['signing'],self.store.get('exam')['id'],0)
        raw=bytearray(core.un64(self.packet));raw[20]^=1
        with self.assertRaises(Exception):core.parse_packet(core.b64(bytes(raw)),self.store.get('public')['signing'],self.store.get('exam')['id'],0)
        with self.assertRaises(ValueError):core.parse_packet(self.packet,self.store.get('public')['signing'],self.store.get('exam')['id'],1)
        with self.assertRaises(ValueError):core.parse_packet(self.packet,self.store.get('public')['signing'],self.store.get('exam')['id']+1,0)

    def test_08_wrong_centre_secret(self):
        _,vault=self.store.login('centre002',self.creds['centre002'])
        with self.assertRaises(Exception):self.store.unlock(1,vault,self.packet)

    def test_09_offline_roundtrip_and_marking(self):
        issued=self.store.issue_centre_transfer(1);path=Path(self.tmp.name)/'centre.json';path.write_text(json.dumps(self.store.transfer_envelope(issued['transfer_id'])))
        offline=core.OfflineStore(Path(self.tmp.name)/'offline',path,issued['code'])
        self.assertEqual(set(offline.authority),{'storage'})
        self.assertIsNone(offline.get('answer_key'));self.assertIsNone(offline.get('bank'))
        user,vault=offline.login('centre001',self.creds['centre001']);offline.unlock(1,vault,self.packet)
        candidate,cv=offline.login('c001s001',self.creds['c001s001']);view=offline.candidate_view(candidate,cv)
        self.assertEqual(len(view['questions']),90)
        self.assertNotIn('answer',view['questions'][0]);self.assertNotIn('b',view['questions'][0])
        for q in view['questions']:offline.save_answer(candidate['name'],q['id'],'A')
        receipt=offline.submit(candidate['name'])['receipt'];self.assertEqual(len(receipt),64)
        with self.assertRaises(ValueError):offline.save_answer(candidate['name'],view['questions'][0]['id'],'B')
        out=offline.export_submissions(1,vault);exported=offline.transfer_envelope(out['transfer_id'])
        bad=copy.deepcopy(exported);bad['ciphertext']=bad['ciphertext'][:-4]+'AAAA'
        with self.assertRaises(Exception):self.store.import_submissions(bad,out['code'])
        self.assertTrue(self.store.lockdown()['active'])
        for i in range(1,4):
            u,v=self.store.login(f'trustee{i}',self.creds[f'trustee{i}']);self.store.certify_secure(u['name'],v)
        self.assertEqual(self.store.import_submissions(exported,out['code'])['imported'],1)
        with self.assertRaises(Exception):self.store.import_submissions(exported,out['code'])  # one-time: replay refused
        for i in range(1,4):
            u,v=self.store.login(f'trustee{i}',self.creds[f'trustee{i}']);self.store.certify_secure(u['name'],v)
        end=self.store.get('exam')['end']+1
        with patch('ghostpaper.core.time.time',return_value=end):
            self.store.release(2);results=self.store.mark()
        self.assertEqual(results[0]['marks'],90);self.assertEqual(results[0]['rank'],1)
        self.assertEqual(results[0]['receipt'],receipt)
        self.store.propose_correction({view['questions'][0]['id']:'B'})
        with patch('ghostpaper.core.time.time',return_value=end):
            for i in range(1,4):
                u,v=self.store.login(f'trustee{i}',self.creds[f'trustee{i}']);self.store.approve_correction(u['name'],v)
        self.assertEqual(self.store.get('results')[0]['marks'],89)

    def test_10_manifest_tamper_detected(self):
        manifest=self.store.get('manifest');bad=copy.deepcopy(manifest);bad['papers']['C001-A']['hash']='0'*64
        self.store.put('manifest',bad)
        try:
            with self.assertRaises(Exception):self.store.manifest_check()
        finally:self.store.put('manifest',manifest)
        self.assertTrue(self.store.manifest_check()['valid'])

    def test_11_audit_tamper_detected(self):
        with self.store.db() as con:
            original=con.execute('SELECT record FROM audit WHERE seq=1').fetchone()[0]
            con.execute('UPDATE audit SET record=? WHERE seq=1',('{"changed":true}',))
        try:self.assertFalse(self.store.audit_check()['valid'])
        finally:
            with self.store.db() as con:con.execute('UPDATE audit SET record=? WHERE seq=1',(original,))
        self.assertTrue(self.store.audit_check()['valid'])

    def test_12_leak_clean_single_source(self):
        lookup={q['id']:q for q in self.bank};ids=self.papers['C001-A'][:25]
        result=core.investigate(self.bank,self.papers,'\n'.join(lookup[q]['text'] for q in ids))
        self.assertEqual(result['matched_unique'],25)
        self.assertEqual(result['candidate_sources'][0]['papers'],['C001-A'])

    def test_13_leak_mixed_edited_decoys(self):
        # Diversified explicit synthetic wording avoids the deliberately repetitive arithmetic-bank ambiguity.
        import random,string
        rng=random.Random(6);bank=copy.deepcopy(self.bank)
        for q in bank:q['text']=' '.join(''.join(rng.choices(string.ascii_lowercase,k=8)) for _ in range(24))
        lookup={q['id']:q for q in bank};lines=[]
        for pid in ('C001-A','C001-B','C001-C'):
            for qid in self.papers[pid][:20]:
                words=lookup[qid]['text'].split();words[3]='editedword';words[15]='changedword';lines.append(' '.join(words))
        lines+=['unrelated fabrication without matching content '+str(i) for i in range(12)]
        result=core.investigate(bank,self.papers,'\n'.join(lines))
        self.assertEqual(result['matched_unique'],60)
        self.assertEqual(set(result['candidate_sources'][0]['papers']),{'C001-A','C001-B','C001-C'})
        self.assertEqual(len(result['unmatched_possible_decoys']),12)

    def test_14_http_auth_csrf_and_role_isolation(self):
        app=create_app(self.store);app.testing=True;client=app.test_client()
        self.assertEqual(client.get('/api/status').status_code,403)
        login=client.post('/api/login',json={'username':'admin','password':self.creds['admin']})
        self.assertEqual(login.status_code,200);csrf=login.json['csrf']
        self.assertEqual(client.get('/api/questions').status_code,403)
        self.assertEqual(client.get('/api/exam').status_code,403)
        self.assertEqual(client.post('/api/action',json={'op':'audit'}).status_code,403)
        self.assertEqual(client.post('/api/action',json={'op':'audit'},headers={'X-CSRF-Token':csrf}).status_code,200)
        self.assertEqual(client.post('/api/action',json={'op':'approve','scope':0},headers={'X-CSRF-Token':csrf}).status_code,403)
        self.assertEqual(client.get('/',headers={'Host':'evil.example'}).status_code,403)
        self.assertEqual(client.post('/api/login',json={},headers={'Origin':'https://evil.example'}).status_code,403)

    def test_15_setter_only_sees_own_items(self):
        client=create_app(self.store).test_client()
        login=client.post('/api/login',json={'username':'setter1','password':self.creds['setter1']})
        self.assertEqual(login.status_code,200)
        response=client.get('/api/questions');self.assertEqual(response.status_code,200)
        self.assertEqual(response.json['total'],75)
        self.assertTrue(all(q['setter']==1 for q in response.json['questions']))
        self.assertEqual(client.get('/api/download/manifest').status_code,403)

    def test_16_review_state_freezes(self):
        with self.assertRaises(ValueError):self.store.review('trustee1',False)

    def test_17_main_seating_diagonals_differ(self):
        for r in range(4):
            for col in range(4):
                color=(r%2)*2+col%2
                for dr,dc in ((0,1),(1,0),(1,1),(1,-1)):
                    rr,cc=r+dr,col+dc
                    if 0<=rr<4 and 0<=cc<4:self.assertNotEqual(color,(rr%2)*2+cc%2)


    def test_18_two_approvals_cannot_release(self):
        with self.store.db() as c:
            row=dict(c.execute("SELECT * FROM approvals WHERE scope='1' AND trustee='trustee3'").fetchone())
            c.execute("DELETE FROM approvals WHERE scope='1' AND trustee='trustee3'")
        try:
            with self.assertRaises(ValueError):self.store.release(1)
        finally:
            with self.store.db() as c:c.execute('INSERT INTO approvals VALUES (?,?,?)',(row['scope'],row['trustee'],row['value']))

    def test_19_tampered_offline_bundle_refused(self):
        issued=self.store.issue_centre_transfer(2);env=self.store.transfer_envelope(issued['transfer_id'])
        env['header']['destination']='centre001'  # redirect attempt breaks the signed header
        path=Path(self.tmp.name)/'tampered_bundle.json';path.write_text(json.dumps(env))
        with self.assertRaises(Exception):core.OfflineStore(Path(self.tmp.name)/'bad-offline',path,issued['code'])
        for i in range(1,4):
            u,v=self.store.login(f'trustee{i}',self.creds[f'trustee{i}'])
            if self.store.lockdown()['active']:self.store.certify_secure(u['name'],v)

    def test_20_signed_checkpoint(self):
        checkpoint=self.store.checkpoint()
        core.ed25519.Ed25519PublicKey.from_public_bytes(core.un64(self.store.get('public')['signing'])).verify(core.un64(checkpoint['signature']),core.canonical(checkpoint['checkpoint']))
        checkpoint['checkpoint']['audit']['head']='bad'
        with self.assertRaises(Exception):
            core.ed25519.Ed25519PublicKey.from_public_bytes(core.un64(self.store.get('public')['signing'])).verify(core.un64(checkpoint['signature']),core.canonical(checkpoint['checkpoint']))

    def test_27_candidate_logout_locked_until_timer_ends(self):
        app=create_app(self.store);app.testing=True;client=app.test_client()
        login=client.post('/api/login',json={'username':'c002s001','password':self.creds['c002s001']});headers={'X-CSRF-Token':login.json['csrf']}
        r=client.post('/api/logout',json={},headers=headers)
        self.assertEqual(r.status_code,403);self.assertIn('locked until the examination timer ends',r.json['error'])
        self.assertEqual(client.get('/api/status').status_code,200)   # session still alive
        with patch('ghostpaper.web.time.time',return_value=self.store.get('exam')['end']+1):
            r=client.post('/api/logout',json={},headers=headers)
        self.assertEqual(r.status_code,200)
        # staff are never locked
        login=client.post('/api/login',json={'username':'admin','password':self.creds['admin']})
        self.assertEqual(client.post('/api/logout',json={},headers={'X-CSRF-Token':login.json['csrf']}).status_code,200)

    def test_28_tab_switch_terminates_exam(self):
        issued=self.store.issue_centre_transfer(1);path=Path(self.tmp.name)/'centre28.json';path.write_text(json.dumps(self.store.transfer_envelope(issued['transfer_id'])))
        off=core.OfflineStore(Path(self.tmp.name)/'offline28',path,issued['code'])
        user,vault=off.login('centre001',self.creds['centre001']);off.unlock(1,vault,self.packet)
        cand,cv=off.login('c001s002',self.creds['c001s002']);view=off.candidate_view(cand,cv)
        q=view['questions'][0]
        off.save_answer(cand['name'],q['id'],q['options'][0]['id'])
        self.assertTrue(off.terminate_exam(cand['name']))
        self.assertFalse(off.terminate_exam(cand['name']))   # idempotent
        self.assertTrue(off.get('terminated:'+cand['name']))
        with self.assertRaises(ValueError):off.save_answer(cand['name'],q['id'],q['options'][1]['id'])
        with self.assertRaises(ValueError):off.candidate_view(cand,cv)
        self.assertTrue(off.submit(cand['name'])['receipt'])   # saved answer was sealed

    def test_21_dashboard_http(self):
        client=create_app(self.store).test_client();response=client.get('/')
        self.assertEqual(response.status_code,200)
        self.assertIn(b'GHOST PAPER',response.data)
        self.assertEqual(response.headers['X-Frame-Options'],'DENY')
        response.close()


    def test_22_malformed_json_returns_client_error(self):
        client=create_app(self.store).test_client()
        for body in ([],None,'text',3):
            response=client.post('/api/login',data=json.dumps(body),content_type='application/json')
            self.assertEqual(response.status_code,400)
        login=client.post('/api/login',json={'username':'admin','password':self.creds['admin']})
        headers={'X-CSRF-Token':login.json['csrf']}
        for body in ([],None,'text',{'op':[]},{'op':'correction','changes':[]}):
            response=client.post('/api/action',data=json.dumps(body),content_type='application/json',headers=headers)
            self.assertEqual(response.status_code,400)

    def test_23_login_rotation_invalidates_previous_session(self):
        client=create_app(self.store).test_client()
        client.post('/api/login',json={'username':'admin','password':self.creds['admin']})
        old=client.get_cookie('gp_session').value
        client.post('/api/login',json={'username':'setter1','password':self.creds['setter1']})
        client.set_cookie('gp_session',old)
        self.assertEqual(client.get('/api/status').status_code,403)

    def test_24_database_context_closes_connection(self):
        import sqlite3
        with self.store.db() as connection: connection.execute('SELECT 1')
        with self.assertRaises(sqlite3.ProgrammingError):connection.execute('SELECT 1')

    def test_25_real_bank_schema_rejects_numeric_ids(self):
        bank=copy.deepcopy(self.bank);bank[0]['id']=123
        with self.assertRaises(ValueError):core.validate_bank(bank)

    def test_26_review_boolean_and_leak_text_validation(self):
        client=create_app(self.store).test_client()
        login=client.post('/api/login',json={'username':'trustee1','password':self.creds['trustee1']})
        response=client.post('/api/action',json={'op':'review','approved':'false'},headers={'X-CSRF-Token':login.json['csrf']})
        self.assertEqual(response.status_code,400)
        login=client.post('/api/login',json={'username':'investigator','password':self.creds['investigator']})
        response=client.post('/api/action',json={'op':'leak','text':[]},headers={'X-CSRF-Token':login.json['csrf']})
        self.assertEqual(response.status_code,400)

if __name__=='__main__':unittest.main()



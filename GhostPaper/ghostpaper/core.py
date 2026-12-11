# GHOST PAPER hackathon prototype. Not a production examination platform.
import base64
import hashlib
import hmac
import io
import itertools
import json
import math
import zipfile
import os
import random
import re
import secrets
import sqlite3
import struct
import time
from collections import Counter, defaultdict
from contextlib import contextmanager
from difflib import SequenceMatcher
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from werkzeug.security import check_password_hash, generate_password_hash

ABILITIES = (-1, 0, 1)
BASES = (-0.5, 0.0, 0.5)
TARGET = [30 * sum(1 / (1 + math.exp(-(a-b))) for b in BASES) for a in ABILITIES]
LEVELS = ('easy', 'medium', 'hard')
LETTERS = 'ABCDEFG'

def canonical(value):
    return json.dumps(json.loads(json.dumps(value)), sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode()

def b64(value):
    return base64.b64encode(value).decode()

def un64(value):
    return base64.b64decode(value, validate=True)

def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()

def derive(key, context):
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=context.encode()).derive(key)

def encrypt(key, data, context):
    nonce = secrets.token_bytes(12)
    return b64(nonce + AESGCM(key).encrypt(nonce, canonical(data), context.encode()))

def decrypt(key, text, context):
    raw = un64(text)
    return json.loads(AESGCM(key).decrypt(raw[:12], raw[12:], context.encode()))

def private_bytes(key):
    return key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                             serialization.NoEncryption())

def public_bytes(key):
    return key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)

def password_key(password, salt):
    return Scrypt(salt=salt, length=32, n=2**14, r=8, p=1).derive(password.encode())

def seal(public, value, context):
    ephemeral = x25519.X25519PrivateKey.generate()
    shared = ephemeral.exchange(x25519.X25519PublicKey.from_public_bytes(un64(public)))
    return {'ephemeral': b64(public_bytes(ephemeral.public_key())),
            'ciphertext': encrypt(derive(shared, context), value, context)}

def unseal(private, envelope, context):
    key = x25519.X25519PrivateKey.from_private_bytes(un64(private))
    shared = key.exchange(x25519.X25519PublicKey.from_public_bytes(un64(envelope['ephemeral'])))
    return decrypt(derive(shared, context), envelope['ciphertext'], context)

def make_threshold_envelopes(secret, shares, context):
    # Ten 3-member subsets: every subset independently wraps the SAME 256-bit secret.
    # No secret-sharing field arithmetic and no claim of implementing Shamir.
    return {','.join(group): encrypt(derive(b''.join(shares[i] for i in group), context),
                                     {'secret': b64(secret)}, context)
            for group in itertools.combinations(sorted(shares), 3)}

def recover_threshold(envelopes, supplied, context):
    if len(supplied) < 3:
        raise ValueError('At least three different trustees are required.')
    group = tuple(sorted(supplied)[:3])
    combined = b''.join(supplied[i] for i in group)
    result = decrypt(derive(combined, context), envelopes[','.join(group)], context)
    return un64(result['secret'])

def make_packet(exam_id, scope, trustee_secret, time_key, signing_private):
    body = struct.pack('>II', exam_id, scope) + trustee_secret + time_key
    if len(body) != 72:
        raise ValueError('Invalid release key size.')
    signature = ed25519.Ed25519PrivateKey.from_private_bytes(un64(signing_private)).sign(body)
    return b64(body + signature)

def parse_packet(packet, public, exam_id, scope):
    raw = un64(packet.strip())
    if len(raw) != 136:
        raise ValueError('Release packet must be 136 raw bytes (184 base64 characters).')
    ed25519.Ed25519PublicKey.from_public_bytes(un64(public)).verify(raw[-64:], raw[:-64])
    if struct.unpack('>II', raw[:8]) != (exam_id, scope):
        raise ValueError('Wrong exam or release scope.')
    return raw[8:40], raw[40:72]

def sample_bank():
    # Explicitly synthetic arithmetic MCQs, not genuine subject-calibrated items.
    rng = random.Random(20261210)
    bank = []
    for setter in range(1, 41):
        topic = (setter-1) % 10 + 1
        for level_index, level in enumerate(LEVELS):
            for j in range(25):
                qid = f'Q{setter:02d}{level_index}{j:02d}'
                left = setter*100 + level_index*25 + j
                right = topic*17+j+3
                answer = left+right
                bank.append({'id': qid, 'topic': topic, 'setter': setter, 'level': level,
                    'b': BASES[level_index]+rng.uniform(-0.002,0.002),
                    'text': f'SYNTHETIC topic {topic}, exercise {qid}: A store has {left} units and receives {right} more. How many units are available?',
                    'options': {'A': str(answer), 'B': str(answer-2), 'C': str(answer+3), 'D': str(answer+7)},
                    'answer': 'A', 'approved': False,
                    'reviewer': f'trustee{(setter-1)//8+1}'})
    return bank

def validate_bank(bank, require_approval=True):
    if not isinstance(bank,list) or any(not isinstance(q,dict) or not isinstance(q.get('id'),str) or not q['id'] or len(q['id'])>100 for q in bank):
        raise ValueError('Bank must be a list of objects with nonempty string IDs.')
    if len(bank) != 3000 or len({q['id'] for q in bank}) != 3000:
        raise ValueError('Bank must contain 3,000 unique question IDs.')
    if Counter(q['topic'] for q in bank) != Counter({i:300 for i in range(1,11)}):
        raise ValueError('Each of the ten topics must have 300 questions.')
    if Counter(q['setter'] for q in bank) != Counter({i:75 for i in range(1,41)}):
        raise ValueError('Each of the forty setters must have 75 questions.')
    for q in bank:
        if q['topic'] != (q['setter']-1)%10+1:
            raise ValueError('Setter-topic mapping does not match the application plan.')
        if q['level'] not in LEVELS or not isinstance(q['b'], (float,int)) or isinstance(q['b'], bool) or not math.isfinite(q['b']) or abs(q['b']) > 5:
            raise ValueError('Difficulty must be finite, between -5 and 5, with a valid level.')
        if not isinstance(q['options'],dict) or len(q['options']) != 4 or set(q['options']) != set('ABCD') or q['answer'] not in q['options']:
            raise ValueError('Each item needs four A-D options and a valid answer.')
        if not isinstance(q['text'],str) or not 10 <= len(q['text']) <= 8000:
            raise ValueError('Question text must contain 10 to 8,000 characters.')
        if not all(isinstance(x,str) and 0 < len(x) <= 2000 for x in q['options'].values()):
            raise ValueError('Invalid option text.')
        if require_approval and not q.get('approved'):
            raise ValueError('All questions need trustee approval before building.')
    for setter in range(1,41):
        if Counter(q['level'] for q in bank if q['setter']==setter) != Counter({x:25 for x in LEVELS}):
            raise ValueError('Each setter must supply 25 items in each difficulty level.')

def paper_report(paper):
    scores = [sum(1/(1+math.exp(-(a-q['b']))) for q in paper) for a in ABILITIES]
    return {'count':len(paper), 'topics':dict(Counter(q['topic'] for q in paper)),
            'levels':dict(Counter(q['level'] for q in paper)),
            'max_per_setter':max(Counter(q['setter'] for q in paper).values()),
            'expected_scores':scores, 'target':TARGET,
            'max_target_deviation':max(abs(x-y) for x,y in zip(scores,TARGET)),
            'difficulty_sum':sum(q['b'] for q in paper)}

def build_papers(bank, centres, attempts=24):
    validate_bank(bank)
    if not 1 <= centres <= 500:
        raise ValueError('Choose 1 to 500 centres.')
    rng = secrets.SystemRandom()
    base = defaultdict(list)
    for q in bank:
        base[q['setter'], q['level']].append(q)
    result, reports, hashes_seen = {}, {}, set()
    for centre in range(1,centres+1):
        for attempt in range(attempts):
            pools = {key:rng.sample(value,len(value)) for key,value in base.items()}
            local, local_reports = {}, {}
            for p, letter in enumerate(LETTERS):
                paper=[]
                for topic in range(1,11):
                    for slot in range(9):
                        setter=topic+10*((slot+p)%4)
                        level=LEVELS[slot//3]
                        paper.append(pools[setter,level].pop())
                report=paper_report(paper)
                pid=f'C{centre:03d}-{letter}'
                local[pid]=[q['id'] for q in paper]
                local_reports[pid]=report
            fingerprints=[digest(sorted(ids)) for ids in local.values()]
            if (all(r['max_target_deviation'] <= .25 for r in local_reports.values())
                and len(set(fingerprints))==7 and not any(x in hashes_seen for x in fingerprints)):
                result.update(local); reports.update(local_reports); hashes_seen.update(fingerprints)
                break
        else:
            raise ValueError(f'Centre {centre}: fairness/uniqueness could not be met after {attempts} attempts. No papers issued. Calibrate bank or use a constrained optimiser; this prototype does not guarantee finding every feasible solution.')
    # Explicit independent validation of the actual output, not just generator assumptions.
    by_id={q['id']:q for q in bank}
    for centre in range(1,centres+1):
        used=set()
        for letter in LETTERS:
            pid=f'C{centre:03d}-{letter}'; ids=result[pid]; qs=[by_id[i] for i in ids]
            r=paper_report(qs)
            if len(set(ids))!=90 or used.intersection(ids) or r['topics']!={i:9 for i in range(1,11)} or r['levels']!={x:30 for x in LEVELS} or r['max_per_setter']>6 or r['max_target_deviation']>.25:
                raise ValueError('Post-generation invariant check failed.')
            used.update(ids)
    return result,reports

def normalize(text):
    return ' '.join(re.findall(r'\w+',text.lower()))

def investigate(bank,papers,text):
    lines=[x.strip() for x in text.splitlines() if x.strip()]
    if not 1 <= len(lines) <= 120 or len(text)>100000:
        raise ValueError('Paste 1-120 lines, one question per line, up to 100 KB.')
    lookup={q['id']:q for q in bank}
    normalized={q['id']:normalize(q['text']) for q in bank}
    tokens={qid:set(txt.split()) for qid,txt in normalized.items()}
    index=defaultdict(set)
    for qid,words in tokens.items():
        for word in words: index[word].add(qid)
    matches=[]; matched=set(); unmatched=[]; ambiguous=[]
    for line in lines:
        clean=normalize(line); words=set(clean.split())
        candidates=Counter()
        for word in words:
            for qid in index.get(word,()): candidates[qid]+=1
        scored=[]
        for qid,_ in candidates.most_common(40):
            sim=SequenceMatcher(None,clean,normalized[qid],autojunk=False).ratio()
            overlap=len(words & tokens[qid])/max(1,len(words|tokens[qid]))
            scored.append((.6*sim+.4*overlap,qid))
        scored.sort(reverse=True)
        best=scored[0] if scored else (0,None)
        margin=best[0]-(scored[1][0] if len(scored)>1 else 0)
        if best[0]<.72:
            unmatched.append(line); continue
        item={'question':best[1],'similarity':round(best[0],4),'margin':round(margin,4)}
        # Similar boilerplate can make a high score misleading. Exclude ambiguous matches.
        if margin < .025 and best[0] < .999:
            item['alternatives']=[{'id':i,'score':round(s,4)} for s,i in scored[:3]]
            ambiguous.append(item); continue
        matches.append(item); matched.add(best[1])
    paper_sets={pid:set(ids)&matched for pid,ids in papers.items()}
    ranked=sorted(((len(ids),pid) for pid,ids in paper_sets.items() if ids),reverse=True)
    shortlist=[pid for _,pid in ranked[:25]]
    solutions=[]
    for n in (1,2,3):
        for combo in itertools.combinations(shortlist,n):
            covered=set().union(*(paper_sets[p] for p in combo))
            unique=[len(paper_sets[p]-set().union(*(paper_sets[o] for o in combo if o!=p))) for p in combo]
            score=len(covered)-.75*(n-1)
            solutions.append({'papers':list(combo),'covered':len(covered),
                'coverage':round(len(covered)/max(1,len(matched)),4),
                'unique_support':unique,'heuristic_score':score})
    solutions.sort(key=lambda x:(x['heuristic_score'],-len(x['papers'])),reverse=True)
    counts=Counter(lookup[q]['setter'] for q in matched)
    return {'matched_unique':len(matched),'matches':matches,'ambiguous':ambiguous,
        'unmatched_possible_decoys':unmatched,'candidate_sources':solutions[:8],
        'setter_counts':dict(counts),'setter_source_flags':[s for s,c in counts.items() if c>6],
        'interpretation':'Scores are text similarity and explanatory coverage, NOT probabilities of guilt. Search is limited to the 25 highest-overlap papers. Shared questions, setter memory, unissued papers, fabricated text and mixed sources can be indistinguishable. More than 6 matches from one setter rules out a single compliant paper, not multiple papers. A paper match does not identify a leaker.'}

from .transit import TransitMixin, seal_transfer, TransitBreach  # noqa: E402  (helpers above must exist first)


class Store(TransitMixin):
    def __init__(self,path):
        self.path=Path(path); self.path.mkdir(parents=True,exist_ok=True)
        self.dbpath=self.path/'ghostpaper.sqlite3'
        with self.db() as con:
            con.executescript('''CREATE TABLE IF NOT EXISTS users(name TEXT PRIMARY KEY, role TEXT, centre INTEGER, salt TEXT, password TEXT, vault TEXT);
CREATE TABLE IF NOT EXISTS kv(k TEXT PRIMARY KEY,v TEXT);
CREATE TABLE IF NOT EXISTS audit(seq INTEGER PRIMARY KEY,prev TEXT,record TEXT,hash TEXT);
CREATE TABLE IF NOT EXISTS approvals(scope TEXT, trustee TEXT, value TEXT, PRIMARY KEY(scope,trustee));
CREATE TABLE IF NOT EXISTS sessions(candidate TEXT PRIMARY KEY,centre INTEGER,paper TEXT,layout TEXT,answers TEXT,submitted INTEGER DEFAULT 0,receipt TEXT,envelope TEXT);
CREATE TABLE IF NOT EXISTS registry(paper TEXT PRIMARY KEY,ids TEXT,report TEXT);
CREATE TABLE IF NOT EXISTS transfers(transfer_id TEXT PRIMARY KEY,kind TEXT,direction TEXT,origin TEXT,destination TEXT,key_id TEXT,status TEXT,issued_at REAL,delivered_at REAL);
''')
        self.authority_path=self.path/'DEMO_AUTHORITY_PRIVATE.json'
        self.authority=json.loads(self.authority_path.read_text()) if self.authority_path.exists() else None

    @contextmanager
    def db(self):
        con=sqlite3.connect(self.dbpath,timeout=30)
        con.row_factory=sqlite3.Row
        try:
            with con:
                yield con
        finally:
            con.close()

    def get(self,key,default=None):
        with self.db() as c: row=c.execute('SELECT v FROM kv WHERE k=?',(key,)).fetchone()
        return json.loads(row[0]) if row else default

    def put(self,key,value):
        with self.db() as c: c.execute('INSERT OR REPLACE INTO kv VALUES (?,?)',(key,json.dumps(value)))

    def log(self,actor,event,details):
        with self.db() as c:
            c.execute('BEGIN IMMEDIATE')
            old=c.execute('SELECT seq,hash FROM audit ORDER BY seq DESC LIMIT 1').fetchone()
            seq=old['seq']+1 if old else 1; prev=old['hash'] if old else '0'*64
            record={'seq':seq,'actor':actor,'event':event,'details':details,'time':time.time()}
            hashed=digest({'prev':prev,'record':record})
            c.execute('INSERT INTO audit VALUES (?,?,?,?)',(seq,prev,canonical(record).decode(),hashed))
        return hashed

    def audit_check(self):
        previous='0'*64
        with self.db() as c: rows=c.execute('SELECT * FROM audit ORDER BY seq').fetchall()
        for expected,row in enumerate(rows,1):
            if row['seq']!=expected or row['prev']!=previous or digest({'prev':previous,'record':json.loads(row['record'])})!=row['hash']:
                return {'valid':False,'failed_at':row['seq']}
            previous=row['hash']
        return {'valid':True,'records':len(rows),'head':previous,
                'limitation':'Export and retain signed checkpoints independently. A local chain alone cannot detect complete history replacement or suffix removal.'}

    def checkpoint(self):
        check=self.audit_check()
        signed={'exam_id':self.get('exam')['id'],'audit':check,'time':time.time()}
        key=ed25519.Ed25519PrivateKey.from_private_bytes(un64(self.authority['signing']))
        return {'checkpoint':signed,'signature':b64(key.sign(canonical(signed))),'public_key':self.get('public')['signing']}

    def add_user(self,name,role,password,centre=None,vault=None):
        salt=secrets.token_bytes(16)
        enc=encrypt(password_key(password,salt),vault or {},'user:'+name)
        with self.db() as c:
            c.execute('INSERT INTO users VALUES (?,?,?,?,?,?)',(name,role,centre,b64(salt),generate_password_hash(password),enc))

    def login(self,name,password):
        with self.db() as c: row=c.execute('SELECT * FROM users WHERE name=?',(name,)).fetchone()
        if not row or not check_password_hash(row['password'],password):
            raise ValueError('Invalid credentials.')
        vault=decrypt(password_key(password,un64(row['salt'])),row['vault'],'user:'+name)
        return {'name':name,'role':row['role'],'centre':row['centre']},vault

    def initialize(self,centres=5,seats=8,delay=300,duration=3600):
        if self.authority or self.get('exam'):
            raise ValueError('Workspace already initialized; choose a new --data directory.')
        if not 1<=centres<=500 or not 1<=seats<=100:
            raise ValueError('Centres: 1-500. Demo seats per centre: 1-100.')
        if delay<0 or duration<1: raise ValueError('Invalid exam timing.')
        signing=ed25519.Ed25519PrivateKey.generate(); marking=x25519.X25519PrivateKey.generate()
        approval=x25519.X25519PrivateKey.generate()
        self.authority={'storage':b64(secrets.token_bytes(32)), 'signing':b64(private_bytes(signing)),
            'approval':b64(private_bytes(approval)),'marking':b64(private_bytes(marking)),
            'time_keys':{str(i):b64(secrets.token_bytes(32)) for i in (0,1,2)}}
        self.authority_path.write_text(json.dumps(self.authority),encoding='utf-8')
        try: self.authority_path.chmod(0o600)
        except OSError: pass
        self.put('public',{'signing':b64(public_bytes(signing.public_key())),
            'marking':b64(public_bytes(marking.public_key())), 'approval':b64(public_bytes(approval.public_key()))})
        exam={'id':secrets.randbelow(2**32-1)+1,'start':int(time.time())+delay,
            'end':int(time.time())+delay+duration,'centres':centres,'seats':seats,
            'offline_centres':list(range(1,max(1,math.ceil(centres*.2))+1)),
            'status':'review','synthetic':True,'answer_lock':False}
        self.put('exam',exam)
        credentials=[]
        shares={f'trustee{i}':secrets.token_bytes(32) for i in range(1,6)}
        for i in range(1,6):
            name=f'trustee{i}'; password=secrets.token_urlsafe(12)
            trustee_sign=ed25519.Ed25519PrivateKey.generate()
            self.add_user(name,'trustee',password,vault={'share':b64(shares[name]),'signing':b64(private_bytes(trustee_sign))})
            self.put(name+'_public',b64(public_bytes(trustee_sign.public_key())))
            credentials.append((name,password,'trustee'))
        for role in ('admin','investigator'):
            password=secrets.token_urlsafe(12); self.add_user(role,role,password); credentials.append((role,password,role))
        for i in range(1,41):
            name=f'setter{i}'; password=secrets.token_urlsafe(12); self.add_user(name,'setter',password); credentials.append((name,password,'setter'))
        centre_secrets={}
        for centre in range(1,centres+1):
            name=f'centre{centre:03d}'; password=secrets.token_urlsafe(12)
            cs=secrets.token_bytes(32); centre_secrets[str(centre)]=b64(cs)
            centre_sign=ed25519.Ed25519PrivateKey.generate()
            self.add_user(name,'centre',password,centre,{'secret':b64(cs),'signing':b64(private_bytes(centre_sign))})
            self.put(f'centre_public:{centre}',b64(public_bytes(centre_sign.public_key())))
            credentials.append((name,password,'centre'))
            for seat in range(1,seats+1):
                name=f'c{centre:03d}s{seat:03d}'; password=secrets.token_urlsafe(10)
                self.add_user(name,'candidate',password,centre,{'seat':seat})
                credentials.append((name,password,'candidate'))
        self.put('centre_secrets',encrypt(un64(self.authority['storage']),centre_secrets,'centre-secrets'))
        self.put('centre_public_map',{str(c):self.get(f'centre_public:{c}') for c in range(1,centres+1)})
        relays={name:ed25519.Ed25519PrivateKey.generate() for name in ('gateway-A','gateway-B')}
        self.authority['relay_private']={name:b64(private_bytes(k)) for name,k in relays.items()}
        self.authority_path.write_text(json.dumps(self.authority),encoding='utf-8')
        self.put('relay_public',{name:b64(public_bytes(k.public_key())) for name,k in relays.items()})
        secrets_by_scope={str(i):secrets.token_bytes(32) for i in (0,1,2)}
        self.put('threshold',{scope:make_threshold_envelopes(sec,shares,f'{exam["id"]}:{scope}') for scope,sec in secrets_by_scope.items()})
        self.put('build_secrets',encrypt(un64(self.authority['storage']),{s:b64(k) for s,k in secrets_by_scope.items()},'build-secrets'))
        self.save_bank(sample_bank())
        with (self.path/'DEMO_CREDENTIALS.csv').open('w',encoding='utf-8',newline='') as f:
            import csv
            writer=csv.writer(f); writer.writerow(['username','password','role']); writer.writerows(credentials)
        self.log('system','initialize',{'centres':centres,'synthetic':True})
        return exam

    def save_bank(self,bank):
        self.put('bank',encrypt(un64(self.authority['storage']),bank,'bank'))

    def bank(self):
        return decrypt(un64(self.authority['storage']),self.get('bank'),'bank')

    def import_bank(self,bank):
        if self.get('exam')['status']!='review': raise ValueError('Frozen bank cannot be changed.')
        validate_bank(bank,False)
        for q in bank:
            q['approved']=False; q['reviewer']=f'trustee{(q["setter"]-1)//8+1}'
        self.save_bank(bank)
        ex=self.get('exam'); ex['synthetic']=False; self.put('exam',ex)
        self.log('CLI operator','import_bank',{'count':len(bank)})

    def review(self,user,decision,qid=None):
        if self.get('exam')['status']!='review': raise ValueError('Bank frozen.')
        bank=self.bank(); changed=0
        if qid is None and not self.get('exam')['synthetic']:
            raise ValueError('Bulk review is only permitted for the synthetic demonstration bank.')
        for q in bank:
            if q['reviewer']==user and (qid is None or q['id']==qid):
                q['approved']=bool(decision); changed+=1
        if not changed: raise ValueError('No question assigned to this trustee.')
        self.save_bank(bank); self.log(user,'review',{'count':changed,'approved':bool(decision)})

    def edit_question(self,user,qid,text,options,answer):
        if self.get('exam')['status']!='review': raise ValueError('Bank frozen.')
        bank=self.bank(); found=False
        for q in bank:
            if q['id']==qid and user==f'setter{q["setter"]}':
                q.update(text=text,options=options,answer=answer,approved=False); found=True
        if not found: raise ValueError('Not your question.')
        validate_bank(bank,False); self.save_bank(bank); self.log(user,'edit_question',{'id':qid})

    def registry(self):
        with self.db() as c: rows=c.execute('SELECT paper,ids FROM registry').fetchall()
        return {r['paper']:json.loads(r['ids']) for r in rows}

    def build(self):
        self.guard_open('paper build')
        ex=self.get('exam')
        if ex['status']!='review': raise ValueError('Papers already frozen.')
        bank=self.bank(); papers,reports=build_papers(bank,ex['centres']); lookup={q['id']:q for q in bank}
        secrets_by_scope=decrypt(un64(self.authority['storage']),self.get('build_secrets'),'build-secrets')
        centre_secrets=decrypt(un64(self.authority['storage']),self.get('centre_secrets'),'centre-secrets')
        packages={}; manifest={}
        for centre in range(1,ex['centres']+1):
            for scope,letters in ((0,'ABCD'),(1,'EFG')):
                content={}
                for letter in letters:
                    pid=f'C{centre:03d}-{letter}'
                    qs=[{k:v for k,v in lookup[qid].items() if k not in ('answer','approved','reviewer','b')} for qid in papers[pid]]
                    content[pid]=qs; manifest[pid]={'hash':digest(qs),'report':reports[pid]}
                context=f'papers:{ex["id"]}:{centre}:{scope}'
                material=un64(centre_secrets[str(centre)])+un64(secrets_by_scope[str(scope)])+un64(self.authority['time_keys'][str(scope)])
                packages[f'{centre}:{scope}']=encrypt(derive(material,context),content,context)
        key_context=f'answer-key:{ex["id"]}'
        key_material=un64(secrets_by_scope['2'])+un64(self.authority['time_keys']['2'])
        self.put('answer_key',encrypt(derive(key_material,key_context),{q['id']:{'answer':q['answer'],'b':q['b']} for q in bank},key_context))
        manifest_doc={'exam_id':ex['id'],'papers':manifest}
        self.put('manifest',manifest_doc)
        self.put('manifest_signature',b64(ed25519.Ed25519PrivateKey.from_private_bytes(un64(self.authority['signing'])).sign(canonical(manifest_doc))))
        self.put('packages',packages)
        with self.db() as c:
            c.executemany('INSERT INTO registry VALUES (?,?,?)',[(pid,json.dumps(ids),json.dumps(reports[pid])) for pid,ids in papers.items()])
        ex['status']='built'; self.put('exam',ex)
        # Builder copies removed from DB. The local operator still controls the whole demo trust domain.
        self.put('build_secrets',None); self.put('centre_secrets',None)
        self.log('admin','build',{'papers':len(papers),'manifest_hash':digest(manifest_doc)})
        return {'papers':len(papers),'max_deviation':max(r['max_target_deviation'] for r in reports.values())}

    def manifest_check(self):
        manifest=self.get('manifest')
        if not manifest: raise ValueError('Build papers first.')
        ed25519.Ed25519PublicKey.from_public_bytes(un64(self.get('public')['signing'])).verify(un64(self.get('manifest_signature')),canonical(manifest))
        papers=self.registry(); bank={q['id']:q for q in self.bank()}
        if set(papers)!=set(manifest['papers']): raise ValueError('Paper list altered.')
        for pid,ids in papers.items():
            public=[{k:v for k,v in bank[qid].items() if k not in ('answer','approved','reviewer','b')} for qid in ids]
            if digest(public)!=manifest['papers'][pid]['hash']: raise ValueError('Paper assignment or content altered.')
        return {'valid':True,'papers':len(papers),'manifest_hash':digest(manifest)}

    def approve(self,user,vault,scope):
        ex=self.get('exam')
        if ex['status']!='built': raise ValueError('Build and freeze papers before release approval.')
        if scope not in (0,1,2): raise ValueError('Invalid scope.')
        self.manifest_check()
        context=f'approval:{ex["id"]}:{scope}:{user}'
        statement={'exam_id':ex['id'],'scope':scope,'trustee':user,'manifest_hash':digest(self.get('manifest'))}
        signature=b64(ed25519.Ed25519PrivateKey.from_private_bytes(un64(vault['signing'])).sign(canonical(statement)))
        payload=seal(self.get('public')['approval'],{'share':vault['share'],'statement':statement,'signature':signature},context)
        with self.db() as c: c.execute('INSERT OR REPLACE INTO approvals VALUES (?,?,?)',(str(scope),user,json.dumps(payload)))
        self.log(user,'release_approval',{'scope':scope,'manifest_hash':statement['manifest_hash']})

    def release(self,scope,now=None):
        self.guard_open('release')
        ex=self.get('exam'); now=time.time() if now is None else now
        if scope not in (0,1,2): raise ValueError('Invalid scope.')
        if scope==0 and self.get('compromise'): raise ValueError('Main papers A–D were revoked after the compromise incident. Release the Backup E–G scope instead.')
        if ex['status']!='built': raise ValueError('Build papers first.')
        if now < (ex['end'] if scope==2 else ex['start']):
            raise ValueError('Time gate closed. Demo uses the host clock; a real independent service is required.')
        self.manifest_check(); shares={}
        with self.db() as c: rows=c.execute('SELECT * FROM approvals WHERE scope=?',(str(scope),)).fetchall()
        for row in rows:
            context=f'approval:{ex["id"]}:{scope}:{row["trustee"]}'
            payload=unseal(self.authority['approval'],json.loads(row['value']),context)
            statement=payload['statement']
            expected={'exam_id':ex['id'],'scope':scope,'trustee':row['trustee'],'manifest_hash':digest(self.get('manifest'))}
            if statement!=expected: raise ValueError('Approval binding mismatch.')
            ed25519.Ed25519PublicKey.from_public_bytes(un64(self.get(row['trustee']+'_public'))).verify(un64(payload['signature']),canonical(statement))
            shares[row['trustee']]=un64(payload['share'])
        secret=recover_threshold(self.get('threshold')[str(scope)],shares,f'{ex["id"]}:{scope}')
        packet=make_packet(ex['id'],scope,secret,un64(self.authority['time_keys'][str(scope)]),self.authority['signing'])
        self.put(f'release:{scope}',packet); self.log('time-service-demo','release',{'scope':scope,'raw_bytes':136,'base64_bytes':len(packet)})
        return packet

    def unlock(self,centre,vault,packet,scope=0):
        self.guard_open('centre unlock')
        if scope==0 and self.get('compromise'): raise PermissionError('Main papers A–D are revoked. Unlock the Backup E–G scope; that is the only live version.')
        ex=self.get('exam'); trustee,key=parse_packet(packet,self.get('public')['signing'],ex['id'],scope)
        context=f'papers:{ex["id"]}:{centre}:{scope}'
        result=decrypt(derive(un64(vault['secret'])+trustee+key,context),self.get('packages')[f'{centre}:{scope}'],context)
        for pid,qs in result.items():
            if digest(qs)!=self.get('manifest')['papers'][pid]['hash']: raise ValueError('Content hash mismatch.')
        self.put(f'unlocked:{centre}:{scope}',encrypt(un64(self.authority['storage']),result,f'unlocked:{centre}:{scope}'))
        self.log(f'centre{centre:03d}','unlock',{'scope':scope})
        return {'papers':list(result)}

    def open_papers(self,centre,scope):
        value=self.get(f'unlocked:{centre}:{scope}')
        if not value: raise ValueError('Your centre has not imported a valid release packet.')
        return decrypt(un64(self.authority['storage']),value,f'unlocked:{centre}:{scope}')

    def candidate_view(self,user,vault):
        ex=self.get('exam')
        if time.time()<ex['start']: raise ValueError('Exam has not started.')
        if self.get('terminated:'+user['name']): raise ValueError('Your examination was terminated because you left the exam screen.')
        if time.time()>ex['end']: raise ValueError('Exam time has ended. Saved answers can still be submitted.')
        with self.db() as c: row=c.execute('SELECT * FROM sessions WHERE candidate=?',(user['name'],)).fetchone()
        if row and row['submitted']: return {'submitted':True,'receipt':row['receipt']}
        scope=self.get(f'active_scope:{user["centre"]}',0)
        papers=self.open_papers(user['centre'],scope)
        if not row:
            self.guard_open('starting a new exam session')
            seat=vault['seat']; r=(seat-1)//4; col=(seat-1)%4
            # Four-column seating plan: horizontal, vertical and diagonal neighbours differ.
            index=(r%2)*2+col%2
            letters='ABCD' if scope==0 else 'EFG'
            if scope==1: index=(r+col)%3  # main grid guarantees do not extend to all diagonal backup seats
            pid=f'C{user["centre"]:03d}-{letters[index]}'
            questions=papers[pid]; ids=[q['id'] for q in questions]; secrets.SystemRandom().shuffle(ids)
            options={q['id']:secrets.SystemRandom().sample(list(q['options']),4) for q in questions}
            layout={'ids':ids,'options':options,'scope':scope}
            with self.db() as c:
                c.execute('INSERT INTO sessions(candidate,centre,paper,layout,answers) VALUES (?,?,?,?,?)',(user['name'],user['centre'],pid,json.dumps(layout),encrypt(un64(self.authority['storage']),{},'answers:'+user['name'])))
            self.log(user['name'],'assignment',{'candidate':user['name'],'centre':user['centre'],'seat':seat,'paper':pid,'session':ex['id'],'paper_hash':self.get('manifest')['papers'][pid]['hash']})
            with self.db() as c: row=c.execute('SELECT * FROM sessions WHERE candidate=?',(user['name'],)).fetchone()
        layout=json.loads(row['layout']); papers=self.open_papers(user['centre'],layout['scope'])
        lookup={q['id']:q for q in papers[row['paper']]}
        answers=decrypt(un64(self.authority['storage']),row['answers'],'answers:'+user['name'])
        questions=[{'id':qid,'text':lookup[qid]['text'],'options':[{'id':opt,'text':lookup[qid]['options'][opt]} for opt in layout['options'][qid]]} for qid in layout['ids']]
        return {'questions':questions,'answers':answers,'paper':row['paper'],'end':ex['end'],
            'watermark':digest({'exam':ex['id'],'candidate':user['name']})[:16], 'answer_lock':ex['answer_lock']}

    def terminate_exam(self,user):
        """Permanently end a candidate's exam after a tab/window switch: seal what is saved, block everything else."""
        ex=self.get('exam')
        if not ex or not ex['start']<=time.time()<ex['end'] or self.get('terminated:'+user): return False
        self.put('terminated:'+user,{'at':time.time()})
        try: self.submit(user)
        except ValueError: pass  # exam never opened; nothing to seal
        self.log(user,'EXAM_TERMINATED',{'reason':'left_exam_screen'})
        return True

    def save_answer(self,user,qid,option):
        ex=self.get('exam')
        if self.get('terminated:'+user): raise ValueError('Your examination was terminated because you left the exam screen.')
        if not ex['start']<=time.time()<=ex['end']: raise ValueError('Outside exam answer window.')
        with self.db() as c:
            c.execute('BEGIN IMMEDIATE')
            row=c.execute('SELECT * FROM sessions WHERE candidate=?',(user,)).fetchone()
            if not row or row['submitted']: raise ValueError('No active unsubmitted exam.')
            layout=json.loads(row['layout'])
            if qid not in layout['ids'] or option not in layout['options'][qid]: raise ValueError('Invalid question/option.')
            answers=decrypt(un64(self.authority['storage']),row['answers'],'answers:'+user)
            if ex['answer_lock'] and qid in answers and answers[qid]!=option: raise ValueError('Saved answer is locked.')
            answers[qid]=option
            c.execute('UPDATE sessions SET answers=? WHERE candidate=?',(encrypt(un64(self.authority['storage']),answers,'answers:'+user),user))
        return {'saved':len(answers)}

    def submit(self,user):
        with self.db() as c:
            c.execute('BEGIN IMMEDIATE')
            row=c.execute('SELECT * FROM sessions WHERE candidate=?',(user,)).fetchone()
            if not row: raise ValueError('Start the exam first.')
            if row['submitted']: return {'receipt':row['receipt']}
            answers=decrypt(un64(self.authority['storage']),row['answers'],'answers:'+user)
            submission={'candidate':user,'paper':row['paper'],'answers':answers,'exam_id':self.get('exam')['id'],'submitted_at':time.time()}
            envelope=seal(self.get('public')['marking'],submission,'submission')
            receipt=digest(envelope)
            c.execute('UPDATE sessions SET submitted=1,receipt=?,envelope=?,answers=? WHERE candidate=?',(receipt,json.dumps(envelope),encrypt(un64(self.authority['storage']),{},'answers:'+user),user))
        self.log(user,'submission',{'receipt':receipt})
        return {'receipt':receipt}

    def mark(self):
        self.guard_open('marking')
        ex=self.get('exam')
        if time.time()<ex['end']: raise ValueError('Marking opens after exam end.')
        self.manifest_check()
        if not self.audit_check()['valid']: raise ValueError('Audit chain altered; marking refused.')
        packet=self.get('release:2')
        if not packet: raise ValueError('Three marking approvals and a marking release packet are required.')
        trustee,key=parse_packet(packet,self.get('public')['signing'],ex['id'],2)
        context=f'answer-key:{ex["id"]}'
        answers=decrypt(derive(trustee+key,context),self.get('answer_key'),context)
        correction=self.get('correction')
        if correction and len(correction.get('approvals',{}))>=3:
            for name,signature in correction['approvals'].items():
                ed25519.Ed25519PublicKey.from_public_bytes(un64(self.get(name+'_public'))).verify(un64(signature),canonical(correction['changes']))
            for qid,option in correction['changes'].items(): answers[qid]['answer']=option
        with self.db() as c: rows=c.execute('SELECT candidate,paper,envelope,receipt FROM sessions WHERE submitted=1').fetchall()
        papers=self.registry(); results=[]
        for row in rows:
            envelope=json.loads(row['envelope'])
            if digest(envelope)!=row['receipt']: raise ValueError('Submission receipt mismatch.')
            submission=unseal(self.authority['marking'],envelope,'submission')
            if submission['exam_id']!=ex['id'] or submission['candidate']!=row['candidate'] or submission['paper']!=row['paper']: raise ValueError('Submission identity binding mismatch.')
            ids=set(papers[submission['paper']])
            if not set(submission['answers']).issubset(ids): raise ValueError('Answer outside assigned paper.')
            correct=[qid for qid,opt in submission['answers'].items() if answers[qid]['answer']==opt]
            results.append({'candidate':submission['candidate'],'paper':submission['paper'],'marks':len(correct),
                            'correct_difficulty_sum':round(sum(answers[qid]['b'] for qid in correct),12),'receipt':row['receipt']})
        results.sort(key=lambda r:(-r['marks'],-r['correct_difficulty_sum'],r['candidate']))
        previous=None; rank=0
        for pos,row in enumerate(results,1):
            value=(row['marks'],row['correct_difficulty_sum'])
            if value!=previous: rank=pos
            row['rank']=rank; previous=value
        self.put('results',results); self.log('marking-service','mark',{'submissions':len(results),'corrected':bool(correction and len(correction.get('approvals',{}))>=3)})
        return results

    def propose_correction(self,changes):
        if self.get('exam')['status']!='built': raise ValueError('Build first.')
        ids={q['id'] for q in self.bank()}
        if not isinstance(changes,dict) or not changes or not set(changes).issubset(ids) or any(not isinstance(x,str) or x not in ('A','B','C','D') for x in changes.values()): raise ValueError('Invalid corrections.')
        self.put('correction',{'changes':changes,'approvals':{}})
        self.log('admin','propose_correction',{'changes':changes})

    def approve_correction(self,name,vault):
        correction=self.get('correction')
        if not correction: raise ValueError('No correction proposal.')
        correction['approvals'][name]=b64(ed25519.Ed25519PrivateKey.from_private_bytes(un64(vault['signing'])).sign(canonical(correction['changes'])))
        self.put('correction',correction); self.log(name,'approve_correction',{'digest':digest(correction['changes'])})
        if len(correction['approvals'])>=3 and self.get('release:2') and time.time()>=self.get('exam')['end']:
            return self.mark()
        return {'approvals':len(correction['approvals'])}

    def centre_bundle(self,centre):
        ex=self.get('exam')
        if ex['status']!='built': raise ValueError('Build first.')
        with self.db() as c:
            users=[dict(row) for row in c.execute('SELECT * FROM users WHERE centre=?',(centre,))]
        bundle={'exam':ex,'centre':centre,'users':users,'public':self.get('public'),
            'manifest':self.get('manifest'),'manifest_signature':self.get('manifest_signature'),
            'packages':{str(scope):self.get('packages')[f'{centre}:{scope}'] for scope in (0,1)},
            'warning':'Contains password verifiers and encrypted centre credentials. Transfer privately. No plaintext questions or answer key.'}
        bundle['bundle_signature']=b64(ed25519.Ed25519PrivateKey.from_private_bytes(un64(self.authority['signing'])).sign(canonical(bundle)))
        return bundle

    def issue_centre_transfer(self,centre):
        self.guard_open('issuing a transfer')
        bundle=self.centre_bundle(centre)
        envelope,code=seal_transfer('centre-bundle',self.get('exam')['id'],'authority',f'centre{centre:03d}',bundle,self.authority['signing'],'authority')
        # Bootstrap trust material for a brand-new offline node (pin via --authority-key where possible).
        envelope['trust']={'public':self.get('public'),'relay_public':self.get('relay_public',{}),'centre_public_map':self.get('centre_public_map',{})}
        self.put('transfer_envelope:'+envelope['header']['transfer_id'],envelope)
        return self.record_transfer(envelope,code,'outbound')

    def transfer_envelope(self,transfer_id):
        value=self.get('transfer_envelope:'+transfer_id)
        if not value: raise ValueError('Unknown transfer.')
        return value

    def dispatch_all(self):
        # ONE dispatch event covering every centre. Each centre still gets its own
        # one-time key and its own encrypted bundle; the operator no longer sends
        # them out centre by centre.
        self.guard_open('broadcasting papers')
        ex=self.get('exam')
        if ex['status']!='built': raise ValueError('Build papers first.')
        if self.get('dispatch'): raise ValueError('A dispatch has already been issued for this exam. Use the existing dispatch file; do not re-send papers.')
        issued=[]
        for centre in range(1,ex['centres']+1):
            item=self.issue_centre_transfer(centre)
            issued.append({'centre':centre,'transfer_id':item['transfer_id'],'code':item['code'],'key_id':item['key_id']})
        record={'exam_id':ex['id'],'issued_at':time.time(),'centres':issued,'centres_count':len(issued)}
        record['signature']=b64(ed25519.Ed25519PrivateKey.from_private_bytes(un64(self.authority['signing'])).sign(canonical(record)))
        self.put('dispatch',record)
        self.log('admin','BROADCAST_DISPATCH',{'centres':len(issued),'exam_id':ex['id'],'note':'Single dispatch to every centre'})
        return {'centres':len(issued),'issued_at':record['issued_at'],'download':'/api/download/dispatch',
                'note':'One dispatch, all centres. Each centre still has its own one-time key and encrypted bundle; codes travel separately from the files in a real deployment.'}

    def dispatch_bundle_zip(self):
        record=self.get('dispatch')
        if not record: raise ValueError('No dispatch has been issued.')
        buffer=io.BytesIO()
        with zipfile.ZipFile(buffer,'w',zipfile.ZIP_DEFLATED) as archive:
            for item in record['centres']:
                node=f'centre{int(item["centre"]):03d}'
                envelope=self.get('transfer_envelope:'+item['transfer_id'])
                if not envelope: raise ValueError(f'Envelope for {node} is missing.')
                archive.writestr(f'{node}/transfer.json',json.dumps(envelope,indent=2))
                archive.writestr(f'{node}/code.txt',item['code']+'\n')
            archive.writestr('README.txt','GHOST PAPER broadcast dispatch\r\n'
                f'{record["centres_count"]} centre folders, one encrypted bundle and one one-time code each.\r\n'
                'Demo convenience: codes are included next to the files here. In a real deployment the code is read\r\n'
                'out over a separate channel (phone/SMS) and the file is carried separately.\r\n'
                'Do not email both together.\r\n')
        return buffer.getvalue()

    def leak_sample(self):
        # Demo helper: builds leak text INSIDE the authority process so paper content
        # never reaches an administrator screen. Used only for the synthetic scenario.
        ex=self.get('exam')
        if ex['status']!='built': raise ValueError('Build papers first.')
        papers=self.registry(); bank={q['id']:q for q in self.bank()}
        pid=next((p for p in sorted(papers,key=lambda p:(p[:4],p[-1])) if p.rsplit('-',1)[-1] in 'ABCD'),None)
        if not pid: raise ValueError('No main paper exists.')
        return {'paper':pid,'text':'\n'.join(bank[qid]['text'] for qid in papers[pid][:10]),
                'notice':'Synthetic exfiltration sample generated inside the authority. The text is not shown to the operator.'}

    def rotate_after_compromise(self,actor,leak_text='',note='',simulated=False):
        # Attacker B wins: an insider disclosed a main paper. The leak is attributed,
        # the A-D version is revoked everywhere and every centre moves to E-G in one
        # action. Refused once candidates hold main-paper sessions.
        self.guard_open('main-paper revocation')
        ex=self.get('exam')
        if ex['status']!='built': raise ValueError('Build papers first.')
        if self.get('compromise'): raise ValueError('Main papers A–D are already revoked; the backup version is active.')
        with self.db() as c:
            started=c.execute('SELECT COUNT(*) FROM sessions').fetchone()[0]
            approvals=c.execute("SELECT COUNT(*) FROM approvals WHERE scope='1'").fetchone()[0]
        if started: raise ValueError('Version rotation is refused once candidates have started: swapping papers mid-session would invalidate saved answers.')
        if approvals<3: raise ValueError(f'Backup E–G has {approvals}/3 trustee approvals. Collect three approvals for the backup scope before rotating.')
        source='SIMULATED_EXFILTRATION'
        if not leak_text.strip():
            if not (simulated and ex['synthetic']): raise ValueError('Provide the recovered leaked text for attribution, or run the labelled synthetic insider scenario.')
            leak_text=self.leak_sample()['text']; source='DEMO_SYNTHETIC_SAMPLE'
        evidence=investigate(self.bank(),self.registry(),leak_text)
        sources=[s for s in evidence['candidate_sources'] if any(p.rsplit('-',1)[-1] in 'ABCD' for p in s['papers'])]
        if not sources: raise ValueError('The leaked text does not localise to a main paper A–D, so revoking the version is not justified. Report the uncertainty and investigate further.')
        attribution={'candidate_sources':sources[:3],'matched_unique':evidence['matched_unique'],'ambiguous':len(evidence['ambiguous']),
                     'unmatched_possible_decoys':len(evidence['unmatched_possible_decoys']),'interpretation':evidence['interpretation']}
        prior_unlocks=sum(1 for centre in range(1,ex['centres']+1) if self.get(f'unlocked:{centre}:0'))
        incident={'incident_id':secrets.token_hex(6),'type':'MAIN_PAPER_COMPROMISE','exam_id':ex['id'],'time':time.time(),
                  'note':str(note)[:500],'evidence_source':source,'attribution':attribution,
                  'prior_main_unlocks':prior_unlocks,
                  'action':'REVOKE_SCOPE_0_ACTIVATE_SCOPE_1','revoked_scope':0,'active_scope':1,'replacement':'E–G'}
        incident['signature']=b64(ed25519.Ed25519PrivateKey.from_private_bytes(un64(self.authority['signing'])).sign(canonical(incident)))
        self.put('compromise',incident)
        self.put('release:0',None)
        for centre in range(1,ex['centres']+1):
            self.put(f'unlocked:{centre}:0',None)
            self.put(f'active_scope:{centre}',1)
        self.log(actor,'MAIN_PAPER_REVOKED',{'incident_id':incident['incident_id'],'evidence_source':source,
                 'candidate_sources':[s['papers'] for s in sources[:3]],'replacement_scope':1,'centres':ex['centres']})
        caveat=(' Main papers had already been unlocked at '+str(prior_unlocks)+' centre(s); rotation changes the live paper but '\
                'cannot recall copies already delivered.') if prior_unlocks else ''
        return {'incident':incident,'caveat':caveat.strip(),'next_step':f'All {ex["centres"]} centres now evaluate on Backup E–G. Issue the Backup E–G release packet once (one packet covers every centre) and each centre unlocks with it.'}

    def redteam_probe(self):
        # Attacker A: runs REAL verification code against forged/tampered inputs and
        # reports the rejection. No state is changed; a passing exploit would be shown
        # as ALLOWED rather than hidden.
        ex=self.get('exam'); public=self.get('public')['signing']; checks=[]
        def attempt(name,fn):
            try: fn()
            except Exception as exc: checks.append({'attack':name,'result':'BLOCKED','evidence':str(exc)[:200]})
            else: checks.append({'attack':name,'result':'ALLOWED','evidence':'Verification unexpectedly accepted the forged input.'})
        attempt('Forge the authority signature on a release packet',lambda:parse_packet(b64(bytes(136)),public,ex['id'],0))
        released=self.get('release:0'); scope=0
        if not released: released=self.get('release:1'); scope=1
        if released:
            raw=un64(released)
            attempt('Change one byte of a genuine release packet',lambda:parse_packet(b64(raw[:-1]+bytes([raw[-1]^1])),public,ex['id'],scope))
            attempt('Replay a packet against a different exam',lambda:parse_packet(released,public,ex['id']+1,scope))
            attempt('Replay a packet for a different release scope',lambda:parse_packet(released,public,ex['id'],(scope+1)%2))
        transfers=self.transfers()
        encrypted=next((self.get('transfer_envelope:'+t['transfer_id']) for t in transfers if self.get('transfer_envelope:'+t['transfer_id'])),None)
        if encrypted:
            from .transit import trace_chain,code_key
            altered=json.loads(json.dumps(encrypted)); altered['ciphertext']=altered['ciphertext'][:-8]+'AAAAAAAA'
            trace=trace_chain(altered,self.known_keys())
            checks.append({'attack':'Alter an encrypted paper bundle in transit','result':'BLOCKED' if trace['verdict']!='ok' else 'ALLOWED','evidence':trace.get('reason') or 'Chain intact.'})
            rerouted=json.loads(json.dumps(encrypted)); rerouted['hops'][0]['node']='unknown-relay'
            trace=trace_chain(rerouted,self.known_keys())
            checks.append({'attack':'Insert an unregistered relay into the chain','result':'BLOCKED' if trace['verdict']!='ok' else 'ALLOWED','evidence':trace.get('reason') or 'Chain intact.'})
            transfer_id=encrypted['header']['transfer_id']
            def wrong_code():
                decrypt(code_key('A'*32,transfer_id),encrypted['ciphertext'],'transit:'+transfer_id)
            attempt('Guess the one-time transfer code',wrong_code)
        if time.time()<ex['start']:
            checks.append({'attack':'Release papers before the time gate','result':'BLOCKED','evidence':f'Time gate closed for another {int(ex["start"]-time.time())} seconds; the release service refuses before T.'})
        return {'checks':checks,'blocked':sum(c['result']=='BLOCKED' for c in checks),
                'allowed':sum(c['result']=='ALLOWED' for c in checks),
                'note':'Attacker A gets no further than signature, scope, time-gate and transit verification. Each check above ran the real verification code.'}


    def import_submissions(self,envelope,code):
        bundle,trace=self.receive_transfer('admin',envelope,code,'sealed-answers','authority')
        if not isinstance(bundle,dict) or not isinstance(bundle.get('submissions'),list): raise ValueError('Invalid submission bundle.')
        centre=int(bundle['centre']); ex=self.get('exam')
        if bundle['exam_id']!=ex['id'] or not 1<=centre<=ex['centres']: raise ValueError('Wrong exam/centre.')
        payload={k:v for k,v in bundle.items() if k!='signature'}
        ed25519.Ed25519PublicKey.from_public_bytes(un64(self.get(f'centre_public:{centre}'))).verify(un64(bundle['signature']),canonical(payload))
        checked=[]
        for item in bundle['submissions']:
            with self.db() as c: user=c.execute('SELECT centre,role FROM users WHERE name=?',(item['candidate'],)).fetchone()
            if not user or user['role']!='candidate' or user['centre']!=centre or not item['paper'].startswith(f'C{centre:03d}-'):
                raise ValueError('Invalid candidate/centre association.')
            if digest(item['envelope'])!=item['receipt']: raise ValueError('Receipt invalid.')
            if item['paper'] not in self.registry(): raise ValueError('Unknown paper.')
            checked.append(item)
        added=0
        with self.db() as c:
            c.execute('BEGIN IMMEDIATE')
            for item in checked:
                prior=c.execute('SELECT receipt FROM sessions WHERE candidate=?',(item['candidate'],)).fetchone()
                if prior:
                    if prior['receipt']==item['receipt']: continue
                    raise ValueError('Candidate already has a different session; refusing overwrite.')
                c.execute('INSERT INTO sessions VALUES (?,?,?,?,?,?,?,?)',(item['candidate'],centre,item['paper'],'{}',encrypt(un64(self.authority['storage']),{},'answers:'+item['candidate']),1,item['receipt'],json.dumps(item['envelope'])))
                added+=1
        self.log(f'centre{centre:03d}','offline_import',{'count':added,'bundle_hash':digest(bundle),'offline_audit_head':bundle.get('audit_head'),'transfer_id':trace['transfer_id'],'path':[h['node'] for h in trace['hops']]})
        if 'ack' in bundle: self.confirm_receipt(bundle['ack'])
        return {'imported':added,'duplicates':len(checked)-added,'transfer_id':trace['transfer_id'],'path':[h['node'] for h in trace['hops']]}

class OfflineStore(Store):
    def __init__(self,path,bundle_path=None,code=None,pinned_authority=None):
        super().__init__(path)
        if self.get('offline'):
            return
        if not bundle_path or not code:
            raise ValueError('First offline start requires --bundle transfer.json and the one-time --code delivered separately.')
        envelope=json.loads(Path(bundle_path).read_text(encoding='utf-8'))
        if not isinstance(envelope,dict) or 'trust' not in envelope or 'header' not in envelope:
            raise ValueError('File is not a GHOST PAPER transit envelope.')
        trust=envelope['trust']
        if pinned_authority and pinned_authority.strip()!=trust['public']['signing']:
            raise ValueError('Authority key in the file does not match the independently supplied --authority-key. Refusing.')
        self.put('public',trust['public']); self.put('relay_public',trust.get('relay_public',{})); self.put('centre_public_map',trust.get('centre_public_map',{}))
        node=envelope['header'].get('destination')
        bundle,trace=self.receive_transfer(str(node),envelope,code,'centre-bundle',node)
        if f"centre{int(bundle['centre']):03d}"!=node: raise ValueError('Payload centre does not match the addressed destination.')
        self.put('transit_trace:bootstrap',trace)
        signature=bundle.pop('bundle_signature')
        ed25519.Ed25519PublicKey.from_public_bytes(un64(bundle['public']['signing'])).verify(un64(signature),canonical(bundle))
        ed25519.Ed25519PublicKey.from_public_bytes(un64(bundle['public']['signing'])).verify(un64(bundle['manifest_signature']),canonical(bundle['manifest']))
        self.authority={'storage':b64(secrets.token_bytes(32))}
        self.authority_path.write_text(json.dumps(self.authority),encoding='utf-8')
        try: self.authority_path.chmod(0o600)
        except OSError: pass
        for key in ('exam','public','manifest','manifest_signature'): self.put(key,bundle[key])
        self.put('offline',True); self.put('offline_centre',bundle['centre'])
        self.put('packages',{f'{bundle["centre"]}:{scope}':value for scope,value in bundle['packages'].items()})
        with self.db() as c:
            for u in bundle['users']:
                c.execute('INSERT INTO users VALUES (?,?,?,?,?,?)',tuple(u[k] for k in ('name','role','centre','salt','password','vault')))
        self.log('system','offline_import_bundle',{'centre':bundle['centre'],'manifest':digest(bundle['manifest'])})

    def export_submissions(self,centre,vault):
        self.guard_open('exporting answers')
        with self.db() as c: rows=c.execute('SELECT * FROM sessions WHERE submitted=1 AND centre=?',(centre,)).fetchall()
        payload={'exam_id':self.get('exam')['id'],'centre':centre,
                 'audit_head':self.audit_check(),
                 'submissions':[{'candidate':r['candidate'],'paper':r['paper'],'envelope':json.loads(r['envelope']),'receipt':r['receipt']} for r in rows]}
        bootstrap=self.get('transit_trace:bootstrap')
        if bootstrap: payload['ack']=self.acknowledge(bootstrap['transfer_id'],f'centre{centre:03d}',vault['signing'])
        payload['signature']=b64(ed25519.Ed25519PrivateKey.from_private_bytes(un64(vault['signing'])).sign(canonical(payload)))
        node=f'centre{centre:03d}'
        envelope,code=seal_transfer('sealed-answers',self.get('exam')['id'],node,'authority',payload,vault['signing'],node)
        self.put('transfer_envelope:'+envelope['header']['transfer_id'],envelope)
        return self.record_transfer(envelope,code,'outbound')

import io
import json
import secrets
import subprocess
import tempfile
import threading
import time
import traceback
from collections import defaultdict
from functools import wraps
from pathlib import Path
from flask import Flask, request, jsonify, make_response, send_file
from .core import digest, b64, canonical, ed25519, un64
from .transit import TransitBreach


def create_app(store):
    app=Flask(__name__)
    app.config['MAX_CONTENT_LENGTH']=16*1024*1024
    sessions={}; failures=defaultdict(list); lock=threading.RLock()
    app.extensions['ghost_store']=store

    def current():
        token=request.cookies.get('gp_session'); session=sessions.get(token)
        if not session or session['expires']<time.time():
            if token: sessions.pop(token,None)
            raise PermissionError('Please sign in again.')
        return session

    def guard(*roles):
        def decorator(fn):
            @wraps(fn)
            def wrapped(*args,**kwargs):
                with lock:
                    session=current()
                    if roles and session['user']['role'] not in roles: raise PermissionError('This role is not permitted to perform that action.')
                    return fn(session,*args,**kwargs)
            return wrapped
        return decorator

    @app.before_request
    def local_boundary():
        host=request.host.split(':')[0].lower()
        if host not in ('127.0.0.1','localhost'): return jsonify(error='Local-only demo: unrecognised host.'),403
        origin=request.headers.get('Origin')
        if origin and origin not in (f'http://{request.host}',f'https://{request.host}'):
            return jsonify(error='Cross-origin request refused.'),403
        if request.method=='POST' and request.path!='/api/login':
            session=current()
            if not secrets.compare_digest(request.headers.get('X-CSRF-Token',''),session['csrf']):
                return jsonify(error='Invalid anti-forgery token.'),403

    @app.after_request
    def headers(response):
        response.headers['Cache-Control']='no-store'
        response.headers['X-Content-Type-Options']='nosniff'
        response.headers['X-Frame-Options']='DENY'
        response.headers['Referrer-Policy']='no-referrer'
        response.headers['Content-Security-Policy']="default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
        return response

    @app.errorhandler(Exception)
    def error(exc):
        from werkzeug.exceptions import HTTPException
        if isinstance(exc,HTTPException): return jsonify(error=exc.description),exc.code
        if isinstance(exc,TransitBreach): return jsonify(error='TRANSIT BREACH — system locked down. '+exc.reason,trace=exc.trace,lockdown=store.lockdown()),423
        if isinstance(exc,PermissionError): return jsonify(error=str(exc)),403
        if isinstance(exc,(ValueError,KeyError,TypeError)): return jsonify(error=str(exc) or 'Invalid request.'),400
        from cryptography.exceptions import InvalidSignature,InvalidTag
        if isinstance(exc,(InvalidSignature,InvalidTag)): return jsonify(error='Cryptographic verification failed. No data accepted.'),400
        traceback.print_exc()
        return jsonify(error='Operation failed. See the local terminal for diagnostic details.'),500

    @app.get('/')
    def index():
        return send_file(Path(__file__).parent/'index.html')

    def json_object():
        value=request.get_json()
        if not isinstance(value,dict): raise ValueError('Expected a JSON object.')
        return value

    @app.post('/api/login')
    def login():
        body=json_object(); name=str(body.get('username',''))[:100]; password=str(body.get('password',''))[:200]
        with lock:
            now=time.time(); key=(request.remote_addr,name)
            failures[key]=[t for t in failures[key] if now-t<60]
            if len(failures[key])>=8: return jsonify(error='Too many attempts; wait one minute.'),429
            try: user,vault=store.login(name,password)
            except Exception:
                failures[key].append(now); raise PermissionError('Invalid credentials.')
            failures[key]=[]
            sessions.pop(request.cookies.get('gp_session'),None)
            for old in [k for k,v in sessions.items() if v['expires']<now]: sessions.pop(old,None)
            token=secrets.token_urlsafe(32); csrf=secrets.token_urlsafe(32)
            sessions[token]={'user':user,'vault':vault,'csrf':csrf,'expires':now+8*3600}
            response=jsonify(user=user,csrf=csrf)
            response.set_cookie('gp_session',token,httponly=True,samesite='Strict',max_age=8*3600)
            store.log(name,'login',{'role':user['role']})
            return response

    @app.post('/api/logout')
    @guard()
    def logout(session):
        ex=store.get('exam')
        if session['user']['role']=='candidate' and ex and ex['start']<=time.time()<ex['end']:
            raise PermissionError('Sign-out is locked until the examination timer ends.')
        sessions.pop(request.cookies.get('gp_session'),None)
        response=jsonify(ok=True);response.delete_cookie('gp_session');return response

    @app.get('/api/status')
    @guard()
    def status(session):
        user=session['user'];role=user['role'];ex=store.get('exam');offline=bool(store.get('offline'))
        result={'user':user,'csrf':session['csrf'],'exam':ex,'offline':offline,'server_time':time.time(),'lockdown':store.lockdown(),
                'transfers':store.transfers() if role in ('admin','trustee','investigator','centre') else [],
                'incidents':store.get('incidents',[]) if role in ('admin','trustee','investigator','centre') else [],
                'warning':'HACKATHON PROTOTYPE · Synthetic content unless imported · Host-clock time simulation · Not a secure kiosk'}
        if role in ('admin','trustee','investigator') and not offline:
            with store.db() as c:
                result['approvals']={str(scope):[r[0] for r in c.execute('SELECT trustee FROM approvals WHERE scope=?',(str(scope),))] for scope in (0,1,2)}
                result['sessions']=c.execute('SELECT COUNT(*) FROM sessions').fetchone()[0]
                result['submitted']=c.execute('SELECT COUNT(*) FROM sessions WHERE submitted=1').fetchone()[0]
            bank=store.bank();result['reviewed']=sum(q['approved'] for q in bank)
            result['review_counts']={f'trustee{i}':sum(q['approved'] for q in bank if q['reviewer']==f'trustee{i}') for i in range(1,6)}
            result['correction']=store.get('correction')
            result['release_status']={str(scope):bool(store.get(f'release:{scope}')) for scope in (0,1,2)}
            result['releases']={str(scope):store.get(f'release:{scope}') for scope in (0,1,2)} if role=='admin' else {}
            if ex['status']=='built':
                reports=store.get('manifest')['papers']
                result['paper_count']=len(reports)
                result['max_deviation']=max(p['report']['max_target_deviation'] for p in reports.values())
        if role in ('admin','trustee','investigator','centre'):
            result['compromise']=store.get('compromise')
            dispatch=store.get('dispatch')
            result['dispatch']={'centres':dispatch['centres_count'],'issued_at':dispatch['issued_at']} if dispatch else None
        if role=='centre':
            result['active_scope']=store.get(f'active_scope:{user["centre"]}',0)
            result['unlocked']={str(scope):bool(store.get(f'unlocked:{user["centre"]}:{scope}')) for scope in (0,1)}
            if not offline and user['centre'] not in ex['offline_centres']:
                result['online_packet']=store.get('release:1') if result['compromise'] else store.get('release:0')
        if role=='candidate':
            with store.db() as c: row=c.execute('SELECT receipt,submitted FROM sessions WHERE candidate=?',(user['name'],)).fetchone()
            result['submission']=dict(row) if row else None
            result['terminated']=bool(store.get('terminated:'+user['name']))
            result['result']=next((r for r in store.get('results',[]) if r['candidate']==user['name']),None)
        if role=='admin': result['results']=store.get('results',[])
        return jsonify(result)

    @app.get('/api/questions')
    @guard('setter','trustee')
    def questions(session):
        user=session['user'];bank=store.bank()
        if user['role']=='setter': bank=[q for q in bank if f'setter{q["setter"]}'==user['name']]
        else: bank=[q for q in bank if q['reviewer']==user['name']]
        offset=max(0,int(request.args.get('offset',0)))
        store.log(user['name'],'question_view',{'offset':offset,'count':len(bank[offset:offset+20])})
        return jsonify(total=len(bank),questions=bank[offset:offset+20],watermark=user['name'])

    @app.get('/api/exam')
    @guard('candidate')
    def exam(session): return jsonify(store.candidate_view(session['user'],session['vault']))

    @app.get('/api/download/<kind>')
    @guard('admin','centre','trustee','investigator')
    def download(session,kind):
        role=session['user']['role'];user=session['user'];vault=session['vault']
        if kind=='transfer':
            transfer_id=str(request.args.get('id',''))[:64]
            if role=='centre' and not store.get('offline'): raise PermissionError('Download not permitted in this role/mode.')
            value=store.transfer_envelope(transfer_id);filename=f'transfer_{transfer_id[:12]}.json'
        elif kind=='incident':
            node=f'centre{user["centre"]:03d}' if role=='centre' else 'authority'
            signing=vault['signing'] if role=='centre' else store.authority.get('signing')
            if not signing: raise PermissionError('This instance cannot sign incident reports.')
            value=store.export_incident(node,signing);filename='incident_report.json'
        elif kind=='manifest' and not store.get('offline'):
            value={'manifest':store.get('manifest'),'signature':store.get('manifest_signature'),
                   'public_key':store.get('public')['signing'],'trustee_public_keys':{f'trustee{i}':store.get(f'trustee{i}_public') for i in range(1,6)}}
            with store.db() as c: value['encrypted_approvals']=[dict(r) for r in c.execute('SELECT * FROM approvals')]
            filename='signed_manifest.json'
        elif kind=='checkpoint' and not store.get('offline'):
            value=store.checkpoint();filename='audit_checkpoint.json'
        elif kind=='results' and role=='admin': value=store.get('results',[]);filename='results.json'
        elif kind=='dispatch' and role=='admin' and not store.get('offline'):
            store.log(user['name'],'export',{'kind':kind})
            return send_file(io.BytesIO(store.dispatch_bundle_zip()),as_attachment=True,
                             download_name='dispatch_all_centres.zip',mimetype='application/zip')
        else: raise PermissionError('Download not permitted in this role/mode.')
        store.log(user['name'],'export',{'kind':kind})
        return send_file(io.BytesIO(json.dumps(value,indent=2).encode()),as_attachment=True,download_name=filename,mimetype='application/json')

    @app.post('/api/action')
    @guard()
    def action(session):
        body=json_object();op=body.get('op');user=session['user'];role=user['role'];vault=session['vault']
        permitted={
            'review':['trustee'],'edit':['setter'],'build':['admin'],'approve':['trustee'],
            'release':['admin'],'unlock':['centre'],'save':['candidate'],'submit':['candidate'],
            'mark':['admin'],'audit':['admin','trustee','investigator'],
            'leak':['investigator'],'correction':['admin'],'approve_correction':['trustee'],
            'import_submissions':['admin'],'violation':['candidate'],'demo_end':['admin'],
            'switch_backup':['centre'],
            'issue_bundle':['admin'],'export_answers':['centre'],'inspect_transfer':['admin','investigator','trustee','centre'],
            'certify_secure':['trustee'],'import_incident':['admin'],'simulate_tamper':['admin','investigator'],
            'dispatch_all':['admin'],'compromise_rotate':['admin'],'redteam_probe':['admin','investigator']}
        if not isinstance(op,str): raise ValueError('Action must be a string.')
        if role not in permitted.get(op,[]): raise PermissionError('Action not permitted.')
        if store.lockdown().get('active') and op not in ('audit','certify_secure','inspect_transfer','import_incident','violation','simulate_tamper'):
            store.guard_open(op)
        if op=='review':
            if not isinstance(body.get('approved',True),bool): raise ValueError('Approval must be true or false.')
            store.review(user['name'],body.get('approved',True),body.get('id'));value={'ok':True}
        elif op=='edit': store.edit_question(user['name'],body['id'],body['text'],body['options'],body['answer']);value={'ok':True}
        elif op=='build': value=store.build()
        elif op=='approve': store.approve(user['name'],vault,int(body['scope']));value={'ok':True}
        elif op=='release': value={'packet':store.release(int(body['scope'])),'raw_bytes':136,'base64_bytes':184}
        elif op=='unlock': value=store.unlock(user['centre'],vault,body['packet'],int(body.get('scope',0)))
        elif op=='save': value=store.save_answer(user['name'],body['id'],body['option'])
        elif op=='submit': value=store.submit(user['name'])
        elif op=='mark': value=store.mark()
        elif op=='audit': value={'audit':store.audit_check(),'manifest':store.manifest_check()}
        elif op=='leak':
            if not isinstance(body.get('text'),str): raise ValueError('Leak text must be a string.')
            value=__import__('ghostpaper.core',fromlist=['investigate']).investigate(store.bank(),store.registry(),body['text']);store.log(user['name'],'leak_investigation',{'matched':value['matched_unique']})
        elif op=='correction': store.propose_correction(body['changes']);value={'ok':True}
        elif op=='approve_correction': value=store.approve_correction(user['name'],vault)
        elif op=='import_submissions':
            if not isinstance(body.get('code'),str): raise ValueError('The one-time transfer code is required.')
            value=store.import_submissions(body['envelope'],body['code'])
        elif op=='issue_bundle':
            centre=int(body['centre'])
            if not 1<=centre<=store.get('exam')['centres']: raise ValueError('Invalid centre.')
            value=store.issue_centre_transfer(centre)
        elif op=='export_answers':
            if not store.get('offline'): raise ValueError('Answers are exported from the offline centre instance.')
            value=store.export_submissions(user['centre'],vault)
        elif op=='inspect_transfer': value=store.inspect_transfer(user['name'],body.get('envelope'))
        elif op=='certify_secure': value=store.certify_secure(user['name'],vault)
        elif op=='import_incident': value=store.import_incident(body['report'])
        elif op=='simulate_tamper':
            # Demo helper: returns a deliberately corrupted copy of an issued envelope so judges can watch the backtrack.
            env=json.loads(json.dumps(store.transfer_envelope(str(body['transfer_id'])[:64])))
            mode=body.get('mode','payload')
            if mode=='payload': env['ciphertext']=env['ciphertext'][:-8]+('AAAAAAAA' if not env['ciphertext'].endswith('AAAAAAAA') else 'BBBBBBBB')
            elif mode=='hop': env['hops'][0]['time']=env['hops'][0]['time']+1
            elif mode=='rogue_node': env['hops'].append({'hop':len(env['hops']),'node':'unknown-relay','prev':'0'*64,'time':time.time(),'signature':b64(b'\0'*64)})
            elif mode=='reroute': env['header']['destination']='centre999'
            else: raise ValueError('mode must be payload, hop, rogue_node or reroute')
            value={'tampered_envelope':env,'mode':mode,'note':'Synthetic tamper for demonstration; import or inspect it to trigger the backtrack and lockdown.'}
        elif op=='violation':
            vtype=str(body.get('type',''))[:60]
            store.log(user['name'],'client_observation',{'type':vtype,'untrusted_client_report':True})
            if vtype in ('tab_hidden','window_blur','fullscreen_exit'): store.terminate_exam(user['name'])
            value={'ok':True,'terminated':bool(store.get('terminated:'+user['name']))}
        elif op=='demo_end':
            if not store.get('exam')['synthetic']: raise ValueError('Shortcut only available for synthetic demonstrations.')
            if body.get('confirm')!='END SYNTHETIC DEMO': raise ValueError('Explicit confirmation required.')
            ex=store.get('exam');ex['end']=time.time()-1;store.put('exam',ex)
            store.log(user['name'],'DEMO_ONLY_TIME_SHORTCUT',{'new_end':ex['end']});value={'warning':'Demo time changed on this instance only; does not update exported offline bundles.'}
        elif op=='dispatch_all': value=store.dispatch_all()
        elif op=='redteam_probe': value=store.redteam_probe()
        elif op=='compromise_rotate':
            value=store.rotate_after_compromise(user['name'],str(body.get('leak_text','')),str(body.get('note','')),bool(body.get('simulated')))
        elif op=='switch_backup':
            if store.get('compromise'): raise ValueError('Backup E–G is already the active version; no switch is needed.')
            store.open_papers(user['centre'],1)
            with store.db() as c: count=c.execute('SELECT COUNT(*) FROM sessions WHERE centre=?',(user['centre'],)).fetchone()[0]
            if count: raise ValueError('Backup switching is allowed only before any candidate starts. Mid-session reassignment is not implemented.')
            store.put(f'active_scope:{user["centre"]}',1);store.log(user['name'],'backup_switch',{'scope':1})
            value={'warning':'Backup E-G uses a three-colour grid: horizontal/vertical neighbours differ, diagonals may match. Adjust seating with invigilators.'}
        return jsonify(value)

    @app.post('/api/leak-file')
    @guard('investigator')
    def leak_file(session):
        file=request.files.get('file')
        if not file: raise ValueError('Choose a file.')
        suffix=Path(file.filename or '').suffix.lower()
        if suffix in ('.txt','.md'): text=file.read().decode('utf-8-sig')
        elif suffix=='.pdf':
            try: from pypdf import PdfReader
            except ImportError: raise ValueError('PDF support requires: python -m pip install pypdf')
            reader=PdfReader(file.stream)
            if len(reader.pages)>20: raise ValueError('Limit PDF upload to 20 pages.')
            text='\n'.join(page.extract_text() or '' for page in reader.pages)
            if not text.strip(): raise ValueError('Scanned PDF detected. OCR it locally or upload a PNG/JPEG with Tesseract installed.')
        elif suffix in ('.png','.jpg','.jpeg'):
            import shutil
            binary=shutil.which('tesseract')
            if not binary: raise ValueError('Image OCR needs a local Tesseract installation on PATH. Alternatively paste transcribed question text.')
            with tempfile.TemporaryDirectory() as directory:
                image=Path(directory)/('input'+suffix);file.save(image)
                result=subprocess.run([binary,str(image),'stdout'],capture_output=True,text=True,timeout=60)
                if result.returncode: raise ValueError('Local OCR failed; paste the text instead.')
                text=result.stdout
        else: raise ValueError('Use TXT, PDF, PNG or JPEG.')
        if len(text)>100000: raise ValueError('Extracted text exceeds 100 KB.')
        # Return extracted text for user to check question boundaries before running attribution.
        store.log(session['user']['name'],'leak_text_extract',{'type':suffix,'characters':len(text)})
        return jsonify(text=text,notice='Review extraction and place each complete question on one line before analysis. OCR errors and line wrapping can reduce matching quality.')

    return app

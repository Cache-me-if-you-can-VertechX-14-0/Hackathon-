"""Run with python -m ghostpaper. Defaults to local central demo."""
import argparse
import csv
import json
import sys
import time
import webbrowser
from pathlib import Path
from .core import Store, OfflineStore, sample_bank, build_papers, validate_bank, investigate


# Optional hook: the desktop app sets this to show the UI in a native window.
LAUNCHER=None


def main():
    parser=argparse.ArgumentParser(description='GHOST PAPER local hackathon prototype')
    parser.add_argument('command',nargs='?',default='serve',choices=['serve','init','offline','benchmark','import-bank','sample-bank','verify-checkpoint','stamp','inspect'])
    parser.add_argument('--data',default='runtime',help='Private runtime folder; NEVER include it in the shared source ZIP.')
    parser.add_argument('--centres',type=int,default=5)
    parser.add_argument('--seats',type=int,default=8)
    parser.add_argument('--delay',type=int,default=180,help='Seconds until exam start when creating a new workspace.')
    parser.add_argument('--duration',type=int,default=5400,help='Exam duration in seconds (default 5400 = 1 h 30 min).')
    parser.add_argument('--port',type=int,default=8765)
    parser.add_argument('--bundle',help='Transit envelope JSON for the offline centre (encrypted; key travels separately)')
    parser.add_argument('--code',help='One-time transfer code delivered over a separate channel')
    parser.add_argument('--authority-key',help='Independently obtained central signing public key (base64) to pin on first offline start')
    parser.add_argument('--node',help='Relay node name for stamp (gateway-A or gateway-B in the demo)')
    parser.add_argument('--file',help='Input JSON for import / checkpoint verification')
    parser.add_argument('--output',help='Output file for benchmark report or sample bank')
    parser.add_argument('--no-browser',action='store_true')
    parser.add_argument('--quick-demo',action='store_true',help='Synthetic demonstration shortcut: approve sample bank and build. Release still needs three trustee logins.')
    parser.add_argument('--checkpoint',help='Previously exported independent signed checkpoint')
    parser.add_argument('--public-key',help='Independently retained Ed25519 public key for checkpoint verification')
    args=parser.parse_args()
    if not 1<=args.port<=65535: parser.error('Invalid port.')
    if args.command=='sample-bank':
        if not args.output: parser.error('sample-bank requires --output FILE.json')
        path=Path(args.output)
        if path.exists(): raise ValueError('Output exists; choose a new filename.')
        path.write_text(json.dumps(sample_bank(),indent=2),encoding='utf-8');print('Wrote explicitly SYNTHETIC question bank:',path);return
    if args.command=='benchmark':
        if not args.output: parser.error('benchmark requires --output FILE.json')
        if Path(args.output).exists(): raise ValueError('Output exists; choose a new filename.')
        bank=sample_bank()
        for q in bank:q['approved']=True
        start=time.perf_counter();papers,reports=build_papers(bank,args.centres)
        score_ranges={str(ability):max(r['expected_scores'][i] for r in reports.values())-min(r['expected_scores'][i] for r in reports.values()) for i,ability in enumerate((-1,0,1))}
        report={'synthetic':True,'centres':args.centres,'papers':len(papers),'questions_per_paper':90,
                'seconds':round(time.perf_counter()-start,3),'max_target_deviation':max(r['max_target_deviation'] for r in reports.values()),
                'global_expected_score_ranges':score_ranges,
                'checks':['unique question IDs per paper','9 per topic','30 per level','maximum 6 per setter','7 disjoint papers within each centre','all paper sets distinct','all expected scores within 0.25 of common target'],
                'limitation':'Paper-generation benchmark only. Not a 500-centre application load test, psychometric validation or security audit.'}
        Path(args.output).write_text(json.dumps(report,indent=2));print(json.dumps(report,indent=2));return
    if args.command=='verify-checkpoint':
        if not args.checkpoint or not args.public_key: parser.error('Provide --checkpoint FILE and independently retained --public-key BASE64')
        from .core import ed25519,un64,canonical
        check=json.loads(Path(args.checkpoint).read_text())
        ed25519.Ed25519PublicKey.from_public_bytes(un64(args.public_key)).verify(un64(check['signature']),canonical(check['checkpoint']))
        store=Store(args.data);checkpoint=check['checkpoint'];old=checkpoint['audit']
        if checkpoint['exam_id']!=store.get('exam')['id']:raise ValueError('Wrong exam checkpoint.')
        current=store.audit_check()
        if not current['valid'] or current['records']<old['records']:raise ValueError('Audit altered or truncated.')
        with store.db() as c: row=c.execute('SELECT hash FROM audit WHERE seq=?',(old['records'],)).fetchone()
        if old['records'] and (not row or row['hash']!=old['head']):raise ValueError('Audit differs from retained checkpoint.')
        print('Signature and retained audit prefix verified. Later records:',current['records']-old['records']);return
    if args.command in ('stamp','inspect'):
        from .transit import stamp, trace_chain
        if not args.file: parser.error('--file transfer.json is required')
        store=Store(args.data)
        envelope=json.loads(Path(args.file).read_text(encoding='utf-8'))
        if args.command=='stamp':
            relays=(store.authority or {}).get('relay_private',{})
            if args.node not in relays: parser.error('--node must be a registered relay with a local key: '+', '.join(relays) )
            stamp(envelope,args.node,relays[args.node])
            Path(args.file).write_text(json.dumps(envelope,indent=2),encoding='utf-8')
            print('Stamped hop',len(envelope['hops'])-1,'as',args.node,'->',args.file);return
        trace=trace_chain(envelope,store.known_keys());print(json.dumps(trace,indent=2));sys.exit(0 if trace['verdict']=='ok' else 2)
    if args.command=='offline':
        store=OfflineStore(args.data,args.bundle,args.code,args.authority_key)
    else:
        store=Store(args.data)
        if args.command=='import-bank':
            if not store.get('exam'):raise ValueError('Initialize a workspace first.')
            if not args.file:parser.error('import-bank requires --file bank.json')
            store.import_bank(json.loads(Path(args.file).read_text(encoding='utf-8-sig')));print('Imported. All 3,000 questions require fresh trustee review.');return
        if not store.get('exam'):
            store.initialize(args.centres,args.seats,args.delay,args.duration)
            print('Workspace created:',Path(args.data).resolve())
        if args.quick_demo:
            if not store.get('exam')['synthetic']:raise ValueError('Quick demo requires synthetic data.')
            if store.get('exam')['status']=='review':
                for i in range(1,6):store.review(f'trustee{i}',True)
                store.log('CLI operator','DEMO_BULK_REVIEW',{'warning':'Synthetic review shortcut, not human validation'})
                print('Synthetic demo build:',store.build())
        if args.command=='init':
            print('Credentials:',(Path(args.data)/'DEMO_CREDENTIALS.csv').resolve());return
    print('\nGHOST PAPER — LOCAL HACKATHON PROTOTYPE')
    print('Not a production exam platform. Host-clock time authority is simulated.')
    print('Never share runtime/, credentials, private keys or centre data in the source ZIP.')
    print('Open http://127.0.0.1:'+str(args.port))
    if not store.get('offline'):print('Credentials:',(Path(args.data)/'DEMO_CREDENTIALS.csv').resolve())
    print('Ctrl+C stops the server. Restart uses saved data and original exam times.')
    from .web import create_app
    app=create_app(store)
    if LAUNCHER is not None:
        LAUNCHER(app,args,store);return
    if not args.no_browser:
        import threading
        threading.Timer(1.5,lambda:webbrowser.open(f'http://127.0.0.1:{args.port}')).start()
    app.run(host='127.0.0.1',port=args.port,debug=False,use_reloader=False,threaded=True)

if __name__=='__main__':
    try:main()
    except KeyboardInterrupt:pass
    except Exception as exc:
        print(f'ERROR: {type(exc).__name__}: {exc}',file=sys.stderr);sys.exit(1)

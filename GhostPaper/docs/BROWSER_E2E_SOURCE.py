import csv,json,subprocess,time,urllib.request,sys,traceback
from pathlib import Path
from playwright.sync_api import sync_playwright
BASE=Path(__file__).resolve().parent
PROJECT=BASE/'GhostPaper'
PY=BASE/'.venv'/'Scripts'/'python.exe'
RUNTIME=BASE/('browser-runtime-'+str(int(time.time())))
PY=Path(r'C:\Users\nitdsan\Downloads\GhostPaper_QA_20261210\.venv\Scripts\python.exe')
PORT=8879
URL=f'http://127.0.0.1:{PORT}'
REPORT=BASE/'browser_report.json'
errors=[];checks=[];proc=None;offline_proc=None

def passed(name):
    checks.append(name);print('PASS:',name,flush=True)

try:
    log=(BASE/'browser_server.log').open('w',encoding='utf-8')
    proc=subprocess.Popen([str(PY),'-m','ghostpaper','--data',str(RUNTIME),'--centres','2','--seats','3','--delay','0','--duration','3600','--quick-demo','--no-browser','--port',str(PORT)],cwd=PROJECT,stdout=log,stderr=log)
    for _ in range(100):
        try:
            with urllib.request.urlopen(URL,timeout=1) as r: assert r.status==200
            break
        except Exception:
            if proc.poll() is not None:raise RuntimeError('Server stopped; inspect browser_server.log')
            time.sleep(.3)
    else:raise RuntimeError('Server startup timeout')
    with (RUNTIME/'DEMO_CREDENTIALS.csv').open() as f:creds={r['username']:r['password'] for r in csv.DictReader(f)}
    with sync_playwright() as pw:
        browser=pw.chromium.launch(channel='msedge',headless=True)
        context=browser.new_context(viewport={'width':1440,'height':1000},accept_downloads=True)
        page=context.new_page();page.on('pageerror',lambda e:errors.append(str(e)))
        page.on('dialog',lambda d:d.accept())
        def login(name):
            page.goto(URL);page.locator('#loginForm').wait_for(state='visible')
            page.locator('#username').fill(name);page.locator('#password').fill(creds[name])
            page.locator('#loginForm button[type=submit]').click()
            page.locator('#workspace').wait_for(state='visible')
            assert page.locator('#identity').inner_text().startswith(name)
        def logout():
            page.get_by_role('button',name='Sign out',exact=True).click()
            page.locator('#loginForm').wait_for(state='visible')
        def ensure_fs(pg):
            if pg.locator('#lockOverlay').is_visible():
                pg.locator('#lockReturn').click();pg.locator('#lockOverlay').wait_for(state='hidden')
        def hard_logout(pg,ctx):
            # locked candidates have no Sign out; the server refuses /api/logout, so the test drops the cookie instead
            ctx.clear_cookies();pg.goto(pg.url.split('#')[0]);pg.locator('#loginForm').wait_for(state='visible')
        def click_action(name):
            with page.expect_response(lambda r:r.url.endswith('/api/action')) as res:
                page.get_by_role('button',name=name,exact=True).click()
            response=res.value; data=response.json()
            assert response.status==200,(name,response.status,data)
            page.wait_for_timeout(150)
            return data
        page.goto(URL);page.locator('#loginForm').wait_for(state='visible')
        assert page.locator('#login').evaluate('(n)=>getComputedStyle(n).display')=='grid'
        for width in (1440,390):
            page.set_viewport_size({'width':width,'height':950})
            assert page.evaluate('document.documentElement.scrollWidth <= window.innerWidth+1'),f'Login overflow {width}'
        page.set_viewport_size({'width':1440,'height':1000})
        page.screenshot(path=str(BASE/'login_desktop.png'),full_page=True)
        passed('Sign-in renders on desktop and 390px mobile without horizontal overflow')
        page.locator('#themeToggle').click();assert page.locator('html').get_attribute('data-theme')=='light'
        page.reload();assert page.locator('html').get_attribute('data-theme')=='light'
        page.locator('#themeToggle').click();passed('Theme persists across reload')
        login('admin');passed('Admin sign-in and dashboard render')
        # Initial existing build is intentionally quick-demo. Negative release should remain visible.
        with page.expect_response(lambda r:r.url.endswith('/api/action')) as res:
            page.get_by_role('button',name='Issue Main A–D packet',exact=True).click()
        assert res.value.status==400
        assert 'three' in page.locator('#toast').inner_text().lower()
        passed('Zero-approval release fails visibly')
        logout()
        for i in (1,2,3):
            login(f'trustee{i}')
            click_action('Approve Main papers');click_action('Approve Marking key');logout()
        passed('Three independent trustee logins approve main and marking scopes')
        login('admin');packet=click_action('Issue Main A–D packet')['packet'];assert len(packet)==184
        card=page.locator('section.card').filter(has=page.get_by_role('heading',name='02 · Release control',exact=True))
        assert packet in card.inner_text()
        for width in (1440,390):
            page.set_viewport_size({'width':width,'height':1000});page.wait_for_timeout(350)
            assert page.evaluate('document.documentElement.scrollWidth <= window.innerWidth+1'),f'Admin overflow {width}'
        page.set_viewport_size({'width':1440,'height':1000})
        page.screenshot(path=str(BASE/'admin_desktop.png'),full_page=True)
        passed('Main release packet appears in correct card; responsive admin layout')
        transfer=page.locator('section.card').filter(has=page.get_by_role('heading',name='03 · Secure transit',exact=True))
        transfer.locator('input[type=number]').fill('2')
        issued=click_action('Issue encrypted bundle (new key)')
        code2=issued['code'];assert len(code2)==32
        assert transfer.locator('.code-box').inner_text().strip()==code2
        bundle_path=BASE/('centre2-'+str(int(time.time()))+'.json')
        with page.expect_download() as dl:
            transfer.get_by_role('link',name='Download encrypted transfer file',exact=True).click()
        dl.value.save_as(str(bundle_path))
        assert code2 not in bundle_path.read_text(encoding='utf-8')
        passed('Admin issues an encrypted bundle with a fresh one-time code shown separately from the file')
        # --- attack demo: rogue relay inserted -> backtrack -> lockdown -> blocked release -> trustees clear ---
        demo=transfer.locator('div').filter(has=page.get_by_role('heading',name='Demo: simulate an attack on a transfer',exact=True)).last
        demo.locator('input').fill(issued['transfer_id'])
        demo.locator('select').select_option('rogue_node')
        click_action('Create tampered copy and trace it')
        page.locator('#lockdownBar').wait_for()
        bad=page.locator('#lockdownBar .trace .node.bad');assert bad.count()>=1
        assert 'unknown-relay' in bad.first.inner_text()
        assert 'Last trusted node: authority' in page.locator('#lockdownBar').inner_text()
        with page.expect_response(lambda r:r.url.endswith('/api/action')) as res:
            page.get_by_role('button',name='Issue Backup E–G packet',exact=True).click()
        assert res.value.status==403 and 'LOCKDOWN' in res.value.json()['error']
        passed('Rogue relay is backtracked to the last trusted node and the system locks down (release blocked)')
        logout()
        for i in (1,2,3):
            login(f'trustee{i}')
            page.get_by_role('heading',name='⛔ Lockdown — certify pathway secured',exact=True).wait_for()
            click_action('I certify the pathway is secured');logout()
        login('admin');assert page.locator('#lockdownBar').count()==0
        passed('Three trustee certifications clear the lockdown')
        # the tampered transfer's key was revoked: issue a fresh one for the real offline node
        transfer=page.locator('section.card').filter(has=page.get_by_role('heading',name='03 · Secure transit',exact=True))
        assert 'revoked' in transfer.inner_text()
        transfer.locator('input[type=number]').fill('2')
        issued=click_action('Issue encrypted bundle (new key)');code2=issued['code']
        with page.expect_download() as dl:
            transfer.locator('.button',has_text='Download encrypted transfer file').last.click()
        dl.value.save_as(str(bundle_path))
        passed('Revoked key visible in ledger; fresh key issued after clearance')
        offline_log=(BASE/'offline_server.log').open('w',encoding='utf-8')
        offline_runtime=BASE/('offline-runtime-'+str(int(time.time())))
        offline_proc=subprocess.Popen([str(PY),'-m','ghostpaper','offline','--data',str(offline_runtime),'--bundle',str(bundle_path),'--code',code2,'--port','8880','--no-browser'],cwd=PROJECT,stdout=offline_log,stderr=offline_log)
        for _ in range(60):
            try:
                with urllib.request.urlopen('http://127.0.0.1:8880/',timeout=1) as r:assert r.status==200
                break
            except Exception:time.sleep(.2)
        else:raise RuntimeError('Offline server failed to start')
        offline_context=browser.new_context(viewport={'width':1280,'height':900},accept_downloads=True)
        off=offline_context.new_page();off.on('pageerror',lambda e:errors.append(str(e)));off.on('dialog',lambda d:d.accept())
        def off_login(name):
            off.goto('http://127.0.0.1:8880/');off.locator('#username').fill(name);off.locator('#password').fill(creds[name]);off.locator('#loginForm button[type=submit]').click();off.locator('#workspace').wait_for(state='visible')
        def off_logout():off.get_by_role('button',name='Sign out',exact=True).click();off.locator('#loginForm').wait_for(state='visible')
        off_login('centre002');off.locator('#content textarea').fill(packet)
        with off.expect_response(lambda r:r.url.endswith('/api/action')) as response:off.get_by_role('button',name='Verify and unlock',exact=True).click()
        assert response.value.status==200;off_logout();off_login('c002s001')
        off.locator('.exam-card').wait_for();ensure_fs(off)
        assert off.get_by_role('button',name='Seal & submit',exact=True).count()==0
        off.locator('.navgrid button',has_text='90').click()
        with off.expect_response(lambda r:r.url.endswith('/api/action') and r.request.post_data_json.get('op')=='submit') as response:off.get_by_role('button',name='Seal & submit',exact=True).click()
        assert response.value.status==200;off.get_by_role('heading',name='Submission sealed',exact=True).wait_for();hard_logout(off,offline_context);off_login('centre002')
        answers_path=BASE/('centre2-answers-'+str(int(time.time()))+'.json')
        with off.expect_response(lambda r:r.url.endswith('/api/action')) as response:off.get_by_role('button',name='Seal answers for transfer (new key)',exact=True).click()
        exported=response.value.json();code3=exported['code'];assert code3!=code2
        with off.expect_download() as dl:off.get_by_role('link',name='Download encrypted answers file',exact=True).click()
        dl.value.save_as(str(answers_path))
        transfer.locator('input[type=file]').first.set_input_files(str(answers_path))
        # wrong code first: refused with strike count, no lockdown (typo != attack)
        codefield=page.locator('#transitCode')
        codefield.fill('WRONGCODEWRONGCODEWRONGCODEWRONGC')
        with page.expect_response(lambda r:r.url.endswith('/api/action') and r.request.post_data_json.get('op')=='import_submissions') as res:
            page.get_by_role('button',name='Verify chain, decrypt and import',exact=True).click()
        assert res.value.status==400 and 'attempt 1 of 3' in res.value.json()['error'],res.value.json()
        assert page.locator('#lockdownBar').count()==0
        passed('Wrong one-time code is refused with a strike count and does not lock the system')
        transfer.locator('input[type=file]').first.set_input_files(str(answers_path))
        codefield.fill(code3)
        imported=click_action('Verify chain, decrypt and import');assert imported['imported']==1 and imported['path']==['centre002'],imported
        assert 'acknowledged' in transfer.inner_text()
        passed('Correct code imports sealed answers; receipt marks the outbound bundle acknowledged')
        offline_context.close();offline_proc.terminate();offline_proc.wait(timeout=10);offline_proc=None;offline_log.close()
        logout();login('centre001')
        page.locator('#content textarea').fill(packet);click_action('Verify and unlock')
        card=page.locator('section.card').filter(has=page.get_by_role('heading',name='Receive & unlock',exact=True))
        assert 'C001-A' in card.inner_text();passed('Centre unlock result appears in correct card')
        logout()
        with page.expect_response(lambda r:r.url.endswith('/api/exam')) as res:
            login('c001s001')
        view=res.value.json();assert res.value.status==200;assert len(view['questions'])==90
        page.locator('.exam-card').wait_for()
        assert page.evaluate("document.body.classList.contains('exam-lock')")
        assert page.get_by_role('button',name='Sign out',exact=True).count()==0
        assert page.locator('#rail').is_hidden() and page.locator('#themeToggle').is_hidden() and page.locator('#stats').is_hidden()
        assert page.get_by_role('button',name='Seal & submit',exact=True).count()==0
        assert 'question 90' in page.locator('.seal-hint').inner_text()
        r=page.evaluate("fetch('/api/logout',{method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':csrf},body:'{}'}).then(r=>r.status)")
        assert r==403
        fs=page.evaluate('Boolean(document.fullscreenElement)')
        if not fs:
            assert page.locator('#lockOverlay').is_visible(),'overlay must cover the exam when not in full screen'
            page.locator('#lockReturn').click();page.wait_for_timeout(400)
            fs=page.evaluate('Boolean(document.fullscreenElement)')
        print('fullscreen in headless Edge:',fs,flush=True)
        if fs:assert page.locator('#lockOverlay').is_hidden()
        assert '⏱' in page.locator('#remaining').inner_text()
        passed('Candidate lands directly in a locked full-screen exam: no sign-out, nav, theme or stats; logout API refused (403); Seal hidden before question 90')
        # Original option A must be correctly mapped regardless of its displayed position.
        with page.expect_response(lambda r:r.url.endswith('/api/action') and r.request.post_data_json.get('op')=='save') as res:
            page.locator('input[type=radio][value=A]').check()
        assert res.value.status==200
        page.locator('[role=progressbar][aria-valuenow="1"]').wait_for()
        with page.expect_response(lambda r:r.url.endswith('/api/action') and r.request.post_data_json.get('op')=='save') as res:
            page.get_by_role('button',name='Next →',exact=True).click()
            page.locator('input[type=radio][value=A]').check()
        assert res.value.status==200
        page.locator('[role=progressbar][aria-valuenow="2"]').wait_for()
        page.reload();page.locator('#workspace').wait_for(state='visible')
        page.locator('[role=progressbar][aria-valuenow="2"]').wait_for()
        print('overlay after reload:',page.locator('#lockOverlay').is_visible(),flush=True);ensure_fs(page);assert page.locator('#lockOverlay').is_hidden() and page.evaluate('Boolean(document.fullscreenElement)');passed('After a reload the exam is only usable in full screen (overlay otherwise)')
        assert page.locator('input[value=A]').is_checked()
        for width in (1440,390):
            page.set_viewport_size({'width':width,'height':1000});page.wait_for_timeout(350)
            assert page.evaluate('document.documentElement.scrollWidth <= window.innerWidth+1'),f'Exam overflow {width}'
        page.screenshot(path=str(BASE/'exam_mobile.png'),full_page=True)
        page.set_viewport_size({'width':1440,'height':1000})
        passed('Candidate saves shuffled options, persists after reload, mobile exam fits')
        ensure_fs(page);page.locator('.navgrid button',has_text='90').click();page.locator('.seal-hint').wait_for(state='detached')
        receipt=click_action('Seal & submit')['receipt'];page.get_by_role('heading',name='Submission sealed',exact=True).wait_for()
        assert receipt in page.locator('#content').inner_text()
        page.locator('#remaining',has_text='remaining').wait_for()
        assert page.get_by_role('button',name='Sign out',exact=True).count()==0 and page.evaluate("document.body.classList.contains('exam-lock')")
        passed('Seal & submit only on question 90; sealed screen stays locked with the timer running')
        hard_logout(page,context)
        login('c001s002');page.locator('.exam-card').wait_for();hard_logout(page,context)
        login('admin');click_action('End synthetic demo now');logout()
        login('c001s002');page.get_by_role('heading',name='Exam time has ended',exact=True).wait_for();click_action('Seal & submit saved answers');logout()
        passed('Candidate can submit saved session after deadline without reopening questions')
        login('admin');click_action('Issue Marking key packet')
        results=click_action('Mark submitted answers');assert results[0]['marks']==2
        marking=page.locator('section.card').filter(has=page.get_by_role('heading',name='05 · Mark & rank',exact=True))
        assert 'c001s001' in marking.inner_text()
        passed('Submission, demo end, key release and marking produce expected 2/90')
        with page.expect_download() as dl:
            page.get_by_role('link',name='Download results',exact=True).click()
        downloaded=Path(dl.value.path());assert json.loads(downloaded.read_text())[0]['marks']==2
        passed('Results download is valid JSON')
        # correction proposal then three signatures, checked in correct card.
        qid=view['questions'][0]['id']
        correction=page.locator('section.card').filter(has=page.get_by_role('heading',name='06 · Key correction',exact=True))
        correction.locator('textarea').fill(json.dumps({qid:'B'}));click_action('Propose correction')
        assert '"ok": true' in correction.inner_text();logout()
        for i in (1,2,3):
            login(f'trustee{i}');click_action('Sign current correction');logout()
        login('admin');click_action('Mark submitted answers')
        with page.expect_download() as dl:page.get_by_role('link',name='Download results',exact=True).click()
        assert json.loads(Path(dl.value.path()).read_text())[0]['marks']==1
        passed('Three trustee correction signatures automatically re-mark to 1/90')
        click_action('Verify audit + manifest');logout()
        login('investigator');page.locator('#content textarea').fill('\n'.join(q['text'] for q in view['questions'][:20]))
        investigation=click_action('Investigate sources');assert investigation['matched_unique']==20
        assert view['paper'] in investigation['candidate_sources'][0]['papers']
        passed('Browser leak investigation attributes a clean 20-question fragment')
        assert not errors,errors
        passed('No uncaught JavaScript page errors during exercised flow')
        context.close();browser.close()
except Exception:
    errors.append(traceback.format_exc());print(errors[-1],flush=True)
finally:
    if offline_proc:
        offline_proc.terminate()
        try:offline_proc.wait(timeout=10)
        except subprocess.TimeoutExpired:offline_proc.kill();offline_proc.wait(timeout=10)
    if proc:
        proc.terminate()
        try:proc.wait(timeout=10)
        except subprocess.TimeoutExpired:proc.kill();proc.wait(timeout=10)
    REPORT.write_text(json.dumps({'checks':checks,'errors':errors,'passed':not errors},indent=2),encoding='utf-8')
    print('REPORT',REPORT,flush=True)
    if errors:sys.exit(1)

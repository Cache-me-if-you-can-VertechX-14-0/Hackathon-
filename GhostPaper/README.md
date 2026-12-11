# GHOST PAPER
## Portable local examination application — hackathon prototype

**Aurora interface v1.5:** Campus Desk-inspired deep-green and lime palette (light by default, dark still available), a full-window locked exam, one broadcast dispatch to every centre, and a hackathon Part 2 adversary panel with leak attribution and A–D → E–G version rotation. See `docs/HACKATHON_PART2.md`.

**Start here:** Extract the entire ZIP, open the `GhostPaper` folder, and double-click **`Start GhostPaper.cmd`** on Windows.

This is a runnable Python application with an included browser dashboard, not just pseudocode or a presentation. It is **not a standalone EXE**, a certified exam system, or a production deployment. Python and dependencies must be installed. No Orcha account is needed.

### Requirements
- Stable Python **3.11, 3.12 or 3.13**, with the Python launcher or `python` available on PATH.
- Windows 10/11 for the supplied launchers. The Python application also supports Linux/macOS via terminal.
- Internet access **during initial dependency installation**. Once installed, the application does not need internet to operate.
- A modern browser. The application binds **only to `127.0.0.1`**. It is not exposed to the LAN or internet.
- Optional: local Tesseract executable on PATH for image OCR. Not bundled. Scanned PDFs must be OCRed separately or converted to images first.

## New in v1.5 — broadcast, adversary simulation, full-window lock
- **Broadcast dispatch:** admin sends the whole paper set to every centre in one action and downloads a ZIP with one folder per centre. Each centre keeps its own one-time key; the operator no longer sends centre by centre.
- **Part 2 attacks:** `07 · Attacker A` runs real forgery/replay/tamper/code-guessing checks that all fail. `08 · Attacker B` attributes a leak to main papers, revokes A–D at every centre and activates E–G in one signed, irreversible rotation. Requires three Backup E–G approvals and no started sessions.
- **Exam view** now fills the whole window with no header, rail, theme switch or tab-day surfaces; tab/window exits stay blocked and logged.
- Run `python -m unittest discover -s tests` — 43 tests pass.

## v1.4 — exam-lock mode
Candidates land straight in a full-screen locked exam (no sign-out/tabs/settings until the 1 h 30 min timer ends; exits are blocked by an overlay and logged), Seal & submit only on question 90, auto-seal at time-up, summary cards removed. See `docs/EXAM_LOCK_MODE.md`.

## New in v1.3 — secure transit
Every transfer of question papers or answers now uses a **fresh one-time key**, carries a **signed hop chain**, and any tamper/misrouting/unknown relay is **backtracked to the last trusted node** and triggers a **system-wide lockdown** that only 3 of 5 trustees can clear. See `docs/SECURE_TRANSIT.md`. The offline-centre start command changed: `offline --bundle transfer.json --code <one-time code>`.

## Verified v1.2 release

26 automated tests passed on Windows/Python 3.13 with current target dependencies. A real headless Microsoft Edge browser completed 15 workflow checks, including a separate offline-centre process and file round trip. CMD and PowerShell launcher initialization passed. See docs/QA_REPORT_v1.2.md. Use `py -3.12` or `py -3.11` in manual commands if that is your installed supported Python.

## 1. Quick start on Windows
1. Right-click the ZIP → **Extract All**. Do not run from inside the compressed ZIP.
2. Open the extracted `GhostPaper` folder.
3. Double-click **Start GhostPaper.cmd**.
4. On first start, the launcher creates `.venv`, installs dependencies, creates five demo centres and eight candidate accounts per centre, and approves/builds the **explicitly synthetic** question bank.
5. The local app opens at **http://127.0.0.1:8765**. Keep the terminal window open.
6. Open **`runtime/DEMO_CREDENTIALS.csv`** locally to obtain account passwords. They are generated uniquely on that laptop, not hardcoded in this ZIP.
7. Sign in as **admin** to view the command centre.

If Python is missing, install Python 3.11/3.12/3.13 using your organisation's approved installation method, then rerun the launcher. Do not disable security controls or bypass PowerShell execution policy. The `.cmd` launcher avoids PowerShell script-policy issues.

### Manual PowerShell commands
```powershell
cd "C:\path\to\GhostPaper"
py -3.13 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m ghostpaper --quick-demo
```
No virtual-environment activation is required. `start.ps1` is an alternative if your normal script policy permits it.

### macOS/Linux
```sh
cd GhostPaper
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -m ghostpaper --quick-demo
```

## 2. Show the complete demo
The default exam starts **three minutes after initialization** and lasts **1 h 30 min**. Restarting uses saved state and the original schedule. Choose a new `--data` folder for a fresh demo; no existing workspace is automatically deleted.

**Roles:**
| Account | Purpose |
|---|---|
| `admin` | Build, releases, transfers, audit, marking, correction proposals. No question-bank viewing endpoint. |
| `trustee1` ... `trustee5` | Assigned question review, signed release approvals, key correction approval |
| `setter1` ... `setter40` | View/edit only own 75 questions, before freezing |
| `centre001` ... `centre005` | Unlock only own centre; transfer encrypted bundles |
| `c001s001` ... `c005s008` | Candidate centre/seat accounts |
| `investigator` | Leak-text extraction, approximate matching and source search |

Passwords for every account are in the locally generated CSV. For realistic role separation, distribute only each person's credentials. The all-credentials CSV exists for the demonstrator and is not a production identity scheme.

### Recommended presentation sequence
1. Start with `--quick-demo`: the **sample bank is auto-approved for demonstration only** and all 35 papers are built. This deliberately skips real human review. To demonstrate review itself, use a fresh workspace without `--quick-demo` and review from each trustee account before the administrator builds.
2. Sign in separately as **trustee1, trustee2, trustee3**. Each clicks **Approve Main papers**. They can also approve **Marking key** in advance and optionally **Backup papers**. Log out between accounts. A browser profile shares its active login across tabs; use separate profiles for simultaneous roles.
3. As **admin**, issue the main packet. Before time T it fails. With fewer than three approvals it fails. After T and three approvals it produces **136 raw bytes / 184 base64 characters**.
4. As **centre001**, paste the packet and unlock. Centre 1 represents the offline 20% in the five-centre demo, so there is no automatic online packet display. Other centres can use the displayed online packet.
5. As **c001s001**, you land directly in the locked full-screen exam. Answer and navigate; **Seal & submit is on question 90**. Sign-out is unavailable until the timer ends (the test harness drops the cookie; a real candidate waits).
6. Save a signed audit checkpoint and manifest as **admin**. Keep a copy separately.
7. For a fast central demonstration, admin may click **End synthetic demo now**. This is an openly labelled **demo shortcut**, not secure timing. It does not change schedules in offline bundles already exported. Alternatively wait for the scheduled end.
8. After three marking approvals and exam end, issue the **Marking key** packet and click **Mark submitted answers**. Download results.
9. Propose a correction such as a question ID mapped to `B`; three trustees sign it. If marking is already open, the third signature re-marks the submissions automatically.
10. As **investigator**, paste complete question text one question per line and run source analysis. For a simple source demonstration, use a fragment copied from an assigned paper after release. Decoys and ambiguous matches are reported separately. See the evidence limitations below.

**Fresh shorter demonstration:**
```powershell
.\.venv\Scripts\python.exe -m ghostpaper --data runtime-new-demo --quick-demo --delay 60 --duration 900
```
Only synthetic questions are auto-approved. The start/end shortcut never claims to satisfy independent secure-time requirements.

## 3. Offline-centre round trip (separate machine, no answer key)
This implements **file-transfer offline operation**; it is not a deployed multi-client LAN server.

### On the central laptop, before losing connectivity
1. Build and freeze papers.
2. Admin clicks **Issue encrypted bundle (new key)** for the centre: a one-time code is shown on screen and the encrypted transfer file is downloaded. Deliver the code by phone/SMS, the file separately.
3. Transfer the bundle and that centre's staff/candidate credentials privately to the second laptop. Compare/retain the central signing public key via an independent trusted channel. Bundle self-signature alone cannot detect replacement of the entire bundle and its public key.
4. Transfer the **source ZIP** separately and install dependencies on the second laptop while internet is available.

### On the centre laptop
```powershell
.\.venv\Scripts\python.exe -m ghostpaper offline --data offline-centre001 --bundle "C:\path\transfer_xxxx.json" --code <32-char code read out by the admin> --port 8766
```
- Log in with `centre001` credentials. No admin/trustee/marking authority private keys are in this bundle.
- At T, the central operator obtains the release packet after three approvals and delivers its base64 text through the allowed simulated SMS/USB channel. Paste it on the centre dashboard.
- Candidates use the centre application's local browser sequentially or separate browser profiles. This prototype is **loopback-only**; real simultaneous candidate LAN access, TLS and managed kiosks are future deployment work.
- Internet can now remain disconnected. Answers persist in the local SQLite database; submissions are sealed to the central marking authority's X25519 public key.
- Sign in as centre staff and click **Seal answers for transfer (new key)**: a new one-time code and an encrypted file. Carry the file to the central laptop and read the code to the operator; admin imports with **Verify chain, decrypt and import**.
- Admin imports it and marks after the scheduled end and marking release. Duplicate identical imports are ignored; conflicting sessions are refused.

Restart the existing centre instance using the same `--data` folder. Do not pass a new bundle into an existing instance expecting it to replace data.

The default application does **not** implement automatic network synchronization, live LAN clients, seamless spare-server failover or remote administration. Those are documented gaps, not hidden simulated successes.

## 4. Paper generation and the 500-centre check
Rules enforced on generated output:
- 3,000 distinct questions, 10 topics, 40 setters × 75.
- Setters 1/11/21/31 map to topic 1, etc.; 25 easy, medium and hard items per setter.
- 90 questions per paper; 9/topic; 3 per level/topic; 30 per level overall.
- 2–3 per setter (stronger than the maximum of six).
- Seven mutually disjoint papers per centre, A–D main and E–G backup.
- Every generated paper set is distinct across centres; question overlap across centres is allowed.
- Each expected score is within 0.25 marks of a shared target at ability -1, 0, +1; global pairwise score gap is therefore at most 0.5.
- Randomized constrained draw with up to 24 whole-centre retries; fails closed if not found. It does **not** implement a general optimal swap solver.
- Four-column A–D seating colours distinguish horizontal, vertical and diagonal neighbours. Backup E–G separates horizontal/vertical neighbours only. Mid-session backup switching is refused.

Run the reproducible validation command (generation itself uses secure randomness):
```powershell
.\.venv\Scripts\python.exe -m ghostpaper benchmark --centres 500 --output benchmark-500.json
```
This creates 3,500 paper assignments in memory and reports independently checked constraints. It is **not** a concurrent-load test. For the full application's 500-centre build use a fresh workspace:
```powershell
.\.venv\Scripts\python.exe -m ghostpaper --data runtime-500 --centres 500 --seats 2 --delay 900 --quick-demo
```
Account password hashing and JSON encryption take longer than the paper-only benchmark. Start with five centres for a live presentation.

## 5. Real-bank import
Generate a schema example:
```powershell
.\.venv\Scripts\python.exe -m ghostpaper sample-bank --output sample-bank.json
```
The sample file has 3,000 clearly marked synthetic arithmetic questions. Synthetic difficulty values are demonstration parameters, not measured psychometrics. All sample correct answers deliberately use original option A; displayed option positions are randomized.

Create a fresh review-state workspace, then import your edited bank:
```powershell
.\.venv\Scripts\python.exe -m ghostpaper init --data runtime-real --delay 7200
.\.venv\Scripts\python.exe -m ghostpaper import-bank --data runtime-real --file real-bank.json
.\.venv\Scripts\python.exe -m ghostpaper --data runtime-real
```
An import requires the full 3,000-item schema and resets all approvals. Trustees must review individually; bulk approval is restricted to the synthetic bank. Difficulty and topic mapping must conform to the fixed structure. Real-bank feasibility, calibration and leak matching are not guaranteed by the synthetic tests.

## 6. Tests and evidence
Double-click **Run Tests.cmd** after setup, or run:
```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```
Included evidence:
- `docs/TEST_RUN.txt`: actual execution output.
- `docs/GENERATION_BENCHMARK_500.json`: actual 500-centre generation measurements.
- `docs/TEST_ENVIRONMENT.md`: tested environment and what was not tested.
- `docs/SECURITY_AND_SCOPE.md`: security assumptions and implementation gaps.

Tests cover threshold subsets, two-approval refusal, early gates, packet scope/signature tampering, wrong-centre secrets, offline transfer, correct shuffled-answer mapping, marking/corrections, manifest/audit alteration, authentication, role limits and selected leak cases. They are **not an independent security audit**.

## 7. Leak investigation limitations
Text and PDF text extraction are included. Image OCR requires external Tesseract. Always correct extraction and line wrapping before attribution.

The matcher uses token overlap + sequence similarity, excludes ambiguous near ties, then searches combinations of up to three papers from the top 25 overlapping candidates. Output shows similarity, coverage, alternatives and unmatched items. These are **not calibrated probabilities or proof of guilt**. Synthetic arithmetic questions are intentionally repetitive, so edited items can be ambiguous. Tests include one clean case and one diversified synthetic mixed-source case with 8.3% word replacements and 16.7% decoys; these few tests do not establish general robustness or the PDF's claimed 600-trial result.

## 8. Share the application
**Share the ORIGINAL `GhostPaper` source ZIP supplied with this handover.** It contains no generated credentials, exam answers, production questions, authority keys, databases, or virtual environment.

If you have run the application and need to repackage it, do not manually ZIP the whole working folder. Use the allowlisted helper:
```powershell
.\.venv\Scripts\python.exe package_source.py --output "C:\path\GhostPaper-source.zip"
```
Review any source changes before sharing. The helper excludes runtime state and generated caches.

The recipient only needs to extract the ZIP and follow Section 1. No Orcha access or conversation history is needed. This package is Python source plus interface, not an EXE or an offline Python installer. Initial dependency download remains necessary unless your IT team provides an approved offline package cache.

## 9. Troubleshooting
- **Python not found:** install approved Python 3.11/3.12/3.13 and reopen the launcher.
- **Dependency download fails:** check approved network/package-index access; do not bypass corporate controls. The dependency files are not bundled.
- **Port busy:** start with `--port 8767`.
- **Exam already ended:** use a new `--data` folder; restarting intentionally preserves time and data.
- **Early release fails:** expected behaviour. Wait for T and collect three distinct approvals for that exact scope.
- **Centre cannot unlock:** confirm matching exam, main/backup scope, original centre credentials and intact packet.
- **Marking refuses:** submit answers, collect three marking approvals, wait/end the central synthetic demo, issue marking packet, then mark.
- **A saved answer remains after reload:** expected local persistence. A final submission cannot be edited.
- **No leaked text matched:** ensure one whole question per line; inspect OCR errors and ambiguity. Never treat a low-confidence match as an accusation.
- **Browser doesn't open:** manually open `http://127.0.0.1:8765`.
- **Stop application:** press Ctrl+C in the server terminal.

## Important
The time authority, central builder, local database and credentials are under the laptop operator's control. Therefore this demonstration **cannot** promise “no early decryption even if all trustees and centres cooperate” against that operator. Managed kiosks, a genuinely independent timed-release authority, audited deployment, hardening, physical controls and psychometric validation are necessary for real examinations. See the security document before presenting claims.

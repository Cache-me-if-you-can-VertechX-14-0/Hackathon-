# GHOST PAPER v1.2 - verified QA release

Test date: 10 December 2026. Tested locally on Windows with an isolated generated demo workspace.

## Bugs corrected
1. SQLite connections were not closed after context exit, leaking handles and causing Windows file-lock failures. Connections now always close after commit/rollback.
2. UI action callbacks reused a mutable panel variable, causing outputs to appear in another panel. Panel bindings are now scoped separately.
3. Admin workflow indicator overflow on narrow screens; mobile layout now wraps, and sidebar margin transitions no longer affect mobile sizing.
4. Candidate deadline screen could not submit already saved work because it tried reopening closed questions. Added a direct saved-answer submission flow.
5. Rapid answer clicks could race outstanding saves; answer options now disable while saving and refresh refuses an in-progress save.
6. Malformed JSON requests, non-boolean approvals, invalid correction objects and non-string leak text now return client errors rather than internal failures.
7. Re-login now invalidates the previous session token; expired sessions are purged during login.
8. Imported bank IDs now require nonempty strings, preventing JSON serialization/lookup mismatches.
9. Launcher previously selected the newest Python even if prerelease. It now chooses stable Python 3.13/3.12/3.11 and validates installed dependency versions. PowerShell delegates to the same tested launcher.
10. Leaving the exam clears stale browser exam state; login prevents duplicate submissions.

## Actual results
- 26 Windows unit/integration tests: PASS, including crypto, tampering, role boundaries, malformed requests and DB cleanup.
- 15 real Microsoft Edge headless-browser workflow checks: PASS (see BROWSER_E2E_REPORT.json).
- Clean CMD launcher installation + initialization/build: exit 0.
- PowerShell launcher invocation and existing-environment startup: exit 0.
- Desktop 1440px and mobile 390px overflow checks for sign-in, admin and candidate views: PASS.
- No uncaught JavaScript page errors in exercised browser paths.
- Separate centre process: signed bundle download, centre unlock, candidate submission, sealed answer export and central upload: PASS.
- Correct shuffled-option marking: two saved correct answers produce 2/90; three-trustee correction produces 1/90.
- Candidate answers persist after page reload; post-deadline saved submission works.

## Limits of this evidence
This is substantial functional verification, not proof that every possible bug is absent. Edge was run headlessly with automated DOM interactions; screenshots were generated but no human visual/aesthetic review or comprehensive accessibility audit was performed. The offline round trip used two separate processes on one Windows laptop, not physically disconnected laptops. Real SMS, Tesseract OCR, hostile-document parsing, concurrent 500-centre loads, production security and independent timed release were not tested or implemented. The remaining documented prototype limitations are unchanged.

## Sharing
Share only the final v1.2 source ZIP and guide. Do not share the QA workspace: it contains generated credentials, private demo keys, downloaded centre bundles and synthetic answer files. Existing earlier ZIPs have not been overwritten; use v1.2 instead.

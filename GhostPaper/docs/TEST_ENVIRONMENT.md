# Current release test environment - v1.2

Windows / Python 3.13.2
Flask 3.1.3; cryptography 46.0.7; pypdf 6.21.4.

26 regression tests passed. Microsoft Edge headless, automated through Playwright, completed 15 full-workflow checks. Both supplied Windows launchers were exercised. See QA_REPORT_v1.2.md for detailed scope and limitations.

Previous v1.0/v1.1 tests used a Linux sandbox with older preinstalled dependencies. Those results are superseded for this release by the Windows/current-dependency evidence above. Python, dependencies and browser binaries are not included in the handover ZIP.

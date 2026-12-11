# Reproduce the browser test

BROWSER_E2E_SOURCE.py is the actual test used. It expects to be copied into a separate QA parent folder containing GhostPaper/ and .venv/Scripts/python.exe with application dependencies. Run it using a Python installation that has Playwright installed and a Microsoft Edge browser available. It creates synthetic runtime folders in that QA parent. Do not run inside a production workspace or redistribute generated runtime files. The test uses localhost ports 8879 and 8880 and closes its two server processes afterwards.

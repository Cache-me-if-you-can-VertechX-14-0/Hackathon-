# Candidate exam-lock mode (v1.4, full-window in v1.5, monitor full screen in v1.6)

## Behaviour
* A candidate who signs in during the exam window lands **directly in the examination** — no landing card, no "Enter" button. The page requests **full-screen** immediately (on the sign-in click) and the exam is drawn.
* The exam now **fills the whole window**: the site header and footer (and their buttons), the sidebar, the theme switch, banners and stat cards are all removed, and the paper uses the full viewport width and height. There is no other page or tab surface to switch to inside the application.
* While the timer runs the candidate has **no Sign out, no Refresh, no sidebar, no theme toggle, no banners, no stat cards** and no site header. The header-in-exam shows only the name and "LOCKED UNTIL TIMER ENDS" before it is hidden entirely.
* The server refuses `/api/logout` for candidates while the exam window is open (HTTP 403). Staff accounts are never locked.
* If the page leaves full screen, loses focus, or the tab is hidden, the exam is **terminated permanently** (v1.6): the server seals the answers saved so far, records `EXAM_TERMINATED`, and refuses any further exam access or answers for that candidate (also after reload or re-login). Shortcut attempts (F5, Ctrl+T, etc.) are still only counted and logged. Common shortcuts (F11, Esc, F5, Ctrl+R/T/N/W/P/S/U, Ctrl+Tab, Ctrl+Shift+Tab, Alt+Tab/F4 where the browser delivers it, PrintScreen) are intercepted and logged. Closing or reloading the tab prompts a leave-page warning. Browser chrome itself (real OS tab switching, a second device) still cannot be controlled by a web page — see the limits below.
* **Seal & submit appears only on question 90.** Earlier questions show "Seal & submit becomes available on question 90 — N questions to go". Navigation to any question stays free.
* After sealing, the candidate sees the receipt but **stays locked with the timer visible** until the exam ends.
* When the timer reaches zero, saved answers are **sealed automatically**, the lock is released, full screen exits and Sign out reappears.
* Default exam duration is now **1 h 30 min** (`--duration 5400`); the timer shows `h:mm:ss` and turns red under five minutes.
* The four summary cards (exam state / mode / papers / time window) have been removed from every role's page.

## What a browser can and cannot enforce — read before presenting
A web page cannot stop Alt+Tab, the Windows key, closing the browser, or a second device. What this mode does is: request and monitor full screen, **block the exam view** whenever the candidate is not in it, **record every exit attempt** with a timestamp, and **refuse sign-out at the server** until the timer ends. True prevention requires a kiosk/managed exam client (e.g. Safe Exam Browser) and invigilators — exactly as the prototype's banner states.

## Evidence
v1.5 adds 3 isolated adversary/rotation tests (43 tests total, 106s). v1.4 evidence: 40 tests in 75.703s (23 real Microsoft Edge checks). Browser verification covered: direct landing in locked full screen, hidden controls, logout API 403, Seal hidden until question 90, overlay after reload, sealed-but-locked screen with running timer, offline-centre candidate under the same rules.

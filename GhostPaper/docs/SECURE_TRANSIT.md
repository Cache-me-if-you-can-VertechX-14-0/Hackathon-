# Secure transit — one-time keys, backtracking and lockdown (v1.3)

## What changed
Every movement of examination material between places is now its own protected transfer:

| Transfer | Direction | Key |
|---|---|---|
| Encrypted paper bundle | central authority → centre | new random one-time key |
| Sealed answers | centre → central authority | new random one-time key |

* **One key per transfer, never reused.** The key is derived from a 32-character one-time code. The code is shown to the sender on screen and must be delivered on a **separate channel** (phone, SMS, courier). It is never inside the file. Keys expire after 72 hours.
* **Signed hop chain.** The origin signs the header (who, to whom, what, when, payload hash). Every node that handles the file — including relays (`gateway-A`, `gateway-B` in the demo) — appends a signed hop linked to the previous one. Relays do not need, and cannot obtain, the key.
* **Backtracking.** The receiver verifies the header, payload hash, expiry and every hop. On failure it reports the **last trusted node** and the **first bad hop**: this is the point where the pathway was compromised.
* **Lockdown.** Any tamper, forged hop, unregistered relay, removed hop, misrouting, replay or expiry **immediately locks the instance**: releases, centre unlocks, paper builds, new exam sessions, marking and new transfers are refused. All unused transfer keys are **revoked**. A signed incident report can be carried to the central authority to propagate the lockdown.
* **Recovery.** Lockdown clears only when **3 of 5 trustees** sign a "pathway secured" certificate. New keys are then issued; the old pathway's keys are dead.
* **Typo tolerance.** A wrong one-time code on an otherwise intact file is treated as a key mismatch, not an attack: it is refused with a strike count. Three wrong codes for the same transfer trigger lockdown (key-guessing).
* **Delivery receipts.** The centre's sealed-answer transfer carries a signed receipt for the bundle it received; the authority's ledger marks the outbound transfer `acknowledged`.

## Demonstrating it
Admin → *03 · Secure transit* → **Issue encrypted bundle** → code appears, file downloads separately. Use **Demo: simulate an attack** (payload altered / hop edited / rogue relay / reroute) → **Create tampered copy and trace it**: the backtrack shows the chain with the bad hop highlighted and the lockdown banner appears on every role's screen. Try issuing a release — blocked. Sign in as three trustees and certify; the ledger shows the revoked key and a fresh one can be issued.

Command line: `python -m ghostpaper inspect --data runtime --file transfer.json` traces any file; `python -m ghostpaper stamp --data runtime --node gateway-A --file transfer.json` adds a relay hop. Offline start: `python -m ghostpaper offline --data offline001 --bundle transfer.json --code <code> [--authority-key <pinned base64>]`.

## Honest limits
* Software cannot physically retrieve a file that has already left, nor name an external attacker. It proves **where** integrity was last intact and stops everything from that point.
* Backtracking relies on relays being registered nodes with keys. A file copied silently without being stamped leaves no hop; what the chain guarantees is that nothing *altered* or *misrouted* will be accepted, and that unregistered handling is exposed.
* The one-time code is only as secret as the separate channel used to deliver it.
* Trust anchors (the authority's public key) must still be pinned independently on a brand-new offline node (`--authority-key`); otherwise a complete substitution of file + key could not be detected by the file alone.
* Lockdown is enforced by this software on this instance. A compromised operating system or database is outside the model.

## Evidence
Ran 39 tests in 75.035s on Windows/Python 3.13 — 26 original + 13 transit tests (different key per transfer, relay hops, receipt round trip, wrong code strikes → lockdown → blocked operations → 3-trustee clearance, payload tamper, rogue relay by hop number, edited hop, removed hop, reroute, replay, expiry, pinned-key mismatch, forged incident report, HTTP 423 surface). 20 real Microsoft Edge browser checks including the complete attack → backtrack → lockdown → clearance → fresh key → sealed-answer round trip.

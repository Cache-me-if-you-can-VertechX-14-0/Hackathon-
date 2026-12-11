# Hackathon Part 2 — adversary simulation and version rotation

This is a **demonstration script and honest scope note**, not a penetration test of the
prototype. The attacker scenarios run the application's real verification code; where a
scenario is staged (the insider exfiltration), the incident says so.

## 1. Broadcast dispatch — one release to every centre

1. Trustees review the bank; admin builds the papers; three trustees approve **Main A–D**
   and **Backup E–G**.
2. Admin → `03 · Secure transit` → **Send papers to all 500 centres now** (or however many
   centres this workspace has).
3. One dispatch event is recorded, and one ZIP is produced:
   `centre001/transfer.json` + `centre001/code.txt`, `centre002/...`, and a README.
4. Each centre still has its **own one-time key** and its own encrypted bundle, so one
   centre cannot read another's delivery. The change is operational: the whole set leaves
   in a single dispatch instead of centre-by-centre sends.

The ZIP puts codes next to files for demo convenience. In a real deployment the code is
read out over a separate channel and the file is carried separately.

## 2. Attacker A — outsiders must fail

Admin → `07 · Part 2 · Attacker A — blocked` → **Run attacker A's attempts**.

Each row is produced by running real verification code against a forged or tampered input:

| Attack | What stops it |
|---|---|
| Forge the authority signature on a release packet | Ed25519 signature check |
| Change one byte of a genuine packet | Signature check |
| Replay a packet against a different exam | Exam-id binding inside the signed packet |
| Replay a packet for a different release scope | Scope binding inside the signed packet |
| Alter an encrypted bundle in transit | Payload hash + signed hop chain |
| Insert an unregistered relay | Registered-node + chain-link verification |
| Guess the one-time transfer code | AEAD authentication (3 strikes → lockdown) |
| Release before T | Host-clock time gate (demo time authority) |

Every attempt reports `BLOCKED`; the panel would show `ALLOWED` if verification passed.

## 3. Attacker B — the insider wins, then is contained

Cryptography does not stop a person who legitimately holds a centre credential and copies
a paper. The honest claim is **detection, attribution and continuity**, not prevention.

1. Admin → `08 · Part 2 · Attacker B` → leave the text area empty and click
   **Rotate papers: revoke A–D, activate E–G**. This runs the labelled synthetic
   exfiltration: the authority builds sample leaked text from a main paper internally, so
   paper content never reaches the admin screen.
   To use a real recovered leak, paste one complete question per line instead.
2. The server:
   * runs the existing leak investigation and refuses to rotate unless the evidence
     localises to a **main paper A–D**;
   * requires **three Backup E–G trustee approvals** and **no started candidate sessions**;
   * writes a signed incident containing the ambiguous/unmatched counts, not just the
     best guess;
   * deletes the Main packet and every centre's Main unlock, and switches **all centres**
     to Backup E–G in one action.
3. Admin issues the **Backup E–G** packet once — one packet covers every centre. Each
   centre unlocks it once with its own credential. Candidates then sit E–G.

After rotation the UI shows an amber "PAPER VERSION ROTATED" bar on staff screens, the
main release button is disabled, and Main unlock is refused at the server even if someone
holds an old packet.

### What this does not prove

* Rotation does not recall copies already leaked. It bounds the damage and gives the
  investigation a defensible, versioned replacement.
* The synthetic exfiltration is staged; the attribution maths is the real prototype
  matcher, but its scores are similarity, not calibrated proof.
* A real insider can also exfiltrate the E–G version; the rotation is one controlled
  recovery step, not a permanent fix.
* A browser cannot block Alt+Tab, the Windows key or a second device. The exam lock
  blocks the exam view, logs exits and refuses sign-out until the timer ends; a managed
  kiosk is still required for real examinations.

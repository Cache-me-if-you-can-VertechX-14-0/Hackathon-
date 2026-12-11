# Security, trust boundaries and honest scope

## Threat model of this delivery
This is a local hackathon prototype, with real standard cryptographic operations but simulated infrastructure. Each process binds to loopback; no arbitrary app exposure, public deployment or tunnels are provided. All interactive functions require a role login; state-changing authenticated calls require an anti-forgery token. HTTP cookies are HttpOnly and SameSite=Strict. HTTPS/Secure cookies are not enabled on local loopback HTTP. Do not expose this development server to a network.

### Cryptography actually implemented
- AES-256-GCM, fresh 96-bit nonces, context-bound associated data.
- HKDF-SHA256 for domain-separated key derivation.
- Ed25519 for release packets, centre transfers, central manifest/checkpoints and trustee approval statements.
- X25519 + HKDF + AES-GCM for sealed answer submissions and approval transport. This composition is a prototype, not a claim of certified HPKE compliance.
- Scrypt-derived password keys for private user vaults; Werkzeug password verification.
- 3-of-5 reconstruction through **ten encrypted subset envelopes**. Each trustee has 32 random bytes. Every possible 3-member subset wraps the same random release secret with HKDF-derived AES-GCM keys. Two trustees cannot derive a third trustee's random component. This is NOT Shamir secret sharing. It avoids custom finite-field arithmetic at the cost of ten envelopes and O(combinations) setup. A specialist cryptographic review remains required.
- Independent main, backup and marking secrets/time keys. The main release cannot decrypt backup papers or the marking key.
- Binary packet layout: 4-byte exam ID + 4-byte scope + 32-byte trustee-derived secret + 32-byte time key + 64-byte Ed25519 signature = **136 bytes**. Base64 is **184 ASCII bytes**. This fits a 200-byte payload cap but NOT necessarily a single 160-character SMS; transport headers and segmentation are not included. Simulated SMS means manual text transfer here.

### Trusted components / unavoidable limitations
1. **Local operator controls the demo authority.** Time keys, approval decryptor and central storage keys reside in `DEMO_AUTHORITY_PRIVATE.json`. They can be read by the laptop owner. No independent real time-release guarantee exists. The demo checks the host wall clock. No custom timed-release cryptography is claimed.
2. **Builder and central backend are trusted.** They see the bank while building; the encrypted bank includes correct answers. Admin HTTP roles cannot read it, but OS/database/key access defeats role separation. Deleted builder material in SQLite is not guaranteed securely erased from journals, backups or disk.
3. **All demo passwords are available to the demonstrator.** Per-role logins show application boundaries, not independently operated trustee devices. The local release service sees three submitted trustee components when releasing.
4. **Centre plaintext necessarily appears after valid release.** An offline centre has only local storage keys, encrypted paper packages and public marking key, not the central bank or answer key. Compromised centre software can modify candidate data or disclose opened papers. Local hardware security, attestation and invigilation are absent.
5. **Trust anchors require independent distribution.** The centre bundle is signed, but verification using a public key inside the same untrusted file cannot defeat total key/file replacement. Privately transfer the bundle and independently verify the expected central public key. The GUI does not implement a PKI or pinned-key enrollment ceremony.
6. **Checkpoints must leave the mutable machine.** An internal hash chain detects edits but not whole-history rewrite/truncation by a key-holding operator. Independently retain signed checkpoints and public key. `verify-checkpoint` checks that the retained signed audit prefix still exists. No external immutable transparency log is implemented.
7. **Assignment registry is central.** Signed manifest commits paper contents/IDs; hash-chain assignment events bind candidates/seats to a paper hash. This does not implement independently signed per-candidate pre-exam seating schedules. Offline export signs the answer batch and audit head, not a full centrally replayable log.
8. **Browser UX is not a kiosk.** Watermarks, blocked copy/context-menu and tab-blur observations are bypassable. They do not block operating-system switching, screenshots, cameras or developer tools. Actual Safe Exam Browser policy integration and invigilator alerting are not supplied.
9. **No distributed concurrency claim.** SQLite and in-process locking suit small local demonstrations. No 500-centre API load test, continuous network sync, LAN/TLS hosting, automatic failover, real SMS, hardware clock protection or automatic supervised backup reassignment has been implemented.
10. **File handling is local and limited.** Uploads have a 16-MB limit; PDF text extraction is capped at 20 pages. OCR relies on a separately installed executable. File parsers still need current patches and process isolation for hostile production uploads.
11. **Question calibration is synthetic.** The arithmetic-bank difficulties are narrow, deliberately making the fairness demonstration feasible. They are not evidence of real examination fairness. The generator uses bounded retries rather than the PDF's proposed same-setter/level swap optimizer.
12. **Attribution is heuristic.** Top-25 pruning can miss a real mixture. Similarity and coverage are not likelihoods. More than six matches from one setter rules out one compliant paper but may still come from several papers. Matched papers do not prove a specific person leaked anything.
13. **Backups/seating:** A–D four-colour grid separates diagonal neighbours; E–G cannot preserve that property on the same dense grid. Backup switch is pre-start only. Real seating changes require invigilation.
14. **Deadline behaviour:** Answers cannot be changed outside the exam window. Saved answers can be submitted afterwards; no production-grade automatic deadline scheduler exists. Offline centre time is locally evaluated; a hostile centre operator can manipulate its clock.

## Requirement mapping
| Requirement | Prototype status |
|---|---|
| 500 centres; 3,500 disjoint-within-centre distinct papers | Generator tested at full requested count |
| 3,000 / 10 topics / 40 setters / 75 each | Validated; synthetic bank included via generator |
| 90 / 9 per topic / 1 mark / ≤6 per setter | Validated; actual draw yields 2–3 per setter |
| ≤0.5 expected score gap at -1,0,+1 | Output checked against common-target ±0.25 bound |
| Controlled setter exposure and trustee review | Role-filtered UI, review log, freeze; trusted backend caveat |
| 3 of 5 + centre secret | Real subset-envelope threshold, signed approvals, per-centre decrypt |
| No early disclosure under all-party collusion | **Not achieved** against central operator; host-time simulation |
| Offline ≤200 bytes | Signed 136 raw / 184 base64 release; manual transfer |
| Offline candidate use | Separate local centre instance and file round trip; no LAN clients |
| Signed immutable assignments | Signed manifest and audit/checkpoints; external retention needed |
| Auto-mark/rank and 3-trustee key corrections | Implemented and tested in an offline round trip |
| Altered/mixed/decoy leaks | Heuristic implementation and limited synthetic tests; no general accuracy claim |
| Locked-down exam client | **Not implemented**; browser demo only |
| Registered backup server, automatic sync | **Not implemented** |

## Recommended presentation wording
“GHOST PAPER is a tested local prototype with verified paper constraints, standard encryption/signatures, threshold-controlled release, offline sealed-answer transfer and uncertainty-aware investigation. The independent time authority, managed kiosk and production distributed deployment are simulated or future work.”

Do not describe it as unhackable, production-ready, independently audited, or guaranteed to identify a leaker.

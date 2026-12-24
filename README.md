# QuorumSeal Core (Open Core)

Deterministic, tamper-evident multi-party decision engine: weighted votes, dissent escalation, and hash-chained audit log.

Open-core reimplementation aligned to public QuorumSeal contract/evidence (not proprietary hosted production image).

## Fourth Grokbot audit, 24 December 2026 (version 0.3.1)

Fixed and tested by CAIN. **Nobody outside CAIN has retested this version yet.**

Found by CAIN: parallel writes could break the audit chain. They now happen one at a time.

## Security fixes, 24 December 2026 (version 0.3.0)

Version 0.2.0 should not be used. These problems were found and fixed by CAIN after an outside scan listed this repository as unchanged. Grokbot retested it in its fourth audit. The attacks are kept in `tests/test_hardening.py`.

- **Breaking.** One voter counts once, also under another spelling. Repeated, unnamed, negative, infinite and unreadable votes are errors. They used to be counted or skipped.
- Pass `voters={name: weight}` so that only registered voters count, with your weights. `min_voters` sets a minimum turnout.
- **Breaking.** The audit log is keyed. `verify_audit` needs the key; a rebuilt or shortened log is reported as broken.

**Limits.** This package does not authenticate voters, and the bundled HTTP server has no sign-in. Keep the server on your own machine and check who is voting before you call `finalize`.

## Decision rule
- `dissent_ratio = votes_against / (votes_for + votes_against)`
- `escalated` if `dissent_ratio >= threshold`
- else `passed` if `votes_for > votes_against`
- else `rejected`

## Install / Use
```bash
pip install -e .
quorumseal serve --port 38404
```

API: `POST /v1/decisions`, `POST /v1/decisions/{id}/votes`, `POST /v1/decisions/{id}/finalize`, `GET /v1/audit/verify`

Apache-2.0. CAIN-42 STATUS: AGI NOT ESTABLISHED · RSI EXPERIMENTAL.

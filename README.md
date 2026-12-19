# QuorumSeal Core (Open Core)

Deterministic, tamper-evident multi-party decision engine: weighted votes, dissent escalation, and hash-chained audit log.

Open-core reimplementation aligned to public QuorumSeal contract/evidence (not proprietary hosted production image).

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

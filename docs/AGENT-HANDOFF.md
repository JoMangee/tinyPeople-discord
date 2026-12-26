# Agent Handoff Notes

This document captures development structure and practical workflow notes for future coding agents.

## Runtime and Layout

- Main application logic: `app.py`.
- Database, tenant policy, key lifecycle, and reply-proposal persistence: `db.py`.
- Local virtual environment is repo-local at `.venv/`.

## Versioning Discipline

For each behavioral change, keep version signals synchronized:

1. `VERSION`
2. `BOT_VERSION` in `app.py`
3. Top entry in `CHANGELOG.md`

## Auth and Route Model

- Canonical API routes are Flask-native paths (`/messages`, `/health`, `/discord/replies/*`, `/oauth/*`, etc).
- Tenant-scoped access uses API keys (`tp_key` query or `X-TinyPeople-Key` header).
- Legacy/operator auth paths still exist (shared secret, digest, signed request), but most tenant behavior should be validated in key mode.

## Human-Gated Reply Flow

- `/discord/replies/propose` creates a pending proposal and one-time approval token.
- `/discord/replies/approve` is safe on `GET`; send/cancel actions are `POST` only.
- `/discord/replies/status` gives agent-readable state and cancellation feedback.

### Proposal State Notes

- Pending uniqueness is tenant-scoped by `(tenant_id, channel_id, source_message_id)`.
- Stale pending proposals are auto-expired during propose once `expires_at` has passed.
- `reply_already_pending` indicates a currently active pending proposal at request time.

## json.php Compatibility Wrapper

- Some clients may use a compatibility wrapper style like `json.php?path=...`.
- Application behavior should be implemented at native Flask endpoints first; wrapper behavior can differ by host rewrite/proxy/auth configuration.
- If alternate output formatting is needed for constrained clients, prefer explicit API-level parameters over proxy-only transformations.

## Deployment Workflow (Expected)

1. Validate build/behavior locally.
2. Push/test on private cPanel remote for live verification.
3. Mirror/promote to public GitHub after validation.

Operational caveat: cPanel push may require askpass/interactive credentials.

## Fast Triage Checklist

1. Confirm `VERSION`, `BOT_VERSION`, and changelog entry align.
2. Confirm caller path is native route vs compatibility wrapper.
3. For reply bugs, inspect both app handlers and DB state transitions.
4. For expiry timing issues, compare UTC and local timestamps explicitly.

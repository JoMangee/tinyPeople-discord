# Changelog

## 0.3.23 — 2026-12-26

### Fixed
- Fixed Discord slash `/connect` and `/key` command handler crash (`NameError: base_url`) that caused the ephemeral "temporary command error" response; both commands now build URLs from a defined `base_url` in-handler.

## 0.3.22 — 2026-12-26

### Changed
- `/help` output now documents the Discord slash command set explicitly (`/key`, `/connect`, `/check`, `/help`) and clarifies that `/key` and `/connect` mint tenant keys directly in guild context.
- `README.md` Discord UI section now matches runtime behavior: `/key` and `/connect` direct key minting with OAuth fallback only when no guild context is present.

## 0.3.21 — 2026-12-26

### Added
- New Discord slash command `/key` to mint a tenant `tp_key` directly from signed Discord interaction context when run in a guild where the bot is installed (no OAuth browser step).

### Changed
- `/connect` slash flow now mints and returns a tenant key immediately in guild context, with OAuth pairing kept as fallback only when no guild context is available.
- `/discord/commands/sync` command registration now includes `/key`, and updates `/connect` description to reflect direct in-server key issuance.
- `/help` quick-start text now explains the direct `/key`/`/connect` path for already-installed servers.

## 0.3.20 — 2026-12-26

### Changed
- `/check` slash follow-up now clearly states that the HTTP `/check` link requires auth and includes clickable onboarding links: an `oauth/link` URL plus a `tp_key` retry template.
- `GET /check` auth failures (for example `missing_shared_secret`) now return machine-readable `auth_help` guidance with key-mint and retry URLs, so agents can recover automatically.

## 0.3.19 — 2026-12-26

### Fixed
- `/check` slash command now uses a deferred interaction response (`type: 5`) and posts results as an ephemeral follow-up message, avoiding Discord command-timeout failures when upstream channel/message checks are slow.
- Imported `quote_plus` for the `/check` slash follow-up URL builder to prevent handler exceptions.

## 0.3.18 — 2026-12-26

### Added
- Added Discord slash command `/check` (with required `discord_url`) so operators can run preflight access checks directly in Discord without leaving chat.
- `/discord/commands/sync` now registers the new `/check` slash command option schema globally.

### Changed
- Discord context-help response now points users to `/check` alongside `/help` and `/connect`.

## 0.3.17 — 2026-12-26

### Added
- New `GET /check` preflight endpoint for onboarding/readiness checks: accepts `discord_url` or `channel_id` (+ optional `message_id`) and reports bot channel visibility, tenant grant readiness, DM key ownership checks, and actionable next steps before calling `/messages`.
- `/help` now includes `/check` examples for quick capability probing.

## 0.3.16 — 2026-12-26

### Added
- `outputformat=html` (and legacy `ouputformat=html`) now works across JSON endpoints, rendering a readable HTML view plus the raw JSON payload in a `<pre>` block.

## 0.3.15 — 2026-12-26

### Fixed
- Discord reply send payload now uses explicit `allowed_mentions.users` IDs with `parse: []`, preventing `Invalid Form Body` validation failures caused by mixed mention parsing modes.
- Reply payload mention allowlist now includes IDs detected from `<@...>` and `<@!...>` tokens in composed content, so bot mentions are allowed alongside normal user mentions.

## 0.3.14 — 2026-12-26

### Added
- `/messages` now supports `outputformat=html` (also accepts legacy typo `ouputformat=html`) to return a proper HTML page containing both a rendered message view and the raw JSON payload in a `<pre>` block.

## 0.3.13 — 2026-12-26

### Fixed
- Discord reply send payload no longer combines `allowed_mentions.parse=["users"]` with `allowed_mentions.users=[...]` in the same request, which could trigger Discord `Invalid Form Body` on approve/send; replies now use a strict explicit-user allow-list when an author snowflake exists.
- Captured upstream Discord `errors` object in debug metadata for failed sends to make form-body validation issues diagnosable.

## 0.3.12 — 2026-12-26

### Fixed
- Expired pending reply proposals now auto-expire on `GET /discord/replies/propose` before uniqueness is enforced, so a lost approval token no longer permanently blocks re-propose after the 1-hour expiry window.
- Prevented stale `reply_already_pending` lockouts for tenant-scoped `(tenant_id, channel_id, source_message_id)` tuples when status remained `pending` past `expires_at`.

## 0.3.11 — 2026-09-15

### Fixed
- Replies not parsing users so @tinyPeople didn;t tell discord they mentioning people - "parse": [] → "parse": ["users"]

## 0.3.10 — 2026-09-12

### Fixed
- Reply proposals now preserve the Discord source author's display name and ID; normalized message output no longer drops the author identity before proposal context is stored.
- `reply_proposals` had a global `UNIQUE(channel_id, source_message_id)` constraint with no `tenant_id` and no cleanup, so *any* past proposal for a message (pending, sent, cancelled, or expired) permanently blocked every tenant from proposing a new reply to it. Replaced with a partial unique index scoped to `(tenant_id, channel_id, source_message_id)` that only applies while `status = 'pending'`; existing databases are migrated automatically on startup.
- `propose` now returns `409 reply_already_pending` (with the existing `proposal_id`) instead of silently handing back a stale proposal whose approval token was never issued to the caller.

### Added
- Human reviewers can now **Cancel** a pending proposal from the review page (POST only, optional feedback note) instead of waiting out the 1-hour expiry.
- New `GET /discord/replies/status?proposal_id=...&tp_key=...` endpoint so the proposing agent can poll a proposal's outcome, including a human's cancel feedback note.
- `/help` and README updated for `reply_already_pending`, cancel, and the new status endpoint.

## 0.3.9 — 2026-09-08

### Security
- `/discord/replies/approve?...&confirm=1` was a plain `GET` link, so anything that fetches a shared URL without a human clicking it (Discord's own link-unfurl preview bot, browser prefetch, antivirus/link scanners) could trigger a real send just by loading the page. Sending now requires an explicit `POST` form submission; `GET` requests always render the review page only, regardless of `confirm`.
- The review page's "Confirm and send" is now a form button (POST) instead of a link; "Review only" remains a plain GET link that is always safe to share/preview.

## 0.3.8 — 2026-09-08

### Fixed
- `/messages?discord_url=...` no longer rejects guild URLs with `guild_not_associated_with_key` when the channel already has a tenant channel grant; the channel grant is now the single source of truth and the tenant↔guild binding is only checked as a fallback.
- `/discord/replies/approve` no longer requires `tp_key` in the URL. Approval is now gated by a single-use `token` minted at propose time (hashed at rest, validated in constant time), matching the human-gated design intent.
- Fixed the root cause of `discord_reply_failed` 502s on approve/send: the raw JSON `source_context` was being passed as the mention user ID, producing an invalid `<@{...}>` mention that Discord rejected. The send path now uses the real author snowflake (or omits the mention) and no longer sends an empty/invalid `allowed_mentions.users` entry.
- Discord send failures now map to distinct error codes/status (403 `discord_permission_denied`, 404 `discord_message_or_channel_not_found`, 429 `discord_rate_limited`) instead of a blanket 502.
- Proposal expiry (1 hour) is now shown on the propose/approve review pages.

### Security
- Any `tp_key` values previously exposed in `/discord/replies/approve` URLs should be rotated; the approve flow no longer accepts or requires an API key.

## 0.3.7 — 2026-09-08

### Added
- Human-gated affirm-reply flow: GET /discord/replies/propose creates a pending proposal; GET /discord/replies/approve?proposal_id=ID&confirm=1 sends it once. Nothing auto-posts; proposals expire after one hour.
- db.py: reply_proposals table (status pending/approved/sent/expired/failed), UNIQUE (channel_id, source_message_id), atomic claim helper.
- Discord user/message context menu commands ("tinyPeople Connect", "tinyPeople Help") in addition to existing slash commands.
- Discord ingress telemetry (`/discord/interactions/ingress`) for interaction delivery debugging.
- Discord interaction timing metrics endpoint (`/discord/interactions/metrics`).
- Discord interactions endpoint aliases for routing compatibility (`/discord/interactions`, `/discord/interactions/`, `/api/discord/interactions`).

### Changed
- BOT_VERSION bumped to 0.3.7 (merges the 0.3.4 affirm-reply flow with the locally shipped 0.3.5/0.3.6 Discord interactions work)
- README and /help updated for the new endpoints
- /privacy updated: pending proposals hold source context and the proposed reply until approved, expired, or deleted.
- Hardened Discord slash payload parsing for type 2 interactions; enforced signature validation for PING interactions.

## 0.3.6 — 2026-08-08

### Changed
- BOT_VERSION bumped to 0.3.6.
- Added Discord interactions endpoint aliases for routing compatibility (`/discord/interactions`, `/discord/interactions/`, `/api/discord/interactions`).
- Hardened Discord slash payload parsing for type-2 command interactions.
- Enforced signature validation for Discord PING interactions.

## 0.3.5 — 2026-08-08

### Changed
- BOT_VERSION bumped to 0.3.5.
- Added seamless OAuth pairing helper flow (`/oauth/link`, `/oauth/status`) for agent-driven connection UX.
- Added Discord `/connect` slash command flow to return authorize/status/claim links in-chat.

## 0.3.4 — 2026-09-08

### Added
- Initial human-gated affirm-reply workflow (`/discord/replies/propose` + review/approve flow) with explicit operator confirmation before send.
- Early docs/help updates for the affirm-reply flow.

## 0.3.3 — 2026-07-19

### Changed
- `/messages` now preserves Discord embeds and supports `tp_embed_mode=raw|structured`.
- Debug responses for `/messages?tp_debug=1` include `embed_mode` and an embed usage hint.

## 0.3.2 — 2026-04-11

### Added
- Magic Link pairing flow for agent-driven OAuth: `/oauth/authorize?pairing_id=ID` now returns JSON
  with an `authorize_url` for the user and a `claim_url` for the agent.
- New `/oauth/claim?pairing_id=ID&tp_digest=DIGEST` endpoint: operator-authenticated one-time retrieval
  of the API key after user authorization — no copy-pasting required.
- `pairing_id` column added to `oauth_states` table (auto-migrated on first startup).

### Changed
- BOT_VERSION bumped to 0.3.2
- `/oauth/key` prune loop also clears `_PAIRING_INDEX` entries.

---

## 0.3.1 — 2026-04-11

### Changed
- BOT_VERSION bumped to 0.3.1
- OAuth show-once key retrieval TTL is now configurable via TP_OAUTH_SHOW_ONCE_TTL_SECONDS (default 300s)
- Added more actionable error guidance for auth/parameter issues (including invalid_digest hints)
- /health now includes sanitized endpoint_state setup signals (token/config booleans + aggregate tenant/key counts)

---

## 0.3.0 — 2026-04-11

### Added
- Key lifecycle endpoints: GET /keys, /keys/issue, /keys/revoke
- /health now returns public server-load telemetry (request rate, unique hosts)
- /health returns per-key rate-limit usage (requests_in_window, remaining_requests, reset_in_seconds) when tp_key supplied
- db.py: get_rate_limit_usage, list_api_keys_for_tenant, count_active_api_keys, revoke_api_key
- Terms of Service page at /terms and Privacy Policy page at /privacy (Discord Developer Portal requirements)
- TP_SERVICE_NAME, TP_BASE_URL, TP_CONTACT_EMAIL env vars for public-facing identity

### Changed
- BOT_VERSION bumped to 0.3.0
- .cpanel.yml genericized with /home/USERNAME/APPDOMAIN placeholders for public fork use
- README rewritten to reflect current API surface (OAuth, key lifecycle, health telemetry, Discord portal URLs)
- .env.example deduplication and addition of new vars

---

## 0.2.0 — 2026-04-04

### Added
- Discord OAuth install flow: GET /oauth/authorize, /oauth/callback, /oauth/key
- discord_url parameter on /messages accepts raw Discord copy-link URLs
  (https://discord.com/channels/GUILD/CHANNEL/MESSAGE)
- Auth errors return install_url + install_hint to guide agents through authorization
- Show-once API key pattern: raw key held in memory 60s after OAuth, then discarded
- db.py: create_or_get_tenant, mint_api_key, store_oauth_state, consume_oauth_state,
  get_tenant_by_guild, add_channel_grant
- DISCORD_CLIENT_ID, DISCORD_CLIENT_SECRET, DISCORD_OAUTH_REDIRECT_URI, TP_OAUTH_ENABLED env vars

---

## 0.1.0 — 2026-04-03

### Added
- Initial Flask API: GET /messages, GET /health, GET /
- Shared-secret auth ladder: signed HMAC, static digest, bearer/header secret
- GET query-param parity for all auth modes (agent-friendly)
- db.py: SQLite-backed multi-tenant foundation (WAL mode, thread-local connections)
- Tenants, api_keys, channel_grants, rate_limit_buckets, audit_log, oauth_states schema
- Per-key rolling rate limit enforcement
- Audit log on every authenticated request
- TP_ENABLE_API_KEYS, TP_RATE_LIMIT_PER_MINUTE, TP_RATE_LIMIT_WINDOW_SECONDS, TP_DB_PATH env vars
- cPanel Passenger WSGI deploy via .cpanel.yml
- Rolling /messages request telemetry (request rate, unique hosts)


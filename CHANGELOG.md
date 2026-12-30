# Changelog

## v0.2.22

- **Live rule search, metadata enrichment, and intuitive condition editors (#167).** Connected `/admin/api/search/person` and `/admin/api/search/company` to Seerr's TMDB search so typing actor, director, or studio names auto-loads live matches and supports adding multiple values in one condition; enriched Radarr movie rule evaluation and previews via Seerr `/api/v1/movie/{tmdbId}` (and Radarr `/credit?movieId=...` in Library Adjuster) so `cast`, `director`, `studio`, `studio_id`, `collection_id`, and `adult` rules match accurately; added case-insensitive string equality, ISO-639-1 ↔ full language name normalization for `original_language`, multi-network `in_list` on Sonarr `network`, direct numeric `tmdb:`/`tvdb:`/`imdb:` search lookups, expanded `cast` context to top 20 billed actors, and unified smart per-field condition editors with operator-switch value preservation across both Upgrade Rules and the Library Profile Adjuster.

## v0.2.21

- **UI visual polish (#163).** Refined tonal canvas/card layering in light and dark modes with font smoothing and softer borders, upgraded cards to `rounded-2xl` with whisper-thin rings and subtle diffused shadows, gave `Tabs` a segmented-control pill style, softened `outline` badges, made the top header sticky with a translucent `backdrop-blur-md` surface, and added a floating translucent bottom action bar on the Library adjuster when preview changes are selected.

## v0.2.20

- **Library profile adjuster (#161).** Added a new top-level **Library** page (`/admin/ui/library`) and admin endpoints (`GET /admin/api/library/tags`, `POST /admin/api/library/preview`, `POST /admin/api/library/apply`) for one-time dry-run quality profile sweeps across Radarr movies and Sonarr series. Features separate one-off exception rules (without modifying saved Upgrade rules), three adjustment modes (`reset_all` default, `only_from_baseline`, `only_to_baseline`), exclusions (unmonitored items, profiles, tags), per-item checkboxes, concurrent-change checks (`expected_profile_id`), optional `MoviesSearch` / `SeriesSearch` triggering, strict JSON parsing (`parse_json_strict` with a 1 MiB body limit), and audit logging (`admin-library`). Root folders are never modified.

## v0.2.19

- **Disable local password login with recovery override (#156).** Added an **Allow password sign-in** toggle in **Settings → Admin → Auth** (`admin.password_disabled` in `settings.json`) that keeps the stored password hash intact while rejecting `POST /admin/api/auth/login` with `403`. Disabling password sign-in is blocked unless OIDC or forward-auth is active (and disabling OIDC is blocked while password sign-in is off without forward-auth). Added `RELAYARR_ADMIN_PASSWORD_AUTH=true|false` as a high-precedence environment override so locked-out admins can immediately re-enable local password login (and suppress OIDC auto-redirect) via Compose/env without wiping state.
- **OIDC auto-redirect on sign-in (#157).** Added an **Auto-redirect to provider** toggle (`admin.oidc_auto_redirect` / `RELAYARR_OIDC_AUTO_REDIRECT=true|false`) that automatically sends unauthenticated visitors straight to `/admin/auth/oidc/login`. Includes redirect-loop safeguards for explicit sign-outs, OIDC callback errors (`?error=`), `?local=1` local-login bypass, a one-shot `sessionStorage` guard, and automatic suppression when `RELAYARR_ADMIN_PASSWORD_AUTH=true` is active.

## v0.2.18

- **Eager UI bundling & background post-login preloading (#153).** Eagerly bundled `Activity`, `Rules`, `Settings`, and `CommandPalette` into the single immutable JS bundle (~215 kB gzipped) to eliminate first-visit `Suspense` chunk loads; derived per-service `api.peek.rules(service)` from Dashboard's unfiltered `/admin/api/rules` cache; added background post-login warming for `settings`, `rules`, Activity page 1 (matching saved `Show #`), `api-keys`, `actions`, and `profiles`; and wired SWR cache peeks into `ApiSettings` and `ApiActionsCard`.

## v0.2.17

- **Backend performance & persisted audit enrichment (#148).** Persisted enriched metadata (`poster_url`, `year`, `requested_by`, `seerr_request_id`, `seerr_user_url`, `arr_id`) into `audit.db` asynchronously via the background writer thread so historical Activity pages skip upstream lookups entirely; parallelized cold enrichment lookups (`JoinSet` with 8-way concurrency and shared per-service HTTP clients); preserved `AdminCaches` across `hot_reload()`; added stale-while-revalidate background refresh for Seerr's 60s request cache; parallelized `/admin/api/setup-check` (all service probes + Seerr enrollment checks) and `/admin/api/seerr/servers` with `tokio::join!`; and cached `/admin/api/profiles` via `AdminCaches::profile_names`.
- **Instant UI shells & client SWR cache (#149).** Eliminated the redundant second `/admin/api/auth/session` call on boot; added idle and hover/focus prefetching for lazy route chunks; rendered Dashboard, Settings, and Rules shells immediately (decoupling local `rules.json` from upstream `/qualityProfile` fetches and combining Dashboard's two rules fetches into one); and added a lightweight in-memory stale-while-revalidate GET cache in `api.ts` (invalidated on mutations/logout) for 0 ms tab revisits.

## v0.2.16

- **Security hardening (#134–#138).** Blocked API key callers (`apikey:*`) from modifying any field under `admin` (including flat `oidc_*` keys) or clearing `gateway` via `PUT /admin/api/settings`; required API key callers to supply a new `api_key` / `backend_key` when changing `seerr.url` or `services.<svc>.url` so stored upstream credentials cannot be redirected; switched the Seerr probe in `/admin/api/setup-check` to `build_outbound_http_client()` (DNS pinning + link-local/unspecified IP blocking); reset `login_limiter` on successful password login; bounded scrypt `r` (`1..=32`) and `p` (`1..=16`) parameters in `verify_password`; and removed unreachable branches in `ep_api_key_rotate_current`.
- **Audit API pagination & upgrade filtering (#141).** Added filtered `total`, `limit`, and `offset` metadata plus an optional `upgraded` filter (`1`/`true`/`0`/`false`) to `GET /admin/api/audit`.
- **Activity pagination, `Show #`, and filtering overhaul (#142, #143).** Added a persisted `Show #` page-size selector (`25` / `50` / `100` / `250`), `"Showing X–Y of Z"` status, and numbered pagination (`Prev` / page buttons / `Next`). Switched Activity search to run server-side across full history, added `Upgraded` status and time-range (`24h` / `7d` / `30d`) filters, added `Tautulli` and `Unknown` type options, and added removable active-filter chips with a single `Reset filters` control.
- **Consistent UI skeletons & loading states (#140).** Eliminated empty-state flashes on Activity and Rules, skipped the 250 ms debounce on initial mount in `AuditTable`, replaced plain loading text in Settings and app boot with skeletons, and standardized container wrapping, radii, and `aria-busy` / `aria-label` attributes across pages.
- **Dependencies.** Updated `node:22-alpine` digest and UI npm dependencies.

## v0.2.15

- **Logout revocation & `scrypt` DoS hardening.** `POST /admin/api/auth/logout` now verifies the session cookie signature before recording a revocation, and both the in-memory map and `RevokedSessionStore` are capped at `4096` entries (evicting expired then oldest entries). `scrypt` password hashing/verification runs via `tokio::task::spawn_blocking` behind a 2-permit semaphore, and `ep_login` releases the `admin_lock` read guard before hashing.
- **DNS-pinned outbound HTTP clients.** Switched Seerr connection tests (`ep_settings_test`), `SeerrAdminClient`, and OIDC discovery/JWKS fetches to `build_outbound_http_client()` so link-local/unspecified targets (including DNS rebinding) are blocked consistently.
- **Breaking — OIDC `https://` requirement.** OIDC issuer and discovered `jwks_uri` URLs must now use `https://` (loopback `http://` remains allowed for local development/testing).
- **Breaking — API key scoping restrictions.** `apikey:*` callers can no longer create API keys, revoke API keys, rotate other API keys by ID (self-rotation remains allowed), or call `POST /admin/api/settings/password`.
- **Admin-plane hardening.** Tightened CSRF `Sec-Fetch-Site` on mutating `/admin/api/` requests to `same-origin` only, applied `login_limiter` to `POST /admin/api/auth/setup` (resetting the client bucket upon successful setup), verified `/mcp` Bearer/admin tokens directly without session-cookie fallback, and removed empty-string password fallbacks in `ep_change_password` to satisfy CodeQL.

## v0.2.14

- **Data-plane security & DoS hardening.** Enforced caller-key auth before body buffering, added per-client auth failure rate limiting (`429` + `Retry-After`), a bounded concurrency semaphore (`503` + `Retry-After`), a strict 256 KiB data-plane body cap (`413`), and zero-body rejection on `GET`/`DELETE`. Hardened caller-key extraction to fail closed on malformed or duplicate credentials, gated `X-Forwarded-For` audit logging behind `RELAYARR_TRUST_PROXY`, and blocked link-local/unspecified targets in outbound webhook, ntfy, and service HTTP clients.
- **Proxy correctness fixes.** Switched upstream response reads across Radarr, Sonarr, and Tautulli to fail closed on truncated or oversized streams, preserved caller-supplied `minimumAvailability` on Radarr `PUT /movie`, aligned Sonarr direct `EpisodeSearch` runtime rejection with policy classification, and bounded `Notifier` throttle state to prevent unbounded map growth.
- **Memory & latency optimizations (`128m` footprint).** Forwarded Sonarr `GET` responses as raw upstream JSON bytes without 32 MiB DOM parse/re-serialization; enabled SQLite `WAL` (`synchronous = NORMAL`, `temp_store = MEMORY`, `cache_size = -2000`) with persistent connections and a bounded background `AuditLog` writer (`flush()` barrier before reads); reused Radarr's pinned HTTP client and `movie/lookup` row during `POST /movie` classification; consolidated `PUT /movie` and `MoviesSearch` readbacks under lock; fast-pathed `RefreshMonitoredDownloads` outside the mutation lock; cached action policies in `ArcSwap`; deferred audit middleware header/query formatting to `401`/`403` responses; and trimmed unused `tokio`/`reqwest` crate features.

## v0.2.13

- **Startup & proxy access logging.** Switched `tracing` output to plain text without ANSI escapes or duplicate timestamps while keeping `RUST_LOG` (default `info`). Logs a multi-line startup summary (version, bind addresses, state dir, sanitized backend URLs, rule count, MCP status, `RELAYARR_TRUST_PROXY`), single-line proxy access logs for Radarr, Sonarr, and Tautulli with `apikey` stripped and 4xx/5xx reasons, and admin mutations/errors while keeping successful admin GET polls quiet.
- **Admin → MCP tab.** Moved MCP enablement, the `/mcp` endpoint URL, and connection creation onto a dedicated **Settings → Admin → MCP** tab. Creating an MCP connection while MCP is off is blocked in both the UI and server (`409 Conflict`), while script API keys remain available on **Settings → Admin → API**. Removed the old profile-menu `McpDialog` and updated the command palette to open the MCP tab.
- **First-run setup token.** Fresh installs now require a one-time setup token (`RELAYARR_SETUP_TOKEN` or auto-generated and logged once at startup, stored only as a SHA-256 hash mode `0600` until setup completes) before `POST /admin/api/auth/setup` creates the initial admin password.
- **Session hardening.** Logout revocations now persist across restarts in `$RELAYARR_STATE_DIR/revoked-sessions.json`, and session cookies sign with a dedicated 256-bit secret (`RELAYARR_ADMIN_SECRET_FILE` or auto-generated `$RELAYARR_STATE_DIR/.session-secret`) rather than reusing the admin API key.
- **OIDC access control & verified email.** OIDC email allowlists now require `email_verified: true`, and IdP-managed access (no Relayarr allowlist) must be explicitly opted into in Settings and is surfaced as a warning in System Checks.
- **Env/file secret precedence.** Environment variables and `*_FILE` secret mounts now consistently override `settings.json` for admin, service, Seerr, SMTP, and OIDC credentials; env-managed fields are shown read-only in Settings, listed in System Checks, and shadow copies are stripped on save so rotating a `*_FILE` secret immediately revokes the prior value.
- **Docs, config drift & demo policy warning.** Reconciled the `README.md` environment variables reference with `src/` (backed by an automated drift test), separated built-in gateway `/mcp` from standalone `relayarr mcp` in `docs/mcp.md`, parameterized `RELAY_BIND` in `compose.yaml`, and added a System Checks warning when the shipped demo `policy.json` (`example-v1`) is active.
- **Build & release hardening.** Feature-gated `relayarr dev` behind `dev-mode` so production binaries exclude mock-server code, locked Docker builds with `--locked`, lowered default Compose `mem_limit` to `128m`, split `src/admin.rs` into submodules, and added automated GitHub Release creation to `release.yml`.

## v0.2.12

- **Per-service caller keys.** Rolling a key on a Seerr service row generates a new random key for that service only and writes it onto the matching Seerr server. A shared key is no longer labeled as Tautulli.
- **Request origin.** A blocked call records the connecting IP and, when Traefik or another proxy sends one, the forwarded client address. The activity card shows `client via proxy` when those differ. Origin is kept when the other detail is too long for the audit record.
- **Admin CSRF and security headers.** Mutating `/admin/api/` requests enforce `Sec-Fetch-Site`, `Origin`, and `Referer` checks (requiring a same-origin signal on cookie-authenticated mutations), and admin UI/API responses set `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, and `Content-Security-Policy` headers.
- **Settings and login hardening.** Direct `admin.password_hash` writes via `PUT /admin/api/settings` are rejected for all principals (use `POST /admin/api/settings/password`), `LoginRateLimiter` caps buckets and per-key hits to bound memory, and `X-Forwarded-Host` is only honored when `RELAYARR_TRUST_PROXY` is enabled.
- **Seerr server override check.** `POST /admin/api/seerr/servers` validates override URLs and requires an explicit API key whenever a different URL is supplied instead of reusing the saved Seerr key.
- **MCP hardening.** MCP tools validate `rule_id` and `key_id` path segments, pass `service` as a query parameter, forward credentials via `Authorization: Bearer`, and enforce `Sec-Fetch-Site`/`Origin` on HTTP POST endpoints.
- **Outbound URLs and OIDC JWKS.** `validate_app_url` rejects link-local (including cloud metadata) and unspecified IPs, notification senders validate webhook/ntfy URLs and ntfy topic segments before sending, and forced OIDC JWKS refreshes enforce a 30-second cooldown and discovery URL validation.

## v0.2.11

- **Status rows.** Settings → Status service headers highlight on hover again. Expanded check lines are unchanged.
- **Read-only connection tests.** A read-only API key can test a saved Radarr, Sonarr, Tautulli, or Seerr target. A URL or API key in that request is rejected, and Relayarr does not call it.
- **Secret files.** A broken caller-key file or SMTP password file fails startup. Those files, settings, and the session secret are created mode `0600` before they are written.
- **Upstream JSON.** A Radarr or Sonarr response with a missing id or a non-object body returns an error. It does not panic the request.

- **Blocked request detail.** A rejected call records the original path, the service mount, the client address, the host, the user agent, and whether the API key was missing, duplicated, unrecognized, or meant for a different service. The activity card shows that instead of repeating “bad or missing API key” with an unknown caller. The API key itself is not stored.

## v0.2.10

- **Root-folder setup.** Warn when Radarr or Sonarr has no allowed root folder selected, and prevent saving an empty selection after folders load. Connection testing remains available when usable credentials are present. Healthy setup cards keep the green check without redundant “Connected” or “Default at …” text.
- **Listener ports and Compose defaults.** Seerr data now defaults to port `8791`; admin UI and MCP remain on `8790`. The Compose anchor is removed and both ports publish on all host interfaces by default, with notes for localhost and container reverse-proxy setups.

## v0.2.9

- **Seerr movie requests.** Translate Seerr's `searchNow` option into Radarr's `addOptions.searchForMovie`, so movie requests pass Relayarr validation and preserve Seerr's search choice.
- **Clippy.** Fix a boolean assertion lint that blocked CI.

## v0.2.8

- **Service URLs.** Radarr, Sonarr, and Tautulli show a hostname and an IP example. A host or IP without `/api/v3` or `/api/v2` gets that path on save and on Test connection.
- **Seerr auto-configure.** Updating a Radarr or Sonarr server no longer sends `id`. Seerr rejects that field as read-only (`HTTP 400`). Auto-configure all configures every ready service.
- **Seerr status.** When Radarr, Sonarr, or Tautulli is configured in Relayarr, the Seerr system check requires that same service in Seerr to point at Relayarr. Radarr and Sonarr must also be the default server.

## v0.2.7

- **No TMDB API key.** Relayarr does not call `api.themoviedb.org`. Movie ids and scores come from Radarr. Series ids and the one series rating come from Sonarr.
- **Movie rules** can match the IMDb id and the IMDb, TMDB, Trakt, Metacritic, and Rotten Tomatoes scores Radarr stores. A missing or zero score does not match a minimum.
- **Series rules** can match TVDB, TVmaze, IMDb, and TMDB ids, plus TVRage when Sonarr sends one. The rating Sonarr stores is the series rating. Sonarr does not provide a second score.
- **Seerr connection info.** The host, URL base, key fingerprint, and default flag stay inside Connection info. Auto-configure is available again when a saved Seerr server uses the Relayarr host and port but the URL base or key does not match, and that click updates the existing server.
- **MCP is part of Relayarr.** `POST /mcp` is on the admin UI port. It stays off until **Settings → Admin → API** enables it, and it is not on the Seerr port. The separate MCP container is gone. Clients use an API key. `RELAYARR_ADMIN_KEY` is not required for the gateway to serve MCP.

## v0.2.6

- **Saved service settings stay on screen.** A Radarr, Sonarr, or Tautulli URL and API key remain after save, including before a root folder is selected. The key field still clears the typed secret and shows that a key is saved.
- **Seerr auto-configure waits for backends.** Radarr, Sonarr, and Tautulli that have no URL and API key are marked “Not set” and are not enrolled.

## v0.2.5

- **No Seerr service URL.** Auto-configure uses the Application URL. When admin and Seerr listen on different ports, it keeps that hostname and uses the data port (`RELAY_PORT`, default `8787`). The separate field and the “set the Seerr service URL” warning are gone.

## v0.2.4

- **One Compose file:** [`compose.yaml`](compose.yaml) starts the gateway (Seerr on `8787`, admin UI on `8790`) and the MCP sidecar on `8788`. The gateway calls Radarr, Sonarr, and Tautulli directly. Host loopback, LAN publish, and a Docker-network reverse proxy are documented on that file. The separate quickstart, hardened, and operator Compose examples are removed.
- **No health URL:** `8787` serves only `/radarr`, `/sonarr`, and `/tautulli`. `8790` serves the admin UI and API. `relayarr --healthcheck` checks that the data port accepts a connection.
- **Service URLs stay in the admin UI.** The Compose file does not set Radarr, Sonarr, or Tautulli endpoints.

## v0.2.3

- **Separate admin listener:** Optional `RELAY_ADMIN_PORT`. When it is set and different from the service port, that socket serves `/healthz` and the Seerr mounts only, and the admin socket serves the UI and `/admin/api`. Leaving it unset keeps a single listener.
- **Seerr service URL:** `app.service_url` is the base used when enrolling Seerr on a split install, so auto-configure does not reuse the admin Application URL.
- **Fixes since v0.2.2:** Private DNS pinning for backend calls, loopback MCP by default, secrets and rules-path checks, OIDC ID-token nonce, session revoke on logout, and the journal and rules fail-closed work in `#55`–`#66`.

## v0.2.2

- **OIDC JWT verification fix:** Enabled `jsonwebtoken`'s `rust_crypto` feature (required in `jsonwebtoken` 12) so OIDC token verification initializes a crypto provider cleanly instead of panicking at runtime, and added a regression test exercising JWT crypto verification.
- **Direct LAN HTTP auto-detection fix:** Default auto-detected Instance URL and Connect Seerr scheme to `http://` when no `X-Forwarded-Proto: https` header is present (fixing fresh LAN IP installs showing `https://`).
- **Unconfigured Tautulli status:** Show a neutral icon on Settings → Status and hide Tautulli from the Dashboard services strip when optional Tautulli is not configured.

## v0.2.1

- **Pure Rust + React repository:** Removed the legacy Python codebase, tests, and tooling (`-16,000+` lines) and promoted the Rust crate (`Cargo.toml`, `Cargo.lock`, `src/`) to the repository root.
- **Native Rust dev mode (`relayarr dev`):** Replaced the Python dev runner and mock upstreams with a built-in `relayarr dev [--reset]` subcommand running loopback Radarr, Sonarr, Tautulli, and Seerr mocks alongside the live gateway in a single binary.
- **Dependency upgrades:** Upgraded `base64` (`0.23`), `hmac` (`0.13`), `jsonwebtoken` (`12`), `rand` (`0.10`), `rusqlite` (`0.44` with newer bundled SQLite), `scrypt` (`0.12`), and `sha2` (`0.11`); removed unused `tower-http`; and configured grouped weekly Dependabot updates.

## v0.2.0 — Rust Backend Rewrite

- **Full drop-in Rust rewrite (`relayarr` binary):** Rewrote the entire gateway, Radarr/Sonarr/Tautulli security adapters, visual rules engine, SQLite audit & deduplication journals, scrypt/session/OIDC auth, notifications (SMTP/Discord/Ntfy/Webhook), Seerr auto-configuration, Admin API, SPA static server, and 26-tool MCP server (`stdio` + Streamable HTTP) in memory-safe Rust (`axum`, `tokio`, `reqwest`/`rustls`, bundled `rusqlite`, `arc-swap`).
- **Zero migration required:** 100% compatible with existing `v0.1.x` `settings.json`, `rules.json`, `api-keys.json`, `audit.db`, `radarr.db`, `sonarr.db`, `config/policy.json`, environment variables, secret files, and `scrypt` password hashes.
- **Distroless container & ~10× smaller footprint:** Switched `Dockerfile.gateway` to `gcr.io/distroless/cc-debian12:nonroot` (no shell, no Python, no curl inside the container) with a single `~7.7 MB` binary running at `~8 MiB` RSS and built-in `--check`, `--healthcheck`, `--tcp-check`, `--hash-password`, and `mcp` subcommands.
- **Lock-free live hot-reload:** Saving settings atomically swaps the live runtime via `ArcSwap` with zero request interruption.

## v0.1.5

- **New adaptive transparent padlock logo & banner:** Replaced the Relayarr icon across the UI, browser favicons (`prefers-color-scheme`), and README hero banner with the new minimalist padlock logo in clean transparent-background light (`relayarr-icon-light.png`) and dark (`relayarr-icon-dark.png`) variants.
- **12-color Accent Picker (defaults to Blue):** Added a live 12-color accent swatch picker right below **Theme** in the user menu (`Blue`, `Sky`, `Indigo`, `Violet`, `Purple`, `Pink`, `Rose`, `Red`, `Orange`, `Amber`, `Emerald`, `Teal`), persisted to `localStorage` with zero-flash startup and full light/dark OKLCH tuning.
- **Theme-safe service pills:** Switched active Radarr/Sonarr/Seerr/Tautulli/TMDB service buttons in Settings to soft accent-tinted outlines so service icons stay crisp across all themes and accent colors.

## v0.1.4

- **Upgrade Rules & Preview redesign:** Replaced the bottom Preview card with a focused **Test rules** modal right next to **New rule** (single smart search bar supporting title lookup or raw TMDB/TVDB IDs with automatic evaluation), overhauled the **New / Edit Rule** modal into clean `When` / `Then` cards with a collapsible draft tester and pinned summary footer, added Radarr/Sonarr icons to service tabs, and unified profile pills to green (upgraded) / blue (default).
- **Compact desktop sidebar:** Tightened default desktop sidebar width from `16rem` (`272px`) to `13rem` (`221px`), tuned drag-resize bounds (`180–360px`), and fixed double-click reset.
- **Relayarr branding in Service Health & Status:** Renamed **Gateway** / **Rules & Gateway** to **Relayarr** with the Relayarr icon and live version badge on Dashboard and Settings → Status.

## v0.1.3

- **Mobile dialog & viewport fixes:** Switched all modals to dynamic viewport height (`100dvh`) with internal scrolling so mobile browser toolbars and keyboards never push dialogs off-screen; pinned the **Cancel / Save rule** footer with iOS safe-area padding on the New/Edit Rule dialog; made condition inputs, search boxes, and popovers responsive on narrow mobile screens; added `viewport-fit=cover` and `overflow-x: clip` to prevent horizontal drift.

## v0.1.2

- **Live hot-reload on settings save:** Saving service URLs/keys, allowed root folders, SMTP, or OIDC settings now atomically hot-reloads the live gateway in-process — no more "Restart required" banner or "Restart gateway" button.
- **Dashboard & Activity polish:** Upgraded profile pills are now green, unchanged requests display the requested profile name in a blue pill (including automatic profile backfill for existing Radarr/Sonarr requests), removed inline Test buttons from Recent requests and Activity rows, and reformatted the Dashboard service health strip into a clean 2-column grid on mobile.
- **Root redirect & build speed:** Visiting `/` now redirects straight to `/admin/ui/` when the Admin UI is enabled, and the multi-arch container build compiles the UI natively via `--platform=$BUILDPLATFORM`.
- **Documentation & DMZ hardening:** Simplified Mermaid architecture diagram for clean GitHub rendering, added explicit default-deny RFC1918 DMZ firewall guidance for Seerr, and added Plex read-only (`:ro`) media mount hardening guidance.

## v0.1.1

- **Zero-config first-run setup:** Relayarr now auto-detects a fresh install, automatically generates and persists the Seerr caller key, and prompts you to create your admin password right in the browser (`POST /admin/api/auth/setup`, permanently locked once completed) — zero required password or key env vars.
- **Named Docker volume quickstart:** The Compose file uses a named `relayarr_data` volume that automatically inherits `uid 10001` ownership from the image (no `mkdir` or `chown` step needed).
- **Clearer DMZ isolation guidance:** Clarified in `README.md` and Compose examples that Seerr should live on its own separate host/VM/DMZ VLAN (never on the `*arr` Docker network).
- **AI-guided setup prompt:** Added [`docs/ai-setup-prompt.md`](docs/ai-setup-prompt.md) so AI assistants (Claude Code, Cursor, OpenCode, Codex) can interview you about your existing homelab and generate tailored Compose, firewall, and verification steps.

## v0.1.0 — Initial Public Release

### Highlights
- **Selective quality-upgrade rules** for Radarr and Sonarr with priority drag-and-drop ordering, AND/OR condition groups, relative release-age filters (`release_age_days`, `is_current_year`), `keep_default` exclusion actions, optional root-folder overrides, starter templates, and inline draft testing.
- **Strict Seerr-only API firewall** covering every documented Seerr endpoint for Radarr, Sonarr, and Tautulli — destructive deletes and optional tag writes default off, and all unlisted endpoints are permanently blocked with no override.
- **Native Radarr & Sonarr add behavior**: forwards Seerr's `addOptions` natively with zero background worker queues.
- **Admin UI**:
  - Live service health strip, 7-day KPIs, Recent requests, and Recently blocked requests with movie/series posters and click-any-row detail popups.
  - Full Activity and Security Log with pagination, TMDB poster/title backfill, and Seerr requester attribution.
  - Redesigned Seerr Server Routing, Notifications (Discord, Ntfy, Generic Webhook, SMTP), API Keys, and OIDC / Local Auth settings pages.
  - `⌘K` / `Ctrl+K` Command Palette with live Radarr/Sonarr title search directly into Rules Preview.
- **Setup Mode & Optional Services**: Boot straight into the Admin UI with just `RELAYARR_STATE_DIR` and `RELAYARR_ADMIN_PASSWORD`; Tautulli (and Radarr/Sonarr during initial setup) are optional.
- **MCP Server**: Built-in Model Context Protocol server (`relayarr mcp`) supporting stdio and Streamable HTTP with scoped API keys.

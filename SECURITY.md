# Security Policy

## Security Model

Relayarr is designed as a narrow, fail-closed API firewall and quality-upgrade gateway between **Seerr** and **Radarr / Sonarr / Tautulli**:

- **Credential isolation**: Caller keys presented by Seerr are validated at startup to be distinct from all upstream Radarr, Sonarr, and Tautulli keys. A set `*_CALLER_KEY_FILE` or `RELAYARR_SMTP_PASSWORD_FILE` that is missing, a symlink, the wrong owner, or broader than mode `0600` fails startup instead of falling back to another secret. Secret files are created mode `0600` before any bytes are written. Real upstream credentials never leave Relayarr. Connection tests never forward stored keys to unsaved URLs, and a read-only API key can test only the saved service (it cannot supply a URL or key).
- **Strict Seerr-only API firewall**: Only documented endpoints used by Seerr are permitted. Any endpoint or command outside Seerr's documented surface is unconditionally rejected (`403`/`405`) with no override. Destructive actions (`DELETE /movie/{id}`, `DELETE /series/{id}`) and optional tag writes default **off**.
- **Root-folder allowlist**: Add and update requests are validated against explicit canonical root folders.
- **Fail-closed writes & journaling**: Mutations are journaled in SQLite so uncertain outcomes are never blindly replayed.
- **Secret redaction**: API keys and tokens are never logged; audit logs store only `sha256[:16]` fingerprints.
- **Session & CSRF hardening**: Admin sessions are signed with a dedicated random 256-bit secret persisted mode `0600` in `$RELAYARR_STATE_DIR/.session-secret` (or `RELAYARR_ADMIN_SECRET_FILE`) rather than derived from the admin key. Logout revocations are persisted hashed (`0600`) across restarts until token expiry, and cookie-authenticated admin mutations enforce same-origin `Sec-Fetch-Site` / `Origin` / `Referer` checks.
- **Hardened container defaults**: Non-root (`uid 10001`), read-only root filesystem, `cap_drop: [ALL]`, `no-new-privileges:true`.

## OIDC Access Control Trust Model

Relayarr supports PKCE Single Sign-On against standard OIDC providers (`RS256`, `PS256`, `ES256`, `ES384`, `EdDSA`). **Read this before enabling OIDC:**

- If **both** `Allowed users` (`RELAYARR_OIDC_ALLOWED_USERS`) and `Allowed groups` (`RELAYARR_OIDC_ALLOWED_GROUPS`) are left empty, **any account authorized by your OIDC issuer for that client/audience receives full Relayarr admin access**. Relayarr surfaces this explicitly as "IdP-managed only" in **Settings → Admin → Auth & OIDC** and in the setup/status check.
- When `RELAYARR_OIDC_CLIENT_ID` is configured, tokens must carry a matching `azp` or `client_id` claim, or a single-valued `aud` claim equal to `client_id` (standard OIDC ID tokens that omit `azp`); tokens matching none of these fail closed.
- Email-based allowlist matching requires `email_verified: true`; missing or `false` values are not trusted for email matching.
- That is only safe on a private/dedicated IdP where the IdP itself restricts which users can access the Relayarr client (for example, Pocket ID or Authentik with per-client user/group bindings).
- **Never** point a shared or public identity provider (Google, Microsoft, Auth0, Okta, etc.) at an exposed Admin UI without setting `Allowed users` or `Allowed groups` in **Settings → Admin → Auth & OIDC** (or via env vars).

## Reporting a Vulnerability

Please do **not** open a public GitHub issue for suspected security vulnerabilities.

Report vulnerabilities privately using [GitHub Private Vulnerability Reporting](https://github.com/yodie98/relayarr/security/advisories/new) on `yodie98/relayarr`. Include reproduction steps, affected version/commit, and estimated impact. Never include live API keys, passwords, or private hostnames in reports.

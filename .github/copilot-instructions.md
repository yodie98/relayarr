# Copilot instructions for Relayarr

Read [AGENTS.md](../AGENTS.md) and [CONTRIBUTING.md](../CONTRIBUTING.md)
first; they are authoritative. In short:

- Relayarr is a fail-closed gateway between Seerr and Radarr/Sonarr/Tautulli.
  Only Seerr's documented endpoints/commands are forwarded; everything else
  stays `403`/`405` with no override. Destructive actions default off.
- The Seerr data plane (`:8791`) and admin plane (`:8790`, incl. MCP) are
  separate listeners/routers — never cross-mount routes between them.
- Radarr and Sonarr handlers stay at parity; Tautulli is read-only, always.
- Real backend API keys never leave Relayarr, are never logged, and are never
  sent to unsaved URLs. Settings expose key fingerprints only. Never put
  secrets, passwords or private hostnames in code, comments, logs or PR text.
- Changes to auth, allowlists, credential handling or upstream validation
  need regression tests. Run `cargo clippy --all-targets -- -D warnings`,
  `cargo test`, and `cd ui && npm run build` (if the UI changed) before
  proposing a PR, and disclose AI involvement per the PR template.

When reviewing, flag: new endpoints outside Seerr's surface, admin routes
reachable on the data plane, secrets in logs/settings responses, Radarr
changes without their Sonarr mirror, root-folder validation bypasses, and
destructive actions becoming allowed by default.

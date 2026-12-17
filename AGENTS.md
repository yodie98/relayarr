# Repository Guidelines

This Rust 2024 binary is a zero-trust API firewall and quality-upgrade
gateway between Seerr and Radarr, Sonarr and Tautulli, with a React admin UI
and an MCP server. The contributor conventions in full are in
[CONTRIBUTING.md](CONTRIBUTING.md); this file is the short version for
agents working in the repo.

## Project Structure & Module Organization

- `src/main.rs`: entry point, listener parsing, `--healthcheck`/`--tcp-check`.
- `src/admin.rs`: admin API, auth endpoints, API-key CRUD, settings, Seerr
  auto-configure, audit enrichment, SPA hosting, gateway router, MCP endpoint.
- `src/runtime.rs` / `src/settings_store.rs`: persisted settings, secret-file
  loading, service configuration.
- `src/auth.rs` / `src/api_keys.rs`: passwords (scrypt), session tokens, OIDC,
  named API keys.
- `src/actions.rs`: the Seerr-only firewall — allowed endpoints/commands per
  service, destructive actions off by default.
- `src/radarr.rs` / `src/sonarr.rs`: per-service data-plane handlers (keep
  them at parity). `src/tautulli.rs`: read-only Tautulli commands.
- `src/rules.rs` / `src/policy.rs`: quality-upgrade rules and the approved
  snapshot policy (`config/policy.json`).
- `src/journal.rs` / `src/audit.rs`: SQLite mutation journal and audit log.
- `src/mcp.rs`: MCP tools (stdio and HTTP). `src/seerr_admin.rs`: talking to
  Seerr itself (auto-configure). `src/notify.rs`: alerts.
- `src/dev_mode.rs`: `[relayarr dev]` mock upstreams for local development.
- `ui/src/`: the React + TypeScript admin UI (`pages/`, `components/`).
- `docs/`: `admin.md`, `mcp.md`, `ai-setup-prompt.md`, screenshots.
  `compose.yaml` and `Dockerfile.gateway` ship the container.

Generated outputs belong in ignored `target/` and `ui/dist/` directories.

## Build, Test, and Development Commands

Run commands from the repository root:

```sh
cargo clippy --all-targets -- -D warnings
cargo test
cd ui && npm ci && npm run build
cargo run -- dev                 # isolated dev backend + mock upstreams
./dev/local-vite.sh              # second terminal: Vite HMR for the UI
docker build -f Dockerfile.gateway -t relayarr:dev .
```

The test suite is fully network-isolated (loopback fixtures only).

## Invariants (do not break these)

- **Plane split:** the Seerr data plane (`:8791`: `/radarr`, `/sonarr`,
  `/tautulli`) and the admin plane (`:8790`: UI, admin API, MCP) are separate
  listeners/routers. Never mount admin routes on the data plane or vice versa.
- **Fail-closed firewall:** only Seerr's documented endpoints/commands are
  forwarded; everything else is `403`/`405` with no override. Destructive
  actions (delete movie/series, tag writes) default off.
- **Radarr/Sonarr parity:** a change to one usually needs its mirror in the
  other, or a stated justification. Tautulli is read-only, always.
- **Credentials:** Seerr caller keys stay distinct from backend keys; real
  backend keys never leave Relayarr, are never sent to unsaved URLs, and are
  never logged. Settings views expose fingerprints, not secrets.
- **Root folders:** every add/update is validated against the configured
  root-folder allowlist before forwarding.
- **Journaling:** mutations are journaled; uncertain outcomes are never
  blindly replayed.
- Never commit or paste secrets, API keys, passwords, or private hostnames
  into code, issues, PRs, commits, logs or screenshots.

## Coding Style & Naming Conventions

Match surrounding style; keep changes focused and avoid unrelated formatting
or refactoring. Use `snake_case` for functions/modules, `PascalCase` for
types, and `SCREAMING_SNAKE_CASE` for constants. Comments explain current
behavior and lasting constraints, not debugging history.

## Testing Guidelines

Run the checks above yourself before opening a pull request; CI runs them
too, and a PR merges only when green. Add tests for observable behavior
(including edge cases), named after what they check. Changes touching auth,
allowlists, credential handling or upstream validation (`src/admin.rs`,
`src/runtime.rs`, `src/radarr.rs`, `src/sonarr.rs`, `src/tautulli.rs`,
`src/actions.rs`, `src/settings_store.rs`) must include regression tests.
Report dev-environment, container and live-stack verification separately
from host tests in the PR, and say plainly what was not tested live.

## Commits and PR titles

```text
subsys: lowercase imperative summary
```

Everything after the colon is **lowercase**. The subject fits in 72 columns,
no trailing period. The subsystem prefix matches the area changed:

| Prefix     | Area                                             |
| ---------- | ------------------------------------------------ |
| `gateway:` | Seerr data plane, firewall, actions, journal     |
| `admin:`   | admin API, auth, settings, API keys              |
| `ui:`      | React admin UI                                   |
| `mcp:`     | MCP server and tools                             |
| `rules:`   | upgrade rules and policy                         |
| `compose:` | Compose file and container packaging             |
| `ci:`      | GitHub Actions workflows                         |
| `docs:`    | documentation only                               |

Branches: `feature/<short-name>` for features, `fix/<short-name>` for fixes.
One logical change per commit; every commit builds and passes its tests on
its own. Fold review fixes into the commit that owns the lines. Update your
branch by rebasing onto `main`, never by merging `main` into it. Stage
explicit paths (`git add <file>`), not `git add -A`.

- A PR is one self-contained change. PRs are squash-merged: the PR title
  becomes the commit subject on `main` (with `(#N)` appended), so it must
  follow the format above.
- The PR template asks whether an AI coding tool was used, which one, and for
  which parts — fill it in honestly, and only tick checklist boxes for
  commands you actually ran. Never open a PR to let CI find a failure.
- Update docs in the same PR when behavior changes: `README.md` (env-var and
  API-surface tables), `docs/mcp.md`, `docs/admin.md`, `CHANGELOG.md`.
  Version bumps are maintainer release work.

## Security

Never describe an undisclosed vulnerability in a public issue, PR or commit —
report it privately via a
[security advisory](https://github.com/yodie98/relayarr/security/advisories/new)
(see [SECURITY.md](SECURITY.md)). Redact keys (`apikey`, `X-Api-Key`,
`Authorization`) and private hostnames from any log or screenshot you share.

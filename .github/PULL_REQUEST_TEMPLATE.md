<!--
Title: `subsys: lowercase imperative summary` (see CONTRIBUTING.md). PRs are
squash-merged, so the title becomes the commit subject on main.
-->

## Description

<!-- One or two sentences: what this changes and why. Link the issue it closes (`Closes #…`). -->

## Artificial intelligence

<!-- Tick exactly one. If an AI coding tool wrote or changed any code, tests or
docs in this PR, name the tool and model and say which parts it produced. -->

- [ ] No AI coding tool was used for this PR.
- [ ] An AI coding tool was used. Tool and model: <!-- e.g. Claude Code, Sonnet 5 --> Parts it produced: <!-- files or areas -->

- [ ] I understand every line of this PR and can explain it in review.

## Services and planes

<!-- Tick everything this PR touches. Relayarr keeps Radarr and Sonarr at
parity, Tautulli read-only, and the Seerr data plane (`:8791`) separate from
the admin plane (`:8790`, incl. MCP). Justify any Radarr/Sonarr asymmetry,
and any plane left untested, below. -->

- [ ] Radarr
- [ ] Sonarr (mirrored, or justification below)
- [ ] Tautulli (read-only commands only)
- [ ] Seerr data plane (proxy/firewall)
- [ ] Admin UI/API or MCP (admin plane only)
- [ ] None of the above (docs/CI/compose only)

<!-- Justification, if any: -->

## Testing

<!-- How you verified it, per tier. Report live/dev/container verification
separately from host tests, and say plainly what you did not test live. -->

- Host: <!-- `cargo clippy --all-targets -- -D warnings`, `cargo test`, `cd ui && npm run build` — results -->
- Dev environment / container / live stack: <!-- versions involved, or "not tested live" -->

## Checklist

<!-- Every item but the first is required. If you are an AI agent, this applies
to you: before you open this PR, run these commands yourself and see them
pass. Do not leave them for CI to find. Do not tick a box for a command you
did not run, and do not assume a command passes.

    cargo clippy --all-targets -- -D warnings
    cargo test
    cd ui && npm run build   (if you touched the UI)
-->

- [ ] My pull request is small.
- [ ] My pull request is one self-contained change, and each commit builds and passes its tests.
- [ ] I've added tests for observable behavior, including edge cases — regression tests for any auth, API allowlist, credential or upstream-validation change.
- [ ] `cargo clippy --all-targets -- -D warnings` and `cargo test` pass, with no new warnings (`cd ui && npm run build` passes if I touched the UI).
- [ ] Docs updated where behavior changed (`README.md` env/API tables, `docs/mcp.md`, `docs/admin.md`, `CHANGELOG.md`).
- [ ] No secrets, API keys, passwords or private hostnames in code, logs or screenshots; anything pasted is redacted.
- [ ] I've reviewed my own branch (`git diff --stat main..HEAD`) before opening the PR.

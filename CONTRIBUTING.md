# Contributing to Relayarr

Thanks for helping. This page covers how to propose a change, test it and get
it merged, then how to report a problem. The repository's conventions in full
are in [AGENTS.md](AGENTS.md).

## Contributing

A pull request is one small, self-contained change. For anything large, open
an issue first so the approach can be agreed before you write it.

### Every service, every plane

Relayarr keeps Seerr away from Radarr, Sonarr and Tautulli, and keeps the
Seerr-facing and admin-facing surfaces on separate listeners. To keep them
from drifting:

- A change to Radarr behaviour is expected to have its Sonarr mirror (or a
  justification for the asymmetry in the pull request). Tautulli stays
  read-only: only its documented read commands are permitted, ever.
- Say which plane(s) a change touches — Seerr data plane (`:8791`), admin
  plane (`:8790`), or MCP (admin plane only). Admin routes must never appear
  on the data plane, and data-plane routes must never appear on the admin
  plane.
- The Seerr-only API firewall is fail-closed and has no override: endpoints
  and commands outside Seerr's documented surface stay blocked (`403`/`405`).
  Destructive actions and tag writes stay off by default.
- Caller keys presented by Seerr stay distinct from the real backend keys,
  which never leave Relayarr and are never logged. Settings views expose key
  fingerprints only. Add and update requests stay checked against the
  root-folder allowlist.

### Setting up

Prerequisites: a Rust stable toolchain (edition 2024, with `clippy`) and
Node.js 22+ for the React + TypeScript Admin UI.

```sh
cargo clippy --all-targets -- -D warnings
cargo test
cd ui && npm ci && npm run build
```

To run the isolated dev backend (mock Radarr/Sonarr/Tautulli/Seerr + local
Relayarr gateway) alongside Vite HMR, see [`dev/README.md`](dev/README.md):

```sh
cargo run -- dev
# In a second terminal:
./dev/local-vite.sh
```

To build the container image:

```sh
docker build -f Dockerfile.gateway \
  --build-arg RELAYARR_REVISION=$(git rev-parse HEAD) \
  --label org.opencontainers.image.revision=$(git rev-parse HEAD) \
  -t relayarr:dev .
```

### Branches and commits

- Branch from `main`: `feature/<short-name>` for a feature,
  `fix/<short-name>` for a fix.
- Each commit is one logical change, and builds and passes its tests on its
  own.
- Subjects are `subsys: lowercase imperative summary`, at most 72 columns, no
  trailing period: `admin: reject credential writes from api keys`. The
  prefix names the area changed (`gateway:`, `admin:`, `ui:`, `mcp:`,
  `rules:`, `compose:`, `ci:`, `docs:`; the table is in
  [AGENTS.md](AGENTS.md#commits-and-pr-titles)).
- A body is optional: at most three lines, wrapped at 72 columns, saying why
  the change is needed.
- Update your branch by rebasing onto `main`, never by merging `main` into
  it. Fold review fixes into the commit they belong to rather than adding
  fixup commits.
- Stage explicit paths (`git add <file>`), not `git add -A`.
- Comments and docs describe the code as it is, not how it got there.
- Never commit secrets, API keys, passwords or private hostnames.

### The pull request

The title follows the commit subject format: pull requests are squash-merged
and the title becomes the commit subject on `main`. Before opening it, run
the checks under [Testing](#testing) and review your branch with
`git diff --stat main..HEAD`. Then fill in every section of the template:

- **Description:** one or two sentences on what changes and why, linking the
  issue it closes.
- **Artificial intelligence:** whether an AI coding tool was used, and if so
  the tool, model and the parts it produced.
- **Services and planes:** which services and plane(s) the change touches
  (see [Every service, every plane](#every-service-every-plane)), with the
  justification for any Radarr/Sonarr asymmetry.
- **Testing:** how you verified it (see [Testing](#testing)).

CI runs `cargo fmt --check`, `cargo clippy`, `cargo test`, the UI build,
a secret scan, a dependency audit, configuration validation, and a container
smoke test. These checks feed the single required `ci` gate. A pull request
merges only when it is green.

> **First pull request from a new contributor?** GitHub may hold workflow
> runs until a maintainer approves them in the Actions tab. If CI is waiting,
> that is expected — not a stall.

## Testing

### On the host

Run these before opening a pull request; CI runs them too:

```sh
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test
cd ui && npm run build   # only if you touched the UI
```

- The backend test suite is fully network-isolated (local loopback fixtures
  only). Add tests for observable behavior, including edge cases, named
  after what they check.
- Any change touching authentication, API allowlists, credential handling,
  or upstream validation (`src/admin.rs`, `src/runtime.rs`, `src/radarr.rs`,
  `src/sonarr.rs`, `src/tautulli.rs`, `src/actions.rs`,
  `src/settings_store.rs`) must include regression tests.

### Beyond the host

Say in the pull request, separately from the host tests, what else you
verified — and say plainly when a change has not been tried live:

- **Dev environment:** `cargo run -- dev` plus Vite HMR, for UI or
  gateway-flow changes.
- **Container:** `docker build` and a Compose smoke test on a fresh volume,
  for packaging or first-run changes.
- **Live stack:** a real Seerr → Relayarr → Radarr/Sonarr request, naming
  the versions involved. Use throwaway test credentials, and redact keys
  and private hostnames from anything you paste.

## On the matter of artificial intelligence

You are most welcome to have an AI proofread an issue, or help with a pull
request, provided you understand every word and every line of what you submit.
The issue forms ask you to agree to this, and the pull request template asks
whether an AI coding tool was used, which one, and for which parts. Issues
that fall short of this rather modest standard are closed without notice.

## Issues

Blank issues are disabled: pick the form that fits.

| Form         | For                                             |
| ------------ | ----------------------------------------------- |
| Bug report   | Something unexpected happened                   |
| Feature request | A new idea, or functionality that doesn't exist |

For a bug, say which part is affected (Seerr data plane, Radarr, Sonarr,
Tautulli, admin UI/API, MCP, rules, or Docker/Compose/setup), the Relayarr
version (Settings → Status) and the versions of the services involved, the
steps that reproduce it, and, for a regression, the last version that worked.
Relevant logs or an audit entry are strongly recommended: without them, a
report is mostly guesswork. Check that logs and screenshots carry no API
keys, passwords, tokens or private hostnames (`apikey` query values,
`X-Api-Key`, `Authorization` headers) before you attach them.

## Security vulnerabilities

Report them privately through a
[security advisory](https://github.com/yodie98/relayarr/security/advisories/new),
never in a public issue, pull request or commit. See [SECURITY.md](SECURITY.md).

## Questions

Ask on [GitHub Discussions](https://github.com/yodie98/relayarr/discussions).
Issues are for bugs and features.

## Documentation

When behavior changes, update the matching docs in the same pull request:
`README.md` (including the environment-variable table and the Seerr API
surface table), `docs/mcp.md` for MCP tools, `docs/admin.md` for admin
behavior, and `CHANGELOG.md`. Version bumps are maintainer release work —
please don't bump versions in a feature pull request.

## License

Relayarr is licensed under the [MIT License](LICENSE). By contributing, you
agree that your contributions are licensed under it too.

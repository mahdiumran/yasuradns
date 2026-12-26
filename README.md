# TRUST-NG v2 — DNS Control Plane (`dnsku`)

TRUST-NG is an on-box DNS control plane for Unbound: a Go 1.25 service with an
embedded React/TypeScript SPA, SQLite state, and a root helper exposed over a
Unix socket using typed, closed-enum operations.

## Repository layout

- `cmd/dnsku` — CLI (`serve`, `helper`, `hashpw`, `version`).
- `internal/` — API, auth, config state/render/diff/apply, helper protocol,
  jobs/SSE, audit, embedded web UI, and `internal/engine` (Unbound support
  checks, supervision verification, crash evidence, verified binary updates).
- `web/` — React 19 + Vite + Tailwind SPA (Indonesian UI, bundled fonts/assets).
- `systemd/`, `nginx/`, `install.sh` — Debian 12 deployment artifacts,
  including `systemd/unbound-dnsku.conf` (Unbound supervision drop-in).
- `engine/unbound-version.env`, `patches/`, `build-unbound.sh`,
  `scripts/unbound/verify-engine.sh` — pinned Unbound 1.26 source checksum,
  TRUST-NG filter-database + bloomfilter patches, reproducible build and
  directive verification.
- `docs/superpowers/` — binding design spec and milestone plans.
- `docs/runbook.md` — install, cutover, rollback, blocklist CDB operations/retention/fallback and diagnostics.

## Build and test

Requirements: Go 1.25, Node 20+ for frontend builds. Use `GOTOOLCHAIN=local`
so module operations do not bump the pinned toolchain.

```sh
GOTOOLCHAIN=local CGO_ENABLED=0 go build ./...
GOTOOLCHAIN=local go vet ./...
GOTOOLCHAIN=local go test ./...

cd web
npm install
npm test
npm run build       # writes internal/webui/dist
npm run e2e         # Playwright against dev server

cd ..
bash -n install.sh build-unbound.sh scripts/unbound/verify-engine.sh
./build-unbound.sh --work /tmp/opencode/unbound-build
./scripts/unbound/verify-engine.sh /tmp/opencode/unbound-build/out
```

`make build` compiles `bin/dnsku` with the embedded SPA; `make test` and
`make vet` wrap the Go commands.

## Development mode

```sh
make build
./bin/dnsku serve --dev --root /tmp/dnsku-dev --listen 127.0.0.1:8090
```

Dev mode stores the SQLite DB under `--root`, seeds `admin`/`admin`, uses a
simulated apply environment with takeover allowed, and serves the embedded SPA.
The SPA dev server proxies `/api` to `http://127.0.0.1:8090`.

## Production install

See [`docs/runbook.md`](docs/runbook.md). `install.sh` installs the helper and
web units, helper token, nginx vhost templates and SAN TLS certificate; it
never enables the cutover vhost automatically and never deletes legacy files.

## Security model

- The helper is the only root component; callers authenticate via socket peer
  UID and a shared token (0640 `root:unbound`). Operations are a closed enum;
  no shell interpolation is used.
- The web process runs as `dnsku:unbound`, binds loopback, and relies on nginx
  for TLS. Sessions are hashed at rest; CSRF headers and Origin checks protect
  mutations; login lockout is enforced.
- Apply pipeline: render to staging → validate → diff → snapshot → atomic
  write → activate (reload or confirmed restart) → verify → version/rollback
  on failure. Failed applies never report success.
- Blocklist pipeline: fetch/normalize or cached snapshot → merge local entries
  → content/anti-shrink validation → stage and validate a CDB → atomic swap
  with one retained `.prev` generation → post-swap probe with automatic
  rollback. Failed builds never replace the active list; see the runbook for
  CDB sizes, retention and manual rollback commands.

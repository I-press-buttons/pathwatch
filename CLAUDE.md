# CLAUDE.md

pathwatch is a self-hosted network monitor. It traces the path to chosen targets and times HTTP, TCP
and DNS, so you can tell where a connection problem is. It ships as one static Go binary with an
embedded web dashboard, and as a Docker image. `README.md` covers features and setup.

## Commands

```sh
gofmt -l .                       # must print nothing
go vet ./...
go test ./...
go build ./cmd/pathwatch && ./pathwatch run --config pathwatch.yaml
```

Needs Go 1.26.10 or later and no C toolchain. CI runs the first three on every push and pull request.

## Layout

- `cmd/pathwatch/`: the command line (`run`, `trace`, `notify-test`)
- `internal/probe/`, `internal/scheduler/`: measuring, and when to measure
- `internal/analyze/`: deciding what the measurements mean
- `internal/alert/`: alert rules, silences and notifications
- `internal/store/`: SQLite storage, rollups and `migrations/`
- `internal/config/`, `internal/settings/`: file configuration, and settings changed in the dashboard
- `internal/web/`, `web/static/`: the JSON API and the dashboard
- `docs/SPEC.md`, `docs/API.md`: design, configuration and API reference. Update them with the code.

## Constraints

- Keep it a single static binary: no cgo, no separate frontend build.
- No telemetry. It contacts only what the user configured.
- The container runs with a read-only filesystem and only `NET_RAW`. Only `/data` is writable.
- Upgrades must keep existing data and settings.

## Shipping

Open a pull request to `main`. **Merging publishes the `latest` and `edge` Docker images**, so merge
only what is ready to run. A `v*` tag publishes a release.

This repo is public. Don't put real hostnames, addresses or network details in code, docs, tests or
pull requests.

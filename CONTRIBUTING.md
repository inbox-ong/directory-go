# Contributing to directory-go

Thanks for your interest. Issues and pull requests are welcome in English,
Portuguese or Spanish.

directory-go is a production-minded Directory of Participants (Open
Finance/PSD2) meant to be cloned and adapted by any OpenX ecosystem. See
"Adapting to another OpenX" in the [README](README.md) for what changes
between sectors.

## Running locally

```
cp .env.example .env   # fill in DIRECTORY_MASTER_KEY / DIRECTORY_ADMIN_TOKEN
docker compose up -d --build
```

The schema is applied at startup (`internal/dbmigrate`, via golang-migrate).

## Checks required before a PR

```
go build ./...
go vet ./...
gofmt -l .                          # must print nothing
go test ./...                       # unit tests, no database
go test -tags=integration ./...     # integration, needs `docker compose up -d postgres`
```

CI (`.github/workflows/ci.yml`) runs exactly this on every push and PR to
`main`, including the integration tests against a real Postgres service.

## Code style

- No ORM: explicit SQL through `sqlc` (`internal/storage/queries/*.sql`,
  see `sqlc.yaml`). If you change a query or the schema (`migrations/`), run
  `sqlc generate` again and review the generated diff.
- `internal/domain` stays free of database driver details; pgtype ↔ domain
  conversions live in `internal/storage/convert.go`.
- Comment only where the *why* is not obvious (a design decision, a pitfall).
  Existing comments are in Portuguese; new ones may be in English.
- Error codes (`errors[].code`, see `internal/httpapi/server.go`) are stable
  English tokens (`NOT_FOUND`, `INVALID_PARAMETER`, etc.); the human text
  (`title`/`detail`) is translated through `internal/i18n`.

## Migrations

`migrations/000N_name.up.sql` / `.down.sql`, applied with golang-migrate and
embedded in the binary (`migrations/embed.go`). Never edit a migration that is
already on `main`; add a new one.

## Security issues

Do not open public issues for vulnerabilities; see [SECURITY.md](SECURITY.md).

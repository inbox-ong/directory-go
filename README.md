# directory-go

**English** · [Português](README.pt-BR.md) · [Español](README.es.md)

[![CI](https://github.com/inbox-ong/directory-go/actions/workflows/ci.yml/badge.svg)](https://github.com/inbox-ong/directory-go/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

A Directory of Participants (Open Finance/PSD2) written in Go and built
for production from day one: Postgres, PKI/JWS with the standard library
plus go-jose, private keys encrypted at rest (never plain text), and
explicit SQL through sqlc, with no ORM.

Any OpenX ecosystem (Open Finance, Open Insurance, Open Health, etc.) can
clone and reconfigure it — see "Adapting to another OpenX" below. A
separate web console, [web-directory-go](https://github.com/inbox-ong/web-directory-go),
runs on top of this API.

## Self-registration, multiple users and functional validation

Besides direct registration through the API (admin token,
`POST /admin/institutions`), an institution can register itself:

1. `POST /register` (public, rate limited per IP) requires
   `organisationName`, `adminEmail` and `adminPassword` (at least 12
   characters). It creates the institution with status `Pending` (never
   listed in `/participants`) together with its first user (role
   `admin`), and returns a session right away (auto-login, shown once).
2. A verification email is sent at that moment
   (`GET /verify-email?token=...`). Without SMTP configured
   (`DIRECTORY_SMTP_HOST`), its content is only logged
   (`docker compose logs app`), which is handy for dev and demos.
   **Verifying the email is required before activation** (see below);
   login and general API use are not blocked before that.
3. The institution completes its own record (with a session or a
   service credential, see below): `jwksUri` and at least one
   authorisation server with a `dcrRegistrationUri`.
4. `POST /admin/institutions/{id}/activate` runs a real functional
   validation, not just a check of what was declared: it confirms the
   user's email was verified, makes a real mTLS call to the
   `dcrRegistrationUri` (RFC 7591, proving the institution implements
   DCR) and a real GET on the `jwksUri` (proving the JWK Set responds).
   It only activates (`Pending` -> `Active`) if everything passes, and
   can be rerun freely.

**Multiple users per institution**: `POST /admin/institutions/{id}/users`
(role `admin`) creates more users (`admin` or `viewer`; a viewer can only
read, and `requireCanWrite` blocks every write). The last `admin` of an
institution can never be removed. `POST /login` / `POST /admin/logout`
handle sessions; `POST /password-reset` + `POST /password-reset/confirm`
handle forgotten passwords (a reset ends every existing session).
Automation can use an optional **service credential**
(`POST /admin/institutions/{id}/service-credential`, issued by a
logged-in admin).

Outgoing calls made by the functional validation go through an SSRF
guard (`internal/httpapi/ssrf.go`) that, by default, refuses private and
loopback addresses. It has to be turned off
(`DIRECTORY_ALLOW_PRIVATE_VALIDATION_TARGETS=true`) to validate
participants running on a private network (such as a simulated test
ecosystem). In an installation with real institutions, keep it on.

## Certificate-bound mTLS tokens (sender-constrained)

`POST /login`, `POST /register` and
`POST /admin/institutions/{id}/service-credential` optionally accept an
mTLS client certificate (forwarded by the reverse proxy in
`X-SSL-Client-Cert`, URL-encoded PEM). When a certificate is presented,
the issued session or credential is bound to it (SHA-256 thumbprint,
RFC 8705): every later authenticated call with that token **must**
present the same certificate or it is rejected (401), even if the Bearer
token itself is correct. A leaked token alone is useless without the
certificate's private key.

The certificate does not need to come from any particular CA;
self-signed works (RFC 8705 §3: this mechanism is about binding, not
about authenticating through a chain of trust). To create one:

```
openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout client.key -out client.crt -days 3650 \
  -subj "/CN=your-institution"
```

And present it on every call:

```
curl --cert client.crt --key client.key \
  -X POST https://directory.example.com/login \
  -d '{"email":"...","password":"..."}'
```

If you lose the private key, log in or issue a credential again (with no
certificate, or with a new one) to bind a new certificate.

`DIRECTORY_REQUIRE_MTLS_BINDING=true` makes a certificate **mandatory** at
those three endpoints (no certificate → `400`). When off (the default),
plain Bearer behaviour is kept, but a certificate that is presented is
always recorded and always required afterwards, regardless of the flag:
turning it on later does not lock out anyone who was already presenting
a certificate; it only refuses new issuances without one.

**Known residual risk**: this is only safe if the app cannot be reached
except through the reverse proxy; otherwise any caller could forge the
`X-SSL-Client-Cert` header directly. Enforcing that at the network or
firewall level is the host's responsibility and outside this code.

## Passkeys (WebAuthn): strong human login

The mTLS binding above is meant for service credentials (system to
system: the institution calling the API with its certificate). It does
not work for **human** login in a web console: the binding is enforced
on every request, and a console acting as a BFF (the only sensible way
to keep sessions server-side) could never present the browser's
certificate on later calls. WebAuthn/passkeys solve this: the ceremony
happens once, at login, and the result is a normal Bearer session from
then on.

`DIRECTORY_WEBAUTHN_RP_ID` / `_RP_DISPLAY_NAME` / `_RP_ORIGIN` configure
the Relying Party. **The RP ID is the console's domain** (where
`navigator.credentials.create/get` runs in the browser), not this
service's. An empty RP ID (the default) makes `/webauthn/*` unavailable
(`503`) instead of refusing to start: an optional capability, like
SMTP, Redis and OpenTelemetry.

Endpoints: `POST /webauthn/login/begin` + `/finish` (public; tries an
institution user first, then a superadmin, the same order as password
login) and `POST/GET/DELETE /admin/webauthn/*` (authenticated; register,
list and remove passkeys of your own account). Passkeys are additive and
never replace the password, which always remains available.

## Observability

`GET /metrics` (Prometheus; block it at the reverse proxy so it is not
public, the service does not do that by itself) and optional
OpenTelemetry tracing (only enabled when `OTEL_EXPORTER_OTLP_ENDPOINT`
is set; without it there is no overhead). `GET /` is a real health
check: it checks Postgres instead of always answering 200.

## API: OpenAPI specification

`GET /openapi.yaml` serves the specification (OpenAPI 3.0.3) embedded in
the binary (`internal/openapi`), so it always matches the running
version.

## Rate limiting

`/register`, `/login` and `/password-reset` are limited per IP
(`RateLimiter`, `internal/httpapi/ratelimit.go`). By default the quota
lives in memory, which is correct and enough for a single replica. With
`DIRECTORY_REDIS_URL` set, the quota is shared through Redis; you only
need that when running more than one replica behind a load balancer
(each in-memory replica would have its own quota, multiplying the real
limit by N) or when quotas must survive a restart.

## Adapting to another OpenX

What to change when cloning this for a different ecosystem (Open
Insurance, Open Health, etc.):

- `DIRECTORY_ECOSYSTEM_NAME` goes into the root CA Subject. The default
  does not mention Open Finance.
- `api_resources.api_family_type` and `institutions.roles` are free text
  in the schema (no `CHECK` tied to Brazilian values): register your
  sector's taxonomy without changing code.
- Error codes (`errors[].code`) are stable English tokens (`NOT_FOUND`,
  `INVALID_PARAMETER`, etc.), and the human text (`title`/`detail`) has
  real i18n (`internal/i18n`): English by default, Portuguese with
  `Accept-Language: pt-BR`. Adding a language means completing the
  catalog in `internal/i18n/messages.go`
  (`TestCatalog_EveryKeyHasBothLocales` makes sure no key is left
  untranslated).

## Running locally

```
cp .env.example .env   # fill in DIRECTORY_MASTER_KEY / DIRECTORY_ADMIN_TOKEN
docker compose up -d --build
```

The API listens on `http://localhost:8090` and Postgres on
`localhost:5442`. The schema is applied automatically at startup
(`internal/dbmigrate`, via golang-migrate); there is no manual migration
step.

## Tests

```
go test ./...                       # unit tests: pki/jws/secrets, no database
go test -tags=integration ./...     # integration: needs `docker compose up -d postgres`
```

Integration tests live in the repository and run in CI on every PR. They
use a separate `directory_test` database (created and migrated
automatically on the same Postgres instance as `docker-compose.yml`), and
each test creates its own institutions with unique names, so execution
order does not matter.

## Production

`docker-compose.prod.yml` is an example production overlay: it drops the
local Postgres (uses `CENTRAL_DIRECTORY_DATABASE_URL`), limits memory,
rotates logs and publishes the port on `127.0.0.1` only, to sit behind a
reverse proxy (which should also forward `X-SSL-Client-Cert` if you use
mTLS, and block `/metrics`):

```
docker compose -f docker-compose.yml -f docker-compose.prod.yml up -d --build
```

## Contributing

See [`CONTRIBUTING.md`](CONTRIBUTING.md) and, for security issues,
[`SECURITY.md`](SECURITY.md). CI (`.github/workflows/ci.yml`) runs build,
vet, gofmt, unit tests and integration tests (against a real Postgres)
on every push and PR to `main`.

## License

[MIT](LICENSE).

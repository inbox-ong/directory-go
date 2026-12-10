# Security policy

**English** · Português e español abaixo / abajo.

This project handles PKI (a root CA), JWS signing and mTLS, so please
treat any security finding with extra care.

## Reporting a vulnerability

**Do not open a public issue.** Report privately through
[GitHub Security Advisories](https://github.com/inbox-ong/directory-go/security/advisories/new)
or by email to **code@open.dev.br**.

If possible, include the affected version or commit, steps to reproduce
and the impact (what an attacker could do).

## Scope

This is a reference implementation and simulator; by default it does not
store real end-user data. The following are still treated as security
vulnerabilities (not "missing features"):

- Any way to bypass the SSRF guard (`internal/httpapi/ssrf.go`) in the
  functional validation (`POST .../activate`).
- Any way for an institution credential (self-registration,
  `POST /register`) to act on another institution without being a
  superadmin (see `requireInstitutionOrAdminToken` /
  `requireOwnInstitution` in `internal/httpapi/middleware.go`).
- Exposure of the root CA private key or the JWS signing key outside the
  show-once flow (`internal/secrets`, `internal/pki`).
- Bypassing the rate limit of `POST /register`, `/login` or
  `/password-reset` (`internal/httpapi/ratelimit.go`).
- Using a certificate-bound token without the bound certificate.

---

**Português:** não abra issue pública. Reporte em particular pelo
GitHub Security Advisories (link acima) ou pelo e-mail
**code@open.dev.br**, com versão, passos para reproduzir e impacto.

**Español:** no abra un issue público. Repórtelo en privado por GitHub
Security Advisories (enlace arriba) o al correo **code@open.dev.br**,
con versión, pasos para reproducir e impacto.

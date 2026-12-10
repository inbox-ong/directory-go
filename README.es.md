# directory-go

[English](README.md) · [Português](README.pt-BR.md) · **Español**

[![CI](https://github.com/inbox-ong/directory-go/actions/workflows/ci.yml/badge.svg)](https://github.com/inbox-ong/directory-go/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Directorio de Participantes (Open Finance/PSD2) escrito en Go y pensado
para producción desde el inicio: Postgres, PKI/JWS con la biblioteca
estándar más go-jose, claves privadas cifradas en reposo (nunca en texto
plano) y SQL explícito con sqlc, sin ORM.

Cualquier ecosistema OpenX (Open Finance, Open Insurance, Open Health,
etc.) puede clonarlo y reconfigurarlo; ver "Adaptar a otro OpenX" más
abajo. Una consola web aparte,
[web-directory-go](https://github.com/inbox-ong/web-directory-go), funciona
sobre esta API.

## Autorregistro, múltiples usuarios y validación funcional

Además del registro directo por la API (token de administrador,
`POST /admin/institutions`), una institución puede registrarse sola:

1. `POST /register` (público, con límite por IP) exige
   `organisationName`, `adminEmail` y `adminPassword` (mínimo 12
   caracteres). Crea la institución con estado `Pending` (nunca aparece
   en `/participants`) junto con su primer usuario (rol `admin`) y
   devuelve una sesión al instante (inicio de sesión automático, se
   muestra una sola vez).
2. En ese momento se envía un correo de verificación
   (`GET /verify-email?token=...`). Sin SMTP configurado
   (`DIRECTORY_SMTP_HOST`), el contenido solo se registra en el log
   (`docker compose logs app`), útil para desarrollo y demostraciones.
   **Verificar el correo es requisito para activar** (ver abajo); el
   inicio de sesión y el uso general de la API no se bloquean antes.
3. La institución completa su propio registro (con una sesión o una
   credencial de servicio, ver abajo): `jwksUri` y al menos un
   authorisation server con `dcrRegistrationUri`.
4. `POST /admin/institutions/{id}/activate` hace una validación
   funcional real, no solo de lo declarado: confirma que el correo del
   usuario fue verificado, hace una llamada mTLS real al
   `dcrRegistrationUri` (RFC 7591, prueba que implementa DCR) y un GET
   real al `jwksUri` (prueba que el JWK Set responde). Solo activa
   (`Pending` -> `Active`) si todo pasa, y se puede repetir libremente.

**Varios usuarios por institución**: `POST /admin/institutions/{id}/users`
(rol `admin`) crea más usuarios (`admin` o `viewer`; un viewer solo lee
y `requireCanWrite` bloquea cualquier escritura). Nunca se puede quitar
el último `admin` de una institución. `POST /login` /
`POST /admin/logout` manejan la sesión; `POST /password-reset` +
`POST /password-reset/confirm` sirven para contraseñas olvidadas
(restablecerla cierra todas las sesiones existentes). Para automatizar
existe una **credencial de servicio** opcional
(`POST /admin/institutions/{id}/service-credential`, emitida por un
administrador con sesión iniciada).

Las llamadas salientes de la validación funcional pasan por una
protección contra SSRF (`internal/httpapi/ssrf.go`) que, por defecto,
rechaza direcciones privadas y de loopback. Hay que desactivarla
(`DIRECTORY_ALLOW_PRIVATE_VALIDATION_TARGETS=true`) para validar
participantes en una red privada (como en un ecosistema simulado de
pruebas). En una instalación con instituciones reales, déjala activa.

## Tokens vinculados a certificado mTLS (sender-constrained)

`POST /login`, `POST /register` y
`POST /admin/institutions/{id}/service-credential` aceptan, de forma
opcional, un certificado de cliente mTLS (reenviado por el proxy inverso
en `X-SSL-Client-Cert`, PEM codificado en URL). Si se presenta un
certificado, la sesión o credencial emitida queda vinculada a él
(huella SHA-256, RFC 8705): toda llamada autenticada posterior con ese
token **debe** presentar el mismo certificado o se rechaza (401), aunque
el token Bearer sea correcto. Un token filtrado no sirve sin la clave
privada del certificado.

El certificado no necesita venir de ninguna CA en particular; uno
autofirmado funciona (RFC 8705 §3: el mecanismo trata de vincular, no de
autenticar por cadena de confianza). Para generar uno:

```
openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout client.key -out client.crt -days 3650 \
  -subj "/CN=su-institucion"
```

Y presentarlo en cada llamada:

```
curl --cert client.crt --key client.key \
  -X POST https://directory.example.com/login \
  -d '{"email":"...","password":"..."}'
```

Si pierde la clave privada, inicie sesión o emita una credencial de
nuevo (sin certificado o con uno nuevo) para vincular otro certificado.

`DIRECTORY_REQUIRE_MTLS_BINDING=true` vuelve **obligatorio** el
certificado en esos tres puntos (sin certificado → `400`). Desactivada
(por defecto), se mantiene el comportamiento Bearer simple, pero un
certificado presentado siempre se guarda y siempre se exige después,
sin importar la opción: activarla más tarde no deja fuera a quien ya
presentaba certificado; solo rechaza emisiones nuevas sin uno.

**Riesgo residual conocido**: esto solo es seguro si la aplicación no
es accesible fuera del proxy inverso; de lo contrario, cualquiera podría
falsificar el encabezado `X-SSL-Client-Cert`. Garantizarlo en la red o
el firewall es responsabilidad de quien aloja la instancia, fuera de
este código.

## Passkeys (WebAuthn): inicio de sesión humano fuerte

El vínculo mTLS de arriba está pensado para credenciales de servicio
(sistema a sistema: la institución llamando a la API con su
certificado). No sirve para el inicio de sesión **humano** en una
consola web: el vínculo se exige en cada solicitud, y una consola que
funcione como BFF (la única forma sensata de guardar la sesión en el
servidor) nunca podría volver a presentar el certificado del navegador.
WebAuthn/passkeys lo resuelve: la ceremonia ocurre una vez, en el inicio
de sesión, y a partir de ahí es una sesión Bearer normal.

`DIRECTORY_WEBAUTHN_RP_ID` / `_RP_DISPLAY_NAME` / `_RP_ORIGIN` configuran
el Relying Party. **El RP ID es el dominio de la consola** (donde corre
`navigator.credentials.create/get` en el navegador), no el de este
servicio. Con el RP ID vacío (por defecto), `/webauthn/*` queda no
disponible (`503`) en lugar de impedir el arranque: una capacidad
opcional, igual que SMTP, Redis y OpenTelemetry.

Endpoints: `POST /webauthn/login/begin` + `/finish` (públicos; prueban
primero un usuario de institución y después un superadmin, el mismo
orden que el inicio de sesión con contraseña) y
`POST/GET/DELETE /admin/webauthn/*` (autenticados; registran, listan y
eliminan passkeys de la propia cuenta). Las passkeys se suman y nunca
reemplazan la contraseña, que sigue siempre disponible.

## Observabilidad

`GET /metrics` (Prometheus; bloquéelo en el proxy inverso para que no
quede público, el servicio no lo hace solo) y trazas OpenTelemetry
opcionales (solo se activan si `OTEL_EXPORTER_OTLP_ENDPOINT` está
definida; sin ella no hay costo). `GET /` es un chequeo de salud real:
consulta Postgres en lugar de responder 200 siempre.

## API: especificación OpenAPI

`GET /openapi.yaml` sirve la especificación (OpenAPI 3.0.3) embebida en
el binario (`internal/openapi`), así que siempre coincide con la versión
en ejecución.

## Límite de solicitudes

`/register`, `/login` y `/password-reset` tienen límite por IP
(`RateLimiter`, `internal/httpapi/ratelimit.go`). Por defecto la cuota
se guarda en memoria, lo que es correcto y suficiente con una sola
réplica. Con `DIRECTORY_REDIS_URL`, la cuota se comparte por Redis; solo
hace falta con más de una réplica detrás de un balanceador (cada réplica
en memoria tendría su propia cuota, multiplicando el límite real por N)
o si las cuotas deben sobrevivir a un reinicio.

## Adaptar a otro OpenX

Qué cambiar al clonarlo para otro ecosistema (Open Insurance, Open
Health, etc.):

- `DIRECTORY_ECOSYSTEM_NAME` va en el Subject de la CA raíz. El valor
  por defecto no menciona Open Finance.
- `api_resources.api_family_type` e `institutions.roles` son texto libre
  en el esquema (sin `CHECK` atado a valores brasileños): registre la
  taxonomía de su sector sin cambiar código.
- Los códigos de error (`errors[].code`) son tokens estables en inglés
  (`NOT_FOUND`, `INVALID_PARAMETER`, etc.), y el texto para personas
  (`title`/`detail`) tiene i18n real (`internal/i18n`): inglés por
  defecto, portugués con `Accept-Language: pt-BR`. Para agregar un
  idioma basta completar el catálogo en `internal/i18n/messages.go`
  (`TestCatalog_EveryKeyHasBothLocales` garantiza que ninguna clave
  quede sin traducir).

## Ejecutar en local

```
cp .env.example .env   # complete DIRECTORY_MASTER_KEY / DIRECTORY_ADMIN_TOKEN
docker compose up -d --build
```

La API escucha en `http://localhost:8090` y Postgres en
`localhost:5442`. El esquema se aplica automáticamente al arrancar
(`internal/dbmigrate`, con golang-migrate); no hay que migrar a mano.

## Pruebas

```
go test ./...                       # unitarias: pki/jws/secrets, sin base de datos
go test -tags=integration ./...     # integración: requiere `docker compose up -d postgres`
```

Las pruebas de integración están en el repositorio y corren en el CI en
cada PR. Usan una base `directory_test` aparte (creada y migrada
automáticamente en la misma instancia Postgres del
`docker-compose.yml`), y cada prueba crea sus propias instituciones con
nombres únicos, así que el orden de ejecución no importa.

## Producción

`docker-compose.prod.yml` es un ejemplo de overlay de producción: quita
el Postgres local (usa `CENTRAL_DIRECTORY_DATABASE_URL`), limita la
memoria, rota los logs y publica el puerto solo en `127.0.0.1`, para
quedar detrás de un proxy inverso (que también debe reenviar
`X-SSL-Client-Cert` si usa mTLS y bloquear `/metrics`):

```
docker compose -f docker-compose.yml -f docker-compose.prod.yml up -d --build
```

## Contribuir

Vea [`CONTRIBUTING.md`](CONTRIBUTING.md) y, para fallas de seguridad,
[`SECURITY.md`](SECURITY.md). El CI (`.github/workflows/ci.yml`) ejecuta
build, vet, gofmt, pruebas unitarias y de integración (contra un
Postgres real) en cada push y PR a `main`.

## Licencia

[MIT](LICENSE).

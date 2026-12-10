# directory-go

[English](README.md) · **Português** · [Español](README.es.md)

[![CI](https://github.com/inbox-ong/directory-go/actions/workflows/ci.yml/badge.svg)](https://github.com/inbox-ong/directory-go/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Diretório de Participantes (Open Finance/PSD2) em Go, pensado desde o
início para produção: Postgres, PKI/JWS via stdlib + go-jose, chaves
privadas cifradas em repouso (nunca texto puro) e SQL explícito com
sqlc, sem ORM.

Pode ser clonado e reconfigurado por qualquer ecossistema OpenX (Open
Finance, Open Insurance, Open Health etc.) — ver "Adaptando para outro
OpenX" abaixo. Há um console web separado, o
[web-directory-go](https://github.com/inbox-ong/web-directory-go), que usa
esta API.

## Auto-cadastro, multiusuário e validação funcional

Além do cadastro direto via API (token de admin, `POST /admin/institutions`),
uma instituição pode se auto-cadastrar:

1. `POST /register` (público, rate limitado por IP) — exige
   `organisationName`, `adminEmail` e `adminPassword` (mínimo 12
   caracteres). Cria a instituição em status `Pending` (nunca aparece em
   `/participants`) junto com o primeiro usuário (role `admin`) e já
   devolve uma sessão (auto-login, show-once).
2. Um e-mail de verificação é enviado nesse momento (`GET
   /verify-email?token=...`) — sem SMTP configurado
   (`DIRECTORY_SMTP_HOST`), o conteúdo só é logado (`docker compose logs
   app`), útil pra dev/demo. **Verificar o e-mail é pré-requisito pra
   ativar** (ver abaixo) — login e uso geral da API não ficam bloqueados
   antes disso.
3. A instituição completa o próprio cadastro (via sessão ou credencial
   de serviço, ver abaixo): `jwksUri`, ao menos uma authorisation server
   com `dcrRegistrationUri`.
4. `POST /admin/institutions/{id}/activate` — validação funcional de
   verdade (não só o que foi alegado no cadastro): confirma que o e-mail
   do usuário foi verificado, faz uma chamada mTLS real pro
   `dcrRegistrationUri` (RFC 7591, prova que sabe implementar DCR) e um
   GET real no `jwksUri` (prova que o JWK Set responde). Só ativa
   (`Pending` -> `Active`) se tudo passar. Reexecutável livremente.

**Múltiplos usuários por instituição**: `POST /admin/institutions/{id}/users`
(role `admin`) cria mais usuários (`admin` ou `viewer` — viewer só lê,
`requireCanWrite` bloqueia qualquer escrita). Nunca dá pra remover o
último `admin` de uma instituição. `POST /login`/`POST /admin/logout`
pra sessão; `POST /password-reset` + `POST /password-reset/confirm`
pra quem esquecer a senha (redefinir derruba todas as sessões
existentes). Para automação existe uma **credencial de serviço**
opcional (`POST /admin/institutions/{id}/service-credential`, emitida
por um admin logado).

Chamadas de saída da validação funcional passam por uma guarda de SSRF
(`internal/httpapi/ssrf.go`) — por padrão recusam endereço
privado/loopback. Precisa ficar desligada
(`DIRECTORY_ALLOW_PRIVATE_VALIDATION_TARGETS=true`) pra validar
participantes que rodam em rede privada (como num ecossistema simulado
de testes) — numa instalação com instituições de verdade, deixe
desligada.

## Tokens vinculados a certificado mTLS (sender-constrained)

`POST /login`, `POST /register` e `POST /admin/institutions/{id}/service-credential`
aceitam opcionalmente um certificado de cliente mTLS (repassado pelo
proxy reverso via `X-SSL-Client-Cert`, PEM URL-encoded). Se um
certificado for apresentado, a sessão/credencial emitida fica vinculada
a ele (thumbprint SHA-256, RFC 8705) — toda chamada autenticada seguinte
com aquele token **precisa** apresentar o mesmo certificado, ou é
recusada (401), mesmo que o Bearer token em si esteja correto. Isso
protege contra vazamento de token sozinho: sem a chave privada do
certificado, um token roubado não serve pra nada.

O certificado não precisa ser emitido por nenhuma CA em particular —
autoassinado funciona (RFC 8705 §3, este mecanismo é sobre vincular,
não sobre autenticar via cadeia de confiança). Pra gerar um:

```
openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout client.key -out client.crt -days 3650 \
  -subj "/CN=sua-instituicao"
```

E apresentar em toda chamada:

```
curl --cert client.crt --key client.key \
  -X POST https://directory.example.com/login \
  -d '{"email":"...","password":"..."}'
```

Se perder a chave privada, é preciso logar/gerar credencial de novo
(sem certificado, ou com um novo) pra vincular um certificado novo.

`DIRECTORY_REQUIRE_MTLS_BINDING=true` torna a apresentação de
certificado **obrigatória** nesses três pontos (sem certificado → `400`).
Desligada (default), o comportamento de Bearer puro de antes é
preservado — mas o certificado, quando apresentado, é sempre gravado e
sempre exigido depois, independente da flag: ligá-la mais tarde não
invalida quem já vinha apresentando certificado por conta própria, só
passa a recusar emissões novas sem um.

**Risco residual conhecido**: este mecanismo só é seguro se o app não
puder ser alcançado por fora do proxy reverso — do contrário, qualquer
chamador poderia forjar o header `X-SSL-Client-Cert` diretamente. A
rede/firewall que garante isso é responsabilidade de quem hospeda a
instância, fora do escopo deste código.

## Passkeys (WebAuthn) — login humano forte de dispositivo

mTLS acima é pensado pra credencial de serviço (sistema-a-sistema — a
própria instituição chamando a API com seu certificado). Pra login
**humano** num console web, mTLS não serve: o vínculo é reforçado a
cada requisição, e um console que funcione como BFF (a única forma
sensata de guardar sessão server-side) nunca teria como reapresentar o
certificado do navegador nas chamadas seguintes. WebAuthn/passkey
resolve isso — a cerimônia só acontece uma vez, no login, e o
resultado é uma sessão Bearer normal dali em diante.

`DIRECTORY_WEBAUTHN_RP_ID`/`_RP_DISPLAY_NAME`/`_RP_ORIGIN` configuram
o Relying Party — **RPID é o domínio do console** (quem roda
`navigator.credentials.create/get` no navegador), não deste serviço.
`RPID` vazio (default) deixa `/webauthn/*` indisponível (`503`) em vez
de recusar subir — capacidade real opcional, mesmo padrão de SMTP/
Redis/OTel.

Endpoints: `POST /webauthn/login/begin`+`/finish` (público, tenta
instituição depois superadmin, mesma ordem do login por senha) e
`POST/GET/DELETE /admin/webauthn/*` (autenticado, cadastra/lista/
remove passkeys da própria conta). Passkey é aditivo — nunca substitui
a senha, que continua sempre disponível.

## Observabilidade

`GET /metrics` (Prometheus — bloqueie no proxy reverso pra não ficar
público, o serviço não faz isso sozinho) e tracing OpenTelemetry
opcional (só ativa se `OTEL_EXPORTER_OTLP_ENDPOINT` estiver configurada;
sem ela, zero overhead). `GET /` é um healthcheck de verdade — confere o
Postgres, não responde 200 incondicionalmente.

## API — especificação OpenAPI

`GET /openapi.yaml` serve a especificação (OpenAPI 3.0.3) embutida no
próprio binário (`internal/openapi`) — sempre reflete exatamente a
versão em execução, nunca um arquivo separado que pode ficar
desatualizado.

## Rate limiting

`/register`, `/login` e `/password-reset` são limitados por IP
(`RateLimiter`, `internal/httpapi/ratelimit.go`). Por padrão a cota é
guardada em memória — correto e suficiente enquanto o serviço roda
numa única réplica. Configurando `DIRECTORY_REDIS_URL`, a mesma cota
passa a ser compartilhada via Redis — necessário só se este serviço
rodar com mais de uma réplica atrás de um load balancer (cada réplica
em memória teria sua própria cota, multiplicando o limite de fato por
N réplicas) ou precisar sobreviver a um restart sem resetar as cotas.

## Adaptando para outro OpenX

Pontos que precisam mudar pra clonar isto num ecossistema diferente
(Open Insurance, Open Health, etc.):

- `DIRECTORY_ECOSYSTEM_NAME` — vai no Subject da CA raiz. Default não
  menciona Open Finance.
- `api_resources.api_family_type` e `institutions.roles` já são texto
  livre no schema (sem `CHECK` amarrando a valores brasileiros) — cadastre
  a taxonomia do seu setor sem mudar código.
- Os códigos de erro (`errors[].code`) são tokens estáveis em inglês
  (`NOT_FOUND`, `INVALID_PARAMETER`, etc.), e o texto humano
  (`title`/`detail`) já tem i18n de verdade (`internal/i18n`) — inglês por
  padrão, português via `Accept-Language: pt-BR`. Adicionar outro idioma
  é só completar o catálogo em `internal/i18n/messages.go`
  (`TestCatalog_EveryKeyHasBothLocales` garante que nenhuma chave fique
  sem tradução).

## Rodando localmente

```
cp .env.example .env   # preencha DIRECTORY_MASTER_KEY / DIRECTORY_ADMIN_TOKEN
docker compose up -d --build
```

A API responde em `http://localhost:8090` e o Postgres em
`localhost:5442`. O schema é aplicado automaticamente no boot (`internal/dbmigrate`, via
golang-migrate) — não é preciso rodar migração à mão.

## Testes

```
go test ./...                       # unitários — pki/jws/secrets, sem banco
go test -tags=integration ./...     # integração — exige `docker compose up -d postgres`
```

Os testes de integração ficam no repositório e rodam no CI a cada PR.
Eles usam um banco `directory_test` separado (criado e migrado
automaticamente na mesma instância Postgres do `docker-compose.yml`), e
cada teste cria suas próprias instituições com nomes únicos, então a
ordem de execução não importa.

## Produção

`docker-compose.prod.yml` é um exemplo de overlay de produção: tira o
Postgres local (usa `CENTRAL_DIRECTORY_DATABASE_URL`), limita a memória,
rotaciona logs e publica a porta só em `127.0.0.1`, para ficar atrás de
um proxy reverso (que também deve repassar `X-SSL-Client-Cert` se você
usar mTLS e bloquear `/metrics`):

```
docker compose -f docker-compose.yml -f docker-compose.prod.yml up -d --build
```

## Contribuindo

Ver [`CONTRIBUTING.md`](CONTRIBUTING.md) e, para falhas de segurança,
[`SECURITY.md`](SECURITY.md). CI (`.github/workflows/ci.yml`) roda build, vet,
gofmt, testes unitários e de integração (contra Postgres real) em todo
push/PR pra `main`.

## Licença

[MIT](LICENSE).

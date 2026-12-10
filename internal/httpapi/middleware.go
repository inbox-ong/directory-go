package httpapi

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"net/http"
	"strings"

	"github.com/inbox-ong/directory-go/internal/domain"
	"github.com/inbox-ong/directory-go/internal/i18n"
)

type ctxKey int

const (
	ctxKeySuperAdmin ctxKey = iota
	ctxKeyInstitutionID
	ctxKeyRole
	ctxKeySessionTokenHash
	ctxKeyUserEmail
	ctxKeyEmailVerified
	ctxKeyUserID
	ctxKeySuperadminID
	ctxKeySuperadminEmail
)

// requireInstitutionOrAdminToken exige "Authorization: Bearer <token>",
// aceitando quatro tipos de credencial, nessa ordem:
//  1. o token de admin global (DIRECTORY_ADMIN_TOKEN) — superadmin,
//     acesso irrestrito a qualquer instituição, comparação em tempo
//     constante pra não vazar o token por timing. Credencial de
//     emergência/bootstrap — continua existindo mesmo depois do login
//     de superadmin de verdade abaixo, mesmo padrão AWS/Kubernetes de
//     chave estática + usuários reais lado a lado;
//  2. um token de sessão de superadmin (POST /superadmin/login) —
//     mesmo poder irrestrito do token fixo, só que como login de
//     verdade (e-mail+senha) em vez de uma chave estática;
//  3. um token de sessão de usuário (POST /login, ou o auto-login de
//     POST /register) — escopado à instituição do usuário, com o role
//     dele (admin ou viewer, ver requireCanWrite);
//  4. a credencial de serviço de uma instituição (emitida por um admin
//     via POST .../service-credential, ver auth.go) — escopada, sem
//     role específico (tratada como admin-equivalente: representa a
//     própria instituição, não uma pessoa).
//
// O escopo (institutionID) é resolvido aqui e checado depois, por
// findInstitutionByID/findAuthServerByID/findApiResourceByID/
// findDiscoveryEndpointByID, que já são o ponto central por onde todo
// handler resolve o recurso que vai tocar.
func (s *Server) requireInstitutionOrAdminToken(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		header := r.Header.Get("Authorization")
		const prefix = "Bearer "

		if !strings.HasPrefix(header, prefix) {
			writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", i18n.MsgMissingAuthHeader)
			return
		}
		token := strings.TrimPrefix(header, prefix)

		if subtle.ConstantTimeCompare([]byte(token), []byte(s.adminToken)) == 1 {
			ctx := context.WithValue(r.Context(), ctxKeySuperAdmin, true)
			next.ServeHTTP(w, r.WithContext(ctx))
			return
		}

		tokenHash := hashCredential(token)

		if admin, err := s.store.GetSuperadminByValidSessionTokenHash(r.Context(), tokenHash); err == nil {
			ctx := r.Context()
			ctx = context.WithValue(ctx, ctxKeySuperAdmin, true)
			ctx = context.WithValue(ctx, ctxKeySessionTokenHash, tokenHash)
			ctx = context.WithValue(ctx, ctxKeySuperadminID, admin.ID)
			ctx = context.WithValue(ctx, ctxKeySuperadminEmail, admin.Email)
			next.ServeHTTP(w, r.WithContext(ctx))
			return
		}

		if user, boundThumbprint, err := s.store.GetUserByValidSessionTokenHash(r.Context(), tokenHash); err == nil {
			if !enforceMTLSBinding(w, r, boundThumbprint) {
				return
			}
			ctx := r.Context()
			ctx = context.WithValue(ctx, ctxKeyInstitutionID, user.InstitutionID)
			ctx = context.WithValue(ctx, ctxKeyRole, user.Role)
			ctx = context.WithValue(ctx, ctxKeySessionTokenHash, tokenHash)
			ctx = context.WithValue(ctx, ctxKeyUserID, user.ID)
			ctx = context.WithValue(ctx, ctxKeyUserEmail, user.Email)
			ctx = context.WithValue(ctx, ctxKeyEmailVerified, user.EmailVerified())
			next.ServeHTTP(w, r.WithContext(ctx))
			return
		}

		inst, err := s.store.GetInstitutionByCredentialHash(r.Context(), tokenHash)
		if err != nil {
			writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", i18n.MsgInvalidToken)
			return
		}
		if !enforceMTLSBinding(w, r, inst.ServiceCredentialCertThumbprintSHA256) {
			return
		}

		ctx := context.WithValue(r.Context(), ctxKeyInstitutionID, inst.ID)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func hashCredential(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func isSuperAdmin(r *http.Request) bool {
	v, _ := r.Context().Value(ctxKeySuperAdmin).(bool)
	return v
}

// scopedInstitutionID devolve o id interno da instituição dona da
// credencial usada nesta request — só presente quando a request foi
// autenticada com sessão de usuário ou credencial de serviço (não com o
// token de admin global).
func scopedInstitutionID(r *http.Request) (int64, bool) {
	v, ok := r.Context().Value(ctxKeyInstitutionID).(int64)
	return v, ok
}

// roleFromContext só devolve algo quando a autenticação foi por sessão
// de usuário — nem superadmin nem credencial de serviço têm role
// (ambos são tratados como admin-equivalente, ver requireCanWrite).
func roleFromContext(r *http.Request) (domain.UserRole, bool) {
	v, ok := r.Context().Value(ctxKeyRole).(domain.UserRole)
	return v, ok
}

func sessionTokenHashFromContext(r *http.Request) (string, bool) {
	v, ok := r.Context().Value(ctxKeySessionTokenHash).(string)
	return v, ok
}

func userEmailFromContext(r *http.Request) (string, bool) {
	v, ok := r.Context().Value(ctxKeyUserEmail).(string)
	return v, ok
}

// userIDFromContext só devolve algo quando a autenticação foi por
// sessão de usuário de instituição (não superadmin, não credencial de
// serviço) — usado por GET /me e POST /me/password pra saber qual
// linha de `users` é "eu".
func userIDFromContext(r *http.Request) (int64, bool) {
	v, ok := r.Context().Value(ctxKeyUserID).(int64)
	return v, ok
}

// superadminIDFromContext/superadminEmailFromContext só devolvem algo
// quando a autenticação foi por uma sessão de superadmin de verdade
// (POST /superadmin/login) — o token fixo de bootstrap não representa
// uma linha em `superadmins`, então não tem id/e-mail próprios.
func superadminIDFromContext(r *http.Request) (int64, bool) {
	v, ok := r.Context().Value(ctxKeySuperadminID).(int64)
	return v, ok
}

func superadminEmailFromContext(r *http.Request) (string, bool) {
	v, ok := r.Context().Value(ctxKeySuperadminEmail).(string)
	return v, ok
}

// emailVerifiedFromContext só devolve algo quando a autenticação foi por
// sessão de usuário (superadmin/credencial de serviço não representam
// uma pessoa, então não têm e-mail pra verificar).
func emailVerifiedFromContext(r *http.Request) (bool, bool) {
	v, ok := r.Context().Value(ctxKeyEmailVerified).(bool)
	return v, ok
}

// requireVerifiedEmail nega acesso (422) se a request autenticou como
// sessão de usuário com e-mail ainda não verificado — superadmin e
// credencial de serviço sempre passam (não representam uma pessoa que
// precise confirmar posse de um endereço). Usado só em
// POST .../activate: virar um participante de verdade exige ter
// confirmado o e-mail informado no auto-cadastro.
func requireVerifiedEmail(w http.ResponseWriter, r *http.Request) bool {
	if isSuperAdmin(r) {
		return true
	}
	if verified, ok := emailVerifiedFromContext(r); ok && !verified {
		writeError(w, r, http.StatusUnprocessableEntity, "MISSING_PREREQUISITES", i18n.MsgEmailNotVerified)
		return false
	}
	return true
}

// actorDescription monta a identificação de "quem fez" pra log de
// auditoria — orgID é a instituição já resolvida pelo handler (evita
// mais uma consulta só pra logar).
func actorDescription(r *http.Request) string {
	if isSuperAdmin(r) {
		if email, ok := superadminEmailFromContext(r); ok {
			return "superadmin:" + email
		}
		return "superadmin"
	}
	if email, ok := userEmailFromContext(r); ok {
		return "user:" + email
	}
	return "service-credential"
}

// requireOwnInstitution nega acesso (403) se a request não for
// superadmin e não pertencer à instituição institutionID — resolvido
// por token.
func requireOwnInstitution(w http.ResponseWriter, r *http.Request, institutionID int64) bool {
	if isSuperAdmin(r) {
		return true
	}
	scopedID, ok := scopedInstitutionID(r)
	if !ok || scopedID != institutionID {
		writeError(w, r, http.StatusForbidden, "FORBIDDEN", i18n.MsgOnlyOwnInstitution)
		return false
	}
	return true
}

// requireCanWrite nega acesso (403) se a request autenticou como um
// usuário de sessão com role viewer — superadmin e credencial de
// serviço sempre passam (não têm role, são tratados como
// admin-equivalente). Chamado no topo de todo handler que muta estado,
// depois de requireOwnInstitution (via findInstitutionByID etc.) já ter
// garantido o escopo.
func requireCanWrite(w http.ResponseWriter, r *http.Request) bool {
	if isSuperAdmin(r) {
		return true
	}
	if role, ok := roleFromContext(r); ok && role == domain.RoleViewer {
		writeError(w, r, http.StatusForbidden, "FORBIDDEN", i18n.MsgOnlyAdminRoleCanWrite)
		return false
	}
	return true
}

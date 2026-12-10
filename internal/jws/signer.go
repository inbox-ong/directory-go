// Package jws assina e expõe a chave de assinatura de mensagem do
// Diretório — usada pra assinar software statements (DCR). Separada da
// chave da CA (ver internal/pki) de propósito: transporte (mTLS) e
// assinatura de mensagem (JWS) são papéis distintos no perfil FAPI real.
package jws

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"

	josejwk "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/inbox-ong/directory-go/internal/secrets"
)

const (
	signingKeyName = "jws-signing-key"
	algorithm      = josejwk.PS256
)

type Signer struct {
	keys secrets.KeyStore
}

func NewSigner(keys secrets.KeyStore) *Signer {
	return &Signer{keys: keys}
}

// EnsureSigningKey gera a chave de assinatura se ainda não existir —
// idempotente, mesma lógica de EnsureRootCA.
func (s *Signer) EnsureSigningKey(ctx context.Context) error {
	exists, err := s.keys.Exists(ctx, signingKeyName)
	if err != nil {
		return err
	}
	if exists {
		return nil
	}

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return fmt.Errorf("gerando chave de assinatura: %w", err)
	}

	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})

	return s.keys.Put(ctx, signingKeyName, keyPEM)
}

func (s *Signer) privateKey(ctx context.Context) (*rsa.PrivateKey, string, error) {
	keyPEM, err := s.keys.Get(ctx, signingKeyName)
	if err != nil {
		return nil, "", fmt.Errorf("chave de assinatura JWS ainda não existe — chame EnsureSigningKey primeiro: %w", err)
	}

	block, _ := pem.Decode(keyPEM)
	key, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	if err != nil {
		return nil, "", fmt.Errorf("decodificando chave de assinatura: %w", err)
	}

	// kid derivado do próprio material da chave — estável entre reinícios,
	// sem precisar persistir separadamente.
	sum := hexFingerprint(block.Bytes)

	return key, "directory-" + sum, nil
}

func hexFingerprint(b []byte) string {
	if len(b) < 4 {
		return hex.EncodeToString(b)
	}
	return hex.EncodeToString(b[:4])
}

// Sign assina os claims como um JWS compacto (PS256) — usado pro software
// statement. Quem verifica busca a chave pública em GET /jwks.json.
func (s *Signer) Sign(ctx context.Context, claims map[string]any) (string, error) {
	key, kid, err := s.privateKey(ctx)
	if err != nil {
		return "", err
	}

	signerKey := josejwk.SigningKey{Algorithm: algorithm, Key: key}
	joseSigner, err := josejwk.NewSigner(signerKey, &josejwk.SignerOptions{
		ExtraHeaders: map[josejwk.HeaderKey]any{"kid": kid, "typ": "JWT"},
	})
	if err != nil {
		return "", fmt.Errorf("criando signer JWS: %w", err)
	}

	payload, err := json.Marshal(claims)
	if err != nil {
		return "", fmt.Errorf("serializando claims: %w", err)
	}

	signed, err := joseSigner.Sign(payload)
	if err != nil {
		return "", fmt.Errorf("assinando: %w", err)
	}

	return signed.CompactSerialize()
}

// PublicJWKSet devolve o JWK Set público (nunca inclui a chave privada) —
// o corpo exato de GET /jwks.json.
func (s *Signer) PublicJWKSet(ctx context.Context) (josejwk.JSONWebKeySet, error) {
	key, kid, err := s.privateKey(ctx)
	if err != nil {
		return josejwk.JSONWebKeySet{}, err
	}

	jwk := josejwk.JSONWebKey{
		Key:       &key.PublicKey,
		KeyID:     kid,
		Algorithm: string(algorithm),
		Use:       "sig",
	}

	return josejwk.JSONWebKeySet{Keys: []josejwk.JSONWebKey{jwk}}, nil
}

// Verify confere um JWS compacto assinado por um JWKSet externo (usado
// quando o Diretório precisa validar a resposta assinada de um
// transmissor, não implementado ainda na Fase 1 — mas a assinatura fica
// pronta aqui pra reaproveitar quando precisar).
func Verify(jwsCompact string, jwks josejwk.JSONWebKeySet) (map[string]any, error) {
	tok, err := jwt.ParseSigned(jwsCompact, []josejwk.SignatureAlgorithm{algorithm})
	if err != nil {
		return nil, fmt.Errorf("JWS malformado: %w", err)
	}

	var claims map[string]any
	if err := tok.Claims(jwks, &claims); err != nil {
		return nil, fmt.Errorf("assinatura inválida: %w", err)
	}

	return claims, nil
}

package jws_test

import (
	"context"
	"encoding/base64"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/inbox-ong/directory-go/internal/jws"
	"github.com/inbox-ong/directory-go/internal/secrets"
)

func newTestKeyStore(t *testing.T) secrets.KeyStore {
	t.Helper()
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}
	ks, err := secrets.NewLocalKeyStore(t.TempDir(), base64.StdEncoding.EncodeToString(key))
	require.NoError(t, err)
	return ks
}

func TestSignAndVerify_RoundTrip(t *testing.T) {
	ctx := context.Background()
	signer := jws.NewSigner(newTestKeyStore(t))
	require.NoError(t, signer.EnsureSigningKey(ctx))

	claims := map[string]any{
		"iss":            "directory",
		"participant_id": "org-123",
		"org_name":       "Banco Teste",
	}

	token, err := signer.Sign(ctx, claims)
	require.NoError(t, err)
	assert.NotEmpty(t, token)

	jwks, err := signer.PublicJWKSet(ctx)
	require.NoError(t, err)
	require.Len(t, jwks.Keys, 1)

	got, err := jws.Verify(token, jwks)
	require.NoError(t, err)
	assert.Equal(t, "org-123", got["participant_id"])
	assert.Equal(t, "Banco Teste", got["org_name"])
}

func TestVerify_RejectsTamperedToken(t *testing.T) {
	ctx := context.Background()
	signer := jws.NewSigner(newTestKeyStore(t))
	require.NoError(t, signer.EnsureSigningKey(ctx))

	token, err := signer.Sign(ctx, map[string]any{"a": "b"})
	require.NoError(t, err)

	jwks, err := signer.PublicJWKSet(ctx)
	require.NoError(t, err)

	tampered := token[:len(token)-2] + "xx"
	_, err = jws.Verify(tampered, jwks)
	assert.Error(t, err)
}

func TestEnsureSigningKey_IsIdempotent(t *testing.T) {
	ctx := context.Background()
	signer := jws.NewSigner(newTestKeyStore(t))

	require.NoError(t, signer.EnsureSigningKey(ctx))
	first, err := signer.PublicJWKSet(ctx)
	require.NoError(t, err)

	require.NoError(t, signer.EnsureSigningKey(ctx))
	second, err := signer.PublicJWKSet(ctx)
	require.NoError(t, err)

	assert.Equal(t, first.Keys[0].KeyID, second.Keys[0].KeyID)
}

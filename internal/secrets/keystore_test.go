package secrets_test

import (
	"context"
	"encoding/base64"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/inbox-ong/directory-go/internal/secrets"
)

func randomMasterKey() string {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i * 7 % 256)
	}
	return base64.StdEncoding.EncodeToString(key)
}

func TestLocalKeyStore_PutGetRoundTrip(t *testing.T) {
	ctx := context.Background()
	ks, err := secrets.NewLocalKeyStore(t.TempDir(), randomMasterKey())
	require.NoError(t, err)

	exists, err := ks.Exists(ctx, "does-not-exist")
	require.NoError(t, err)
	assert.False(t, exists)

	require.NoError(t, ks.Put(ctx, "my-secret", []byte("valor-secreto")))

	exists, err = ks.Exists(ctx, "my-secret")
	require.NoError(t, err)
	assert.True(t, exists)

	got, err := ks.Get(ctx, "my-secret")
	require.NoError(t, err)
	assert.Equal(t, "valor-secreto", string(got))
}

func TestLocalKeyStore_GetMissingReturnsErrNotFound(t *testing.T) {
	ks, err := secrets.NewLocalKeyStore(t.TempDir(), randomMasterKey())
	require.NoError(t, err)

	_, err = ks.Get(context.Background(), "nope")
	assert.ErrorIs(t, err, secrets.ErrNotFound)
}

func TestLocalKeyStore_WrongMasterKeyFailsToDecrypt(t *testing.T) {
	dir := t.TempDir()
	ctx := context.Background()

	ks1, err := secrets.NewLocalKeyStore(dir, randomMasterKey())
	require.NoError(t, err)
	require.NoError(t, ks1.Put(ctx, "secret", []byte("dado")))

	ks2, err := secrets.NewLocalKeyStore(dir, randomMasterKey0x99())
	require.NoError(t, err)

	_, err = ks2.Get(ctx, "secret")
	assert.Error(t, err)
}

func randomMasterKey0x99() string {
	key := make([]byte, 32)
	for i := range key {
		key[i] = 0x99
	}
	return base64.StdEncoding.EncodeToString(key)
}

func TestNewLocalKeyStore_RejectsWrongKeyLength(t *testing.T) {
	_, err := secrets.NewLocalKeyStore(t.TempDir(), base64.StdEncoding.EncodeToString([]byte("too-short")))
	assert.Error(t, err)
}

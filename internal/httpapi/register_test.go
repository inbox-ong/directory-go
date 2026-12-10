package httpapi

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGenerateCredential_HashMatchesPlaintext(t *testing.T) {
	plaintext, hash, err := generateCredential()
	require.NoError(t, err)
	assert.NotEmpty(t, plaintext)
	assert.NotEmpty(t, hash)
	assert.Equal(t, hashCredential(plaintext), hash)
}

func TestGenerateCredential_IsUniqueEachCall(t *testing.T) {
	p1, h1, err := generateCredential()
	require.NoError(t, err)
	p2, h2, err := generateCredential()
	require.NoError(t, err)

	assert.NotEqual(t, p1, p2)
	assert.NotEqual(t, h1, h2)
}

func TestHashCredential_WrongTokenProducesDifferentHash(t *testing.T) {
	assert.NotEqual(t, hashCredential("a"), hashCredential("b"))
}

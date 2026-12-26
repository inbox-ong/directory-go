package httpapi

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestInMemoryLimiter_AllowsUpToBurstThenBlocks(t *testing.T) {
	limiter := newInMemoryLimiter(3)
	defer limiter.Stop()
	ctx := context.Background()

	assert.True(t, limiter.Allow(ctx, "1.2.3.4"))
	assert.True(t, limiter.Allow(ctx, "1.2.3.4"))
	assert.True(t, limiter.Allow(ctx, "1.2.3.4"))
	assert.False(t, limiter.Allow(ctx, "1.2.3.4"), "quarta tentativa dentro do burst deveria ser bloqueada")
}

func TestInMemoryLimiter_TracksEachKeyIndependently(t *testing.T) {
	limiter := newInMemoryLimiter(1)
	defer limiter.Stop()
	ctx := context.Background()

	assert.True(t, limiter.Allow(ctx, "1.1.1.1"))
	assert.False(t, limiter.Allow(ctx, "1.1.1.1"))
	assert.True(t, limiter.Allow(ctx, "2.2.2.2"), "outra chave não deveria ser afetada pelo limite da primeira")
}

func TestInMemoryLimiter_CleanupRemovesStaleEntries(t *testing.T) {
	limiter := newInMemoryLimiter(1)
	defer limiter.Stop()
	ctx := context.Background()

	require.True(t, limiter.Allow(ctx, "3.3.3.3"))

	limiter.mu.Lock()
	limiter.limiters["3.3.3.3"].lastSeen = time.Now().Add(-2 * time.Hour)
	limiter.mu.Unlock()

	limiter.cleanup()

	limiter.mu.Lock()
	_, stillPresent := limiter.limiters["3.3.3.3"]
	limiter.mu.Unlock()
	assert.False(t, stillPresent, "entrada não usada há mais de uma hora deveria ter sido limpa")
}

func TestRedisLimiter_AllowsUpToLimitThenBlocks(t *testing.T) {
	mr := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer func() { _ = client.Close() }()

	limiter := newRedisLimiter(client, "register", 2)
	ctx := context.Background()

	assert.True(t, limiter.Allow(ctx, "9.9.9.9"))
	assert.True(t, limiter.Allow(ctx, "9.9.9.9"))
	assert.False(t, limiter.Allow(ctx, "9.9.9.9"), "terceira tentativa deveria ser bloqueada")
}

func TestRedisLimiter_FailsOpenWhenRedisUnreachable(t *testing.T) {
	client := redis.NewClient(&redis.Options{Addr: "127.0.0.1:1"})
	defer func() { _ = client.Close() }()

	limiter := newRedisLimiter(client, "register", 1)
	assert.True(t, limiter.Allow(context.Background(), "anything"), "com Redis inalcançável, deveria falhar aberto (não bloquear login/registro)")
}

func TestNewRateLimiter_NilClientUsesInMemory(t *testing.T) {
	limiter := NewRateLimiter(nil, "register", 5)
	_, ok := limiter.(*inMemoryLimiter)
	assert.True(t, ok, "sem client Redis, deveria escolher a implementação em memória")
}

func TestClientIP_StripsPort(t *testing.T) {
	req, err := http.NewRequest(http.MethodGet, "/", nil)
	require.NoError(t, err)
	req.RemoteAddr = "203.0.113.7:54321"

	assert.Equal(t, "203.0.113.7", clientIP(req))
}

func TestClientIP_FallsBackToRawWhenNoPort(t *testing.T) {
	req, err := http.NewRequest(http.MethodGet, "/", nil)
	require.NoError(t, err)
	req.RemoteAddr = "not-a-host-port"

	assert.Equal(t, "not-a-host-port", clientIP(req))
}

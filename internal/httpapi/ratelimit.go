package httpapi

import (
	"context"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"
	"golang.org/x/time/rate"
)

// RateLimiter é a interface que /register, /login e /password-reset usam
// pra limitar tentativas por origem. Duas implementações:
//   - inMemoryLimiter (default) — correta e suficiente pra uma única
//     instância, que é como este serviço roda hoje.
//   - redisLimiter (opcional, DIRECTORY_REDIS_URL) — o que passa a fazer
//     sentido se este serviço um dia rodar com mais de uma réplica atrás
//     de um load balancer (cada réplica em memória teria sua própria
//     cota, multiplicando o limite de fato por N réplicas) ou precisar
//     sobreviver a um restart sem resetar as cotas.
type RateLimiter interface {
	Allow(ctx context.Context, key string) bool
}

// NewRateLimiter escolhe a implementação: Redis se client não for nil,
// em memória caso contrário. purpose entra no prefixo da chave Redis
// pra não misturar a cota de /register com a de /login, por exemplo.
func NewRateLimiter(client *redis.Client, purpose string, perHour int) RateLimiter {
	if client == nil {
		return newInMemoryLimiter(perHour)
	}
	return newRedisLimiter(client, purpose, perHour)
}

// ---- implementação em memória ----

type inMemoryLimiter struct {
	mu       sync.Mutex
	limiters map[string]*inMemoryEntry
	limit    rate.Limit
	burst    int
	stop     chan struct{}
}

type inMemoryEntry struct {
	limiter  *rate.Limiter
	lastSeen time.Time
}

// newInMemoryLimiter cria um limitador que permite perHour requests por
// hora por chave, com burst igual a perHour (deixa gastar tudo de uma
// vez, depois recarrega gradualmente). Uma goroutine em segundo plano
// remove entradas paradas há mais de uma hora — sem isso, o mapa cresce
// sem limite (uma entrada por IP/e-mail distinto que já apareceu, pra
// sempre), um vazamento de memória real sob abuso ou tráfego sustentado.
func newInMemoryLimiter(perHour int) *inMemoryLimiter {
	if perHour <= 0 {
		perHour = 1
	}
	l := &inMemoryLimiter{
		limiters: make(map[string]*inMemoryEntry),
		limit:    rate.Every(time.Hour / time.Duration(perHour)),
		burst:    perHour,
		stop:     make(chan struct{}),
	}
	go l.cleanupLoop()
	return l
}

func (l *inMemoryLimiter) Allow(_ context.Context, key string) bool {
	l.mu.Lock()
	entry, ok := l.limiters[key]
	if !ok {
		entry = &inMemoryEntry{limiter: rate.NewLimiter(l.limit, l.burst)}
		l.limiters[key] = entry
	}
	entry.lastSeen = time.Now()
	limiter := entry.limiter
	l.mu.Unlock()

	return limiter.Allow()
}

func (l *inMemoryLimiter) cleanupLoop() {
	ticker := time.NewTicker(10 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			l.cleanup()
		case <-l.stop:
			return
		}
	}
}

func (l *inMemoryLimiter) cleanup() {
	cutoff := time.Now().Add(-1 * time.Hour)
	l.mu.Lock()
	defer l.mu.Unlock()
	for key, entry := range l.limiters {
		if entry.lastSeen.Before(cutoff) {
			delete(l.limiters, key)
		}
	}
}

// Stop encerra a goroutine de limpeza — chamado no shutdown do servidor
// (cmd/directory/main.go), evita que o processo pareça travado esperando
// uma goroutine de background morrer sozinha.
func (l *inMemoryLimiter) Stop() {
	close(l.stop)
}

// ---- implementação Redis (opcional) ----

// redisLimiter é uma janela fixa (fixed window) via INCR+EXPIRE — simples
// e padrão pra este tipo de proteção (não é uma sliding window de
// precisão perfeita, mas suficiente pra impedir abuso e correta o
// bastante pra compartilhar cota entre réplicas).
type redisLimiter struct {
	client *redis.Client
	prefix string
	limit  int64
	window time.Duration
}

func newRedisLimiter(client *redis.Client, purpose string, perHour int) *redisLimiter {
	if perHour <= 0 {
		perHour = 1
	}
	return &redisLimiter{
		client: client,
		prefix: "directory-go:ratelimit:" + purpose + ":",
		limit:  int64(perHour),
		window: time.Hour,
	}
}

// Allow falha aberto (deixa passar) se o Redis estiver inacessível —
// melhor arriscar um pouco mais de abuso do que derrubar /register,
// /login ou /password-reset por causa de uma dependência externa fora
// do ar.
func (l *redisLimiter) Allow(ctx context.Context, key string) bool {
	fullKey := l.prefix + key

	count, err := l.client.Incr(ctx, fullKey).Result()
	if err != nil {
		return true
	}
	if count == 1 {
		l.client.Expire(ctx, fullKey, l.window)
	}
	return count <= l.limit
}

// clientIP extrai o IP de origem — middleware.RealIP (já em uso no
// Router) resolve X-Forwarded-For/X-Real-IP antes desta chamada, então
// r.RemoteAddr aqui já é o IP real do cliente, só falta descartar a
// porta.
func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

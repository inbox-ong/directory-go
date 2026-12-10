package httpapi

import (
	"context"
	"net"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestIsPrivateOrLoopback(t *testing.T) {
	cases := []struct {
		ip     string
		expect bool
	}{
		{"127.0.0.1", true},
		{"::1", true},
		{"10.0.0.5", true},
		{"172.16.0.5", true},
		{"192.168.1.5", true},
		{"169.254.1.1", true},
		{"0.0.0.0", true},
		{"8.8.8.8", false},
		{"93.184.216.34", false},
	}
	for _, c := range cases {
		ip := net.ParseIP(c.ip)
		require.NotNil(t, ip, "IP de teste inválido: %s", c.ip)
		assert.Equal(t, c.expect, isPrivateOrLoopback(ip), "IP: %s", c.ip)
	}
}

func TestGuardedDialContext_RejectsPrivateTargetByDefault(t *testing.T) {
	server := httptest.NewServer(nil)
	defer server.Close()

	base := (&net.Dialer{}).DialContext
	guarded := guardedDialContext(base, false)

	_, err := guarded(context.Background(), "tcp", server.Listener.Addr().String())
	require.Error(t, err, "deveria recusar conectar num endereço privado/loopback (httptest sempre usa 127.0.0.1)")
	assert.Contains(t, err.Error(), "não permitido")
}

func TestGuardedDialContext_AllowsPrivateTargetWhenConfigured(t *testing.T) {
	server := httptest.NewServer(nil)
	defer server.Close()

	base := (&net.Dialer{}).DialContext
	guarded := guardedDialContext(base, true)

	conn, err := guarded(context.Background(), "tcp", server.Listener.Addr().String())
	require.NoError(t, err, "com allowPrivate=true deveria conseguir conectar normalmente")
	_ = conn.Close()
}

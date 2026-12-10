package mail

import (
	"context"
	"io"
	"log/slog"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewSender_EmptyHostReturnsLogSender(t *testing.T) {
	sender := NewSender("", "", "", "", "from@example.com", slog.New(slog.NewTextHandler(io.Discard, nil)))
	_, ok := sender.(*LogSender)
	assert.True(t, ok, "sem host, deveria devolver um LogSender")
}

func TestNewSender_WithHostReturnsSMTPSender(t *testing.T) {
	sender := NewSender("smtp.example.com", "587", "user", "pass", "from@example.com", slog.New(slog.NewTextHandler(io.Discard, nil)))
	_, ok := sender.(*SMTPSender)
	assert.True(t, ok, "com host, deveria devolver um SMTPSender")
}

func TestLogSender_NeverErrors(t *testing.T) {
	sender := &LogSender{log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	err := sender.Send(context.Background(), Message{To: "a@b.com", Subject: "oi", Body: "corpo"})
	require.NoError(t, err)
}

func TestSanitizeHeader_StripsNewlines(t *testing.T) {
	assert.Equal(t, "linha1linha2", SanitizeHeader("linha1\r\nlinha2"))
	assert.Equal(t, "sem quebra", SanitizeHeader("sem quebra"))
}

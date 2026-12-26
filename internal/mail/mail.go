// Package mail envia e-mails transacionais (verificação de endereço,
// redefinição de senha). Sem servidor SMTP configurado
// (DIRECTORY_SMTP_HOST vazio), usa um Sender que só loga o conteúdo —
// útil em desenvolvimento e em ecossistemas simulados sem SMTP de
// verdade. Configurar SMTP de verdade é só preencher as env vars,
// sem mudar código.
package mail

import (
	"context"
	"crypto/tls"
	"fmt"
	"log/slog"
	"net/smtp"
	"strings"
)

type Message struct {
	To      string
	Subject string
	Body    string
}

type Sender interface {
	Send(ctx context.Context, msg Message) error
}

// NewSender devolve um SMTPSender se host não for vazio, senão um
// LogSender.
func NewSender(host, port, username, password, from string, log *slog.Logger) Sender {
	if host == "" {
		return &LogSender{log: log}
	}
	return &SMTPSender{host: host, port: port, username: username, password: password, from: from}
}

// LogSender só registra o e-mail no log estruturado — é assim que este
// serviço "envia" e-mail enquanto nenhum SMTP real está configurado.
// Quem estiver testando local/demo lê o link de verificação/redefinição
// direto do `docker compose logs app`.
type LogSender struct {
	log *slog.Logger
}

func (s *LogSender) Send(_ context.Context, msg Message) error {
	s.log.Info("e-mail (modo log — configure DIRECTORY_SMTP_HOST pra enviar de verdade)",
		"to", msg.To, "subject", msg.Subject, "body", msg.Body)
	return nil
}

// SMTPSender manda de verdade via net/smtp com STARTTLS/auth PLAIN —
// suficiente pra qualquer provedor comum (SendGrid, SES via SMTP,
// Mailgun, etc.).
type SMTPSender struct {
	host, port, username, password, from string
}

func (s *SMTPSender) Send(_ context.Context, msg Message) error {
	addr := fmt.Sprintf("%s:%s", s.host, s.port)
	auth := smtp.PlainAuth("", s.username, s.password, s.host)

	body := fmt.Sprintf("From: %s\r\nTo: %s\r\nSubject: %s\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\n%s",
		s.from, msg.To, msg.Subject, msg.Body)

	if s.port == "465" {
		return s.sendTLS(addr, auth, msg.To, []byte(body))
	}
	return smtp.SendMail(addr, auth, s.from, []string{msg.To}, []byte(body))
}

func (s *SMTPSender) sendTLS(addr string, auth smtp.Auth, to string, body []byte) error {
	conn, err := tls.Dial("tcp", addr, &tls.Config{ServerName: s.host})
	if err != nil {
		return fmt.Errorf("conectando via TLS: %w", err)
	}
	defer func() { _ = conn.Close() }()

	client, err := smtp.NewClient(conn, s.host)
	if err != nil {
		return fmt.Errorf("iniciando cliente SMTP: %w", err)
	}
	defer func() { _ = client.Close() }()

	if err := client.Auth(auth); err != nil {
		return fmt.Errorf("autenticando: %w", err)
	}
	if err := client.Mail(s.from); err != nil {
		return err
	}
	if err := client.Rcpt(to); err != nil {
		return err
	}
	w, err := client.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(body); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return client.Quit()
}

// SanitizeHeader remove quebra de linha de um valor que vai pra um
// header de e-mail (assunto, remetente) — evita injeção de header via
// dado vindo do usuário (ex.: nome da instituição no assunto).
func SanitizeHeader(v string) string {
	v = strings.ReplaceAll(v, "\r", "")
	v = strings.ReplaceAll(v, "\n", "")
	return v
}

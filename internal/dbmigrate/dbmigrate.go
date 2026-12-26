// Package dbmigrate aplica o schema em migrations/ contra um Postgres real.
// Fica isolado do resto de internal/storage porque golang-migrate exige
// database/sql (via database/pgx/v5), enquanto o resto do app fala pgx/v5
// nativo via pgxpool — não vale a pena misturar os dois pools de conexão
// só pra rodar migração.
package dbmigrate

import (
	"errors"
	"fmt"
	"strings"

	"github.com/golang-migrate/migrate/v4"
	_ "github.com/golang-migrate/migrate/v4/database/pgx/v5" // registra o driver "pgx5"
	"github.com/golang-migrate/migrate/v4/source/iofs"

	"github.com/inbox-ong/directory-go/migrations"
)

// Up aplica todas as migrações pendentes em databaseURL (aceita tanto
// "postgres://" quanto "postgresql://" — é reescrito pro scheme "pgx5"
// que o driver golang-migrate/pgx/v5 espera). Idempotente: se já estiver
// tudo em dia, não faz nada e não retorna erro.
func Up(databaseURL string) error {
	m, err := newMigrator(databaseURL)
	if err != nil {
		return err
	}
	defer func() { _, _ = m.Close() }()

	if err := m.Up(); err != nil && !errors.Is(err, migrate.ErrNoChange) {
		return fmt.Errorf("aplicando migrações: %w", err)
	}
	return nil
}

func newMigrator(databaseURL string) (*migrate.Migrate, error) {
	source, err := iofs.New(migrations.FS, ".")
	if err != nil {
		return nil, fmt.Errorf("lendo migrações embutidas: %w", err)
	}

	m, err := migrate.NewWithSourceInstance("iofs", source, toPgx5URL(databaseURL))
	if err != nil {
		return nil, fmt.Errorf("conectando pra migrar: %w", err)
	}
	return m, nil
}

func toPgx5URL(databaseURL string) string {
	if idx := strings.Index(databaseURL, "://"); idx != -1 {
		return "pgx5" + databaseURL[idx:]
	}
	return databaseURL
}

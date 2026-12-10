// Package migrations embute os arquivos SQL de migração no binário, pra
// que `directory` (e os testes de integração) não dependam de um
// checkout do repositório em disco pra aplicar o schema.
package migrations

import "embed"

//go:embed *.sql
var FS embed.FS

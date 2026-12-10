// Package openapi embute a especificação OpenAPI do serviço no binário,
// pra que GET /openapi.yaml sempre reflita exatamente a versão em
// produção — não uma cópia que possa ficar desatualizada num repositório
// separado.
package openapi

import _ "embed"

//go:embed openapi.yaml
var Spec []byte

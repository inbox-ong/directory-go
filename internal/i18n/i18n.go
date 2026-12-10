// Package i18n resolve o idioma de uma request (Accept-Language) e
// traduz as mensagens de erro padrão da API. Só cobre o envelope de
// erro (errors[].title/detail, ver internal/httpapi/server.go) — texto
// de diagnóstico técnico (ex.: os detalhes de cada checagem em
// POST .../activate) fica de fora de propósito, é operacional, não faz
// parte do contrato público da API.
package i18n

import (
	"fmt"
	"net/http"
	"strings"
)

type Locale string

const (
	LocaleEN      Locale = "en"
	LocalePTBR    Locale = "pt-BR"
	DefaultLocale        = LocaleEN
)

var supported = map[Locale]bool{
	LocaleEN:   true,
	LocalePTBR: true,
}

// ResolveLocale lê o header Accept-Language e devolve o primeiro idioma
// suportado que aparecer na lista (parse simples — sem levar em conta
// peso "q=", só a ordem) — DefaultLocale se nada bater ou o header
// estiver ausente.
func ResolveLocale(r *http.Request) Locale {
	header := r.Header.Get("Accept-Language")
	if header == "" {
		return DefaultLocale
	}
	for _, part := range strings.Split(header, ",") {
		tag := strings.TrimSpace(strings.SplitN(part, ";", 2)[0])
		if tag == "" {
			continue
		}
		if loc, ok := matchLocale(tag); ok {
			return loc
		}
	}
	return DefaultLocale
}

func matchLocale(tag string) (Locale, bool) {
	if supported[Locale(tag)] {
		return Locale(tag), true
	}
	// "pt", "pt-PT", etc. caem em pt-BR — só temos uma variante de
	// português por enquanto.
	if strings.EqualFold(strings.SplitN(tag, "-", 2)[0], "pt") {
		return LocalePTBR, true
	}
	if strings.EqualFold(strings.SplitN(tag, "-", 2)[0], "en") {
		return LocaleEN, true
	}
	return "", false
}

type MessageKey string

// T traduz key pro locale pedido, com fallback pro inglês se a chave
// não existir nesse locale (nunca deveria acontecer com o catálogo
// completo, mas evita devolver string vazia se uma tradução ficar pra
// trás). args, se houver, são interpolados via fmt.Sprintf.
func T(locale Locale, key MessageKey, args ...any) string {
	msgs, ok := catalog[locale]
	if !ok {
		msgs = catalog[DefaultLocale]
	}
	tmpl, ok := msgs[key]
	if !ok {
		tmpl = string(catalog[DefaultLocale][key])
		if tmpl == "" {
			tmpl = string(key)
		}
	}
	if len(args) > 0 {
		return fmt.Sprintf(tmpl, args...)
	}
	return tmpl
}

// TitleForCode devolve o título padrão (ex. "Not found") associado a um
// código de erro estável (ex. "NOT_FOUND") — os títulos são um conjunto
// pequeno e fixo, derivado do code, então não precisam de uma
// MessageKey própria por call site.
func TitleForCode(locale Locale, code string) string {
	key, ok := titleKeyByCode[code]
	if !ok {
		return code
	}
	return T(locale, key)
}

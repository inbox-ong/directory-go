package i18n

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestResolveLocale_DefaultsToEnglishWhenHeaderMissing(t *testing.T) {
	req, err := http.NewRequest(http.MethodGet, "/", nil)
	require.NoError(t, err)
	assert.Equal(t, LocaleEN, ResolveLocale(req))
}

func TestResolveLocale_PicksSupportedLanguageFromHeader(t *testing.T) {
	cases := []struct {
		header string
		want   Locale
	}{
		{"pt-BR", LocalePTBR},
		{"pt-BR,en;q=0.8", LocalePTBR},
		{"fr-FR,en;q=0.8", LocaleEN},
		{"fr-FR,de;q=0.9", LocaleEN}, // nada suportado -> default
		{"pt", LocalePTBR},
		{"pt-PT", LocalePTBR},
		{"en-US", LocaleEN},
	}
	for _, c := range cases {
		req, err := http.NewRequest(http.MethodGet, "/", nil)
		require.NoError(t, err)
		req.Header.Set("Accept-Language", c.header)
		assert.Equal(t, c.want, ResolveLocale(req), "header: %s", c.header)
	}
}

func TestT_FallsBackToEnglishForUnknownLocale(t *testing.T) {
	assert.Equal(t, T(LocaleEN, MsgInstitutionNotFound), T(Locale("de"), MsgInstitutionNotFound))
}

func TestT_InterpolatesArgs(t *testing.T) {
	assert.Contains(t, T(LocaleEN, MsgMalformedJSON, "unexpected EOF"), "unexpected EOF")
}

func TestT_EnglishAndPortugueseDiffer(t *testing.T) {
	assert.NotEqual(t, T(LocaleEN, MsgInstitutionNotFound), T(LocalePTBR, MsgInstitutionNotFound))
}

func TestTitleForCode_KnownAndUnknownCodes(t *testing.T) {
	assert.Equal(t, "Resource not found", TitleForCode(LocaleEN, "NOT_FOUND"))
	assert.Equal(t, "Recurso não encontrado", TitleForCode(LocalePTBR, "NOT_FOUND"))
	assert.Equal(t, "SOME_UNKNOWN_CODE", TitleForCode(LocaleEN, "SOME_UNKNOWN_CODE"))
}

// TestCatalog_EveryKeyHasBothLocales evita esquecer de traduzir uma
// chave nova — falha se qualquer MessageKey existir só num dos dois
// catálogos.
func TestCatalog_EveryKeyHasBothLocales(t *testing.T) {
	en := catalog[LocaleEN]
	pt := catalog[LocalePTBR]
	for key := range en {
		_, ok := pt[key]
		assert.True(t, ok, "chave %q existe em EN mas não em PT-BR", key)
	}
	for key := range pt {
		_, ok := en[key]
		assert.True(t, ok, "chave %q existe em PT-BR mas não em EN", key)
	}
}

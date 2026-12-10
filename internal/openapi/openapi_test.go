package openapi

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestSpec_IsEmbeddedAndNonEmpty(t *testing.T) {
	assert.NotEmpty(t, Spec)
	assert.Contains(t, string(Spec), "openapi: 3.0.3")
	assert.Contains(t, string(Spec), "title: Directory")
}

// Package secrets isola onde chaves privadas (CA raiz, assinatura JWS)
// ficam guardadas. Nunca em texto puro no disco: é uma interface, com uma implementação local cifrada
// pra Fase 1 e espaço pra um KMS de nuvem depois, sem mexer em quem usa.
package secrets

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// KeyStore guarda e recupera segredos binários (chaves privadas) por nome.
type KeyStore interface {
	Get(ctx context.Context, name string) ([]byte, error)
	Put(ctx context.Context, name string, value []byte) error
	// Exists evita a implementação chamadora ter que tratar "não encontrado"
	// como erro em todo lugar que só quer checar presença.
	Exists(ctx context.Context, name string) (bool, error)
}

var ErrNotFound = errors.New("secret não encontrado")

// LocalKeyStore grava cada segredo como um arquivo cifrado (AES-256-GCM)
// num diretório — a chave mestra nunca é persistida, vem só da variável
// de ambiente DIRECTORY_MASTER_KEY (base64, 32 bytes) a cada boot.
type LocalKeyStore struct {
	dir       string
	masterKey []byte
}

// NewLocalKeyStore recebe a chave mestra já em base64 (como chega da env
// var) e o diretório onde os arquivos cifrados ficam.
func NewLocalKeyStore(dir string, masterKeyBase64 string) (*LocalKeyStore, error) {
	key, err := base64.StdEncoding.DecodeString(masterKeyBase64)
	if err != nil {
		return nil, fmt.Errorf("DIRECTORY_MASTER_KEY inválida (esperado base64): %w", err)
	}
	if len(key) != 32 {
		return nil, fmt.Errorf("DIRECTORY_MASTER_KEY precisa decodificar pra 32 bytes (AES-256), tem %d", len(key))
	}

	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("criando diretório de segredos: %w", err)
	}

	return &LocalKeyStore{dir: dir, masterKey: key}, nil
}

func (s *LocalKeyStore) path(name string) string {
	return filepath.Join(s.dir, name+".enc")
}

func (s *LocalKeyStore) Exists(_ context.Context, name string) (bool, error) {
	_, err := os.Stat(s.path(name))
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

func (s *LocalKeyStore) Get(_ context.Context, name string) ([]byte, error) {
	raw, err := os.ReadFile(s.path(name))
	if os.IsNotExist(err) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}

	block, err := aes.NewCipher(s.masterKey)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	if len(raw) < gcm.NonceSize() {
		return nil, fmt.Errorf("secret %q corrompido: menor que o nonce", name)
	}

	nonce, ciphertext := raw[:gcm.NonceSize()], raw[gcm.NonceSize():]
	plaintext, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil, fmt.Errorf("decifrando secret %q (chave mestra errada?): %w", name, err)
	}

	return plaintext, nil
}

func (s *LocalKeyStore) Put(_ context.Context, name string, value []byte) error {
	block, err := aes.NewCipher(s.masterKey)
	if err != nil {
		return err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return err
	}

	ciphertext := gcm.Seal(nonce, nonce, value, nil)

	return os.WriteFile(s.path(name), ciphertext, 0o600)
}

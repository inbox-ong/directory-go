// Package pki implementa a CA raiz do ecossistema — o Diretório assina o
// certificado de transporte (mTLS) de cada organisation, mesma raiz de
// confiança pra todo mundo (não uma CA por transmissor). A chave privada
// da CA nunca fica em texto puro em disco (ver internal/secrets.KeyStore).
package pki

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"strings"
	"time"

	"github.com/inbox-ong/directory-go/internal/secrets"
)

const (
	caKeyName  = "ca-root-key"
	caCertName = "ca-root-cert"

	selfTestKeyName  = "self-test-client-key"
	selfTestCertName = "self-test-client-cert"

	caCertValidity  = 10 * 365 * 24 * time.Hour // ~10 anos
	orgCertValidity = 2 * 365 * 24 * time.Hour  // ~2 anos
)

// IssuedCertificate é o resultado de emitir um certificado novo — a chave
// privada só existe aqui, em memória, na resposta desta chamada. Quem
// chama é responsável por devolver ao operador uma única vez (show-once)
// e nunca persistir.
type IssuedCertificate struct {
	CertPEM   string
	KeyPEM    string
	Serial    string // hex, maiúsculo, sem zeros à esquerda
	SubjectDN string
}

type CA struct {
	keys secrets.KeyStore
}

func NewCA(keys secrets.KeyStore) *CA {
	return &CA{keys: keys}
}

// EnsureRootCA gera a CA raiz se ainda não existir — idempotente. Rodar
// de novo depois que já existe NÃO regenera (não há flag de
// regeneração — trocar a CA raiz
// invalida todo certificado já emitido, então é uma operação deliberada,
// fora deste método).
//
// ecosystemName vai pro Subject da CA (CommonName/Organization) —
// deliberadamente um parâmetro, não uma constante: qualquer OpenX que
// clonar este serviço (Open Insurance, Open Health, etc.) configura o
// nome do seu próprio ecossistema em vez de herdar uma CA que se
// identifica como "Open Finance".
func (c *CA) EnsureRootCA(ctx context.Context, ecosystemName string) error {
	exists, err := c.keys.Exists(ctx, caKeyName)
	if err != nil {
		return fmt.Errorf("verificando CA existente: %w", err)
	}
	if exists {
		return nil
	}

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return fmt.Errorf("gerando chave da CA: %w", err)
	}

	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject: pkix.Name{
			CommonName:   ecosystemName + " — Autoridade Certificadora",
			Organization: []string{ecosystemName},
		},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(caCertValidity),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return fmt.Errorf("autoassinando certificado da CA: %w", err)
	}

	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})

	if err := c.keys.Put(ctx, caKeyName, keyPEM); err != nil {
		return fmt.Errorf("gravando chave da CA: %w", err)
	}
	if err := c.keys.Put(ctx, caCertName, certPEM); err != nil {
		return fmt.Errorf("gravando certificado da CA: %w", err)
	}

	return nil
}

// RootCertPEM devolve o certificado público da CA (o que qualquer
// transmissor busca uma vez pra configurar ssl_client_certificate).
func (c *CA) RootCertPEM(ctx context.Context) (string, error) {
	pemBytes, err := c.keys.Get(ctx, caCertName)
	if err != nil {
		return "", err
	}
	return string(pemBytes), nil
}

func (c *CA) loadRootCA(ctx context.Context) (*x509.Certificate, *rsa.PrivateKey, error) {
	keyPEM, err := c.keys.Get(ctx, caKeyName)
	if err != nil {
		return nil, nil, fmt.Errorf("CA raiz ainda não existe — chame EnsureRootCA primeiro: %w", err)
	}
	certPEM, err := c.keys.Get(ctx, caCertName)
	if err != nil {
		return nil, nil, err
	}

	keyBlock, _ := pem.Decode(keyPEM)
	key, err := x509.ParsePKCS1PrivateKey(keyBlock.Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("decodificando chave da CA: %w", err)
	}

	certBlock, _ := pem.Decode(certPEM)
	cert, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("decodificando certificado da CA: %w", err)
	}

	return cert, key, nil
}

// IssueCertificate emite um certificado de transporte (mTLS) pra uma
// organisation — usável tanto como servidor (um transmissor) quanto como
// cliente (um TPP), a distinção é só de uso. A chave privada devolvida
// aqui nunca é persistida por este pacote.
func (c *CA) IssueCertificate(ctx context.Context, subjectCN, organisationName string) (*IssuedCertificate, error) {
	caCert, caKey, err := c.loadRootCA(ctx)
	if err != nil {
		return nil, err
	}

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, fmt.Errorf("gerando chave da organisation: %w", err)
	}

	serialInt := big.NewInt(0).SetInt64(time.Now().UnixNano())
	template := &x509.Certificate{
		SerialNumber: serialInt,
		Subject: pkix.Name{
			CommonName:   subjectCN,
			Organization: []string{organisationName},
		},
		NotBefore:   time.Now(),
		NotAfter:    time.Now().Add(orgCertValidity),
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, caCert, &key.PublicKey, caKey)
	if err != nil {
		return nil, fmt.Errorf("assinando certificado: %w", err)
	}

	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})

	return &IssuedCertificate{
		CertPEM:   string(certPEM),
		KeyPEM:    string(keyPEM),
		Serial:    NormalizeSerial(serialInt.Text(16)),
		SubjectDN: fmt.Sprintf("CN=%s,O=%s", subjectCN, organisationName),
	}, nil
}

// EnsureSelfTestCertificate garante um certificado cliente (emitido pela
// própria CA, gerado uma vez e cacheado) que o próprio Diretório usa pra
// provar via mTLS real, na validação funcional do auto-cadastro
// (POST .../activate), que sabe se apresentar como client TLS. Diferente de
// IssueCertificate (show-once, devolvido ao operador), este nunca é
// exposto por nenhuma rota.
func (c *CA) EnsureSelfTestCertificate(ctx context.Context) (certPEM, keyPEM string, err error) {
	existingCert, certErr := c.keys.Get(ctx, selfTestCertName)
	existingKey, keyErr := c.keys.Get(ctx, selfTestKeyName)
	if certErr == nil && keyErr == nil {
		return string(existingCert), string(existingKey), nil
	}

	issued, err := c.IssueCertificate(ctx, "directory-self-test", "Directory Self-Test")
	if err != nil {
		return "", "", fmt.Errorf("emitindo certificado de auto-teste: %w", err)
	}
	if err := c.keys.Put(ctx, selfTestCertName, []byte(issued.CertPEM)); err != nil {
		return "", "", fmt.Errorf("gravando certificado de auto-teste: %w", err)
	}
	if err := c.keys.Put(ctx, selfTestKeyName, []byte(issued.KeyPEM)); err != nil {
		return "", "", fmt.Errorf("gravando chave de auto-teste: %w", err)
	}

	return issued.CertPEM, issued.KeyPEM, nil
}

// NormalizeSerial deixa o serial em maiúsculo e sem zeros à esquerda —
// nginx e a leitura do certificado podem formatar isso de forma
// diferente; normalizar antes de comparar/persistir evita mismatch.
func NormalizeSerial(serial string) string {
	normalized := strings.ToUpper(strings.TrimLeft(serial, "0"))
	if normalized == "" {
		return "0"
	}
	return normalized
}

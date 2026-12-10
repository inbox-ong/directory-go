// Command importca injeta uma CA raiz já existente (cert + chave) no
// KeyStore local — útil ao migrar de outro Diretório, pra que
// certificados de mTLS já emitidos (e já confiados pelos participantes)
// continuem válidos sem reemissão.
// Não faz parte da imagem Docker do serviço (só de cmd/directory) — é uma
// ferramenta operacional, roda uma vez contra o mesmo volume de chaves.
package main

import (
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"flag"
	"fmt"
	"os"

	"github.com/inbox-ong/directory-go/internal/secrets"
)

func main() {
	keysDir := flag.String("keys", "", "diretório de chaves (mesmo DIRECTORY_KEYS_DIR do serviço)")
	caCertPath := flag.String("ca-cert", "", "arquivo PEM do certificado da CA a importar")
	caKeyPath := flag.String("ca-key", "", "arquivo PEM da chave privada da CA a importar (PKCS1 ou PKCS8)")
	masterKey := flag.String("master-key", "", "DIRECTORY_MASTER_KEY (base64) — a mesma que o serviço usa")
	flag.Parse()

	if *keysDir == "" || *caCertPath == "" || *caKeyPath == "" || *masterKey == "" {
		fmt.Fprintln(os.Stderr, "uso: importca -keys=DIR -ca-cert=FILE -ca-key=FILE -master-key=BASE64")
		os.Exit(1)
	}

	certPEM, err := os.ReadFile(*caCertPath)
	must(err)
	keyPEMRaw, err := os.ReadFile(*caKeyPath)
	must(err)

	keyPEM, err := normalizeToPKCS1(keyPEMRaw)
	must(err)

	ks, err := secrets.NewLocalKeyStore(*keysDir, *masterKey)
	must(err)

	ctx := context.Background()

	if exists, _ := ks.Exists(ctx, "ca-root-key"); exists {
		fmt.Fprintln(os.Stderr, "já existe uma CA neste keystore — importca não sobrescreve; remova o secret antes se a intenção é mesmo trocar a CA raiz")
		os.Exit(1)
	}

	must(ks.Put(ctx, "ca-root-key", keyPEM))
	must(ks.Put(ctx, "ca-root-cert", certPEM))

	fmt.Println("CA importada com sucesso.")
}

// normalizeToPKCS1 aceita tanto "RSA PRIVATE KEY" (PKCS1, o que
// internal/pki.CA grava) quanto "PRIVATE KEY" (PKCS8, comum em CAs
// geradas por outras ferramentas) e sempre devolve PKCS1.
func normalizeToPKCS1(pemBytes []byte) ([]byte, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, fmt.Errorf("PEM inválido pra chave da CA")
	}
	if block.Type == "RSA PRIVATE KEY" {
		return pemBytes, nil
	}

	keyAny, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("decodificando chave PKCS8: %w", err)
	}
	rsaKey, ok := keyAny.(*rsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("chave da CA não é RSA (%T)", keyAny)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rsaKey)}), nil
}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

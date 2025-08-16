package main

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
)

type CertificateParser struct{}

func NewCertificateParser() *CertificateParser {
	return &CertificateParser{}
}

// ExtractCommonName extracts the Common Name (CN) from a PEM-encoded certificate
func (p *CertificateParser) ExtractCommonName(pemStr string) (string, error) {
	if pemStr == "" {
		return "", fmt.Errorf("empty PEM string")
	}

	block, _ := pem.Decode([]byte(pemStr))
	if block == nil {
		return "", fmt.Errorf("failed to decode PEM block")
	}

	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return "", fmt.Errorf("failed to parse certificate: %w", err)
	}

	return cert.Subject.CommonName, nil
}

package main

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"log/slog"
	"os"
	"strconv"
	"strings"

	"github.com/MicahParks/jwkset"
)

const (
	logErr = "error"
)

func main() {
	l := slog.New(slog.NewTextHandler(os.Stderr, nil))

	allPEM := os.Getenv("PEM")
	if allPEM == "" {
		s := strings.Builder{}
		if len(os.Args) < 2 {
			l.Error("Please provide a list of PEM encoded files as CLI arguments or set the PEM environment variable.")
			os.Exit(1)
		}
		for _, fileName := range os.Args[1:] {
			b, err := os.ReadFile(fileName)
			if err != nil {
				l.Error("Failed to read file.",
					"fileName", fileName,
				)
				os.Exit(1)
			}
			s.Write(bytes.TrimSpace(b))
			s.WriteRune('\n')
		}
		allPEM = s.String()
	}

	jwks, err := setFromPEM([]byte(allPEM))
	if err != nil {
		l.Error("Failed to create JWK Set from PEM.",
			logErr, err,
		)
		os.Exit(1)
	}

	marshal, err := jwks.MarshalWithOptions(jwkset.JWKMarshalOptions{Private: true})
	if err != nil {
		l.Error("Failed to marshal JWK Set.",
			logErr, err,
		)
		os.Exit(1)
	}
	b, err := json.MarshalIndent(marshal, "", "  ")
	if err != nil {
		l.Error("Failed to marshal JSON.",
			logErr, err,
		)
		os.Exit(1)
	}

	_, _ = os.Stdout.Write(b)
}

func setFromPEM(allPEM []byte) (*jwkset.Set, error) {
	const kidPrefix = "UniqueKeyID"
	jwks := jwkset.NewSet()
	i := 0
	for {
		block, rest := pem.Decode(allPEM)
		if block == nil {
			return jwks, nil
		}
		allPEM = rest
		if block.Type == "EC PARAMETERS" {
			// "openssl ecparam -genkey" writes the curve before the key, which names its curve too:
			// https://www.rfc-editor.org/rfc/rfc5915#section-3
			continue
		}
		i++
		metadata := jwkset.JWKMetadataOptions{
			KID: kidPrefix + strconv.Itoa(i),
		}
		var jwk jwkset.JWK
		switch block.Type {
		case "CERTIFICATE":
			cert, err := jwkset.LoadCertificateDER(block.Bytes)
			if err != nil {
				return nil, fmt.Errorf("failed to load certificate: %w", err)
			}
			metadata.USE = determineUse(cert.KeyUsage)
			jwk, err = jwkset.NewJWKFromX5C(jwkset.JWKOptions{
				Metadata: metadata,
				X509:     jwkset.JWKX509Options{X5C: []*x509.Certificate{cert}},
			})
			if err != nil {
				return nil, fmt.Errorf("failed to create JWK from certificate: %w", err)
			}
		default:
			key, err := jwkset.LoadX509KeyInfer(block)
			if err != nil {
				return nil, fmt.Errorf("failed to load key: %w", err)
			}
			jwk, err = jwkset.NewJWKFromKey(key, jwkset.JWKOptions{Metadata: metadata})
			if err != nil {
				return nil, fmt.Errorf("failed to create JWK from key: %w", err)
			}
		}
		jwks.KeyAppend(jwk)
	}
}

func hasAnyKeyUsage(b x509.KeyUsage, flags ...x509.KeyUsage) bool {
	for _, flag := range flags {
		if b&flag != 0 {
			return true
		}
	}
	return false
}

// determineUse determines the value of the 'use' parameter in a JWK from the given KeyUsage.
// https://www.rfc-editor.org/rfc/rfc7517#section-4.2
func determineUse(keyUsage x509.KeyUsage) (use jwkset.Use) {
	var enc, sig bool
	if hasAnyKeyUsage(keyUsage, x509.KeyUsageKeyEncipherment, x509.KeyUsageDataEncipherment, x509.KeyUsageKeyAgreement, x509.KeyUsageEncipherOnly, x509.KeyUsageDecipherOnly) {
		enc = true
	}
	if hasAnyKeyUsage(keyUsage, x509.KeyUsageDigitalSignature, x509.KeyUsageContentCommitment, x509.KeyUsageCertSign, x509.KeyUsageCRLSign) {
		sig = true
	}
	switch {
	case enc && sig:
		// No IANA registered value for both. Do not set use parameter.
	case enc:
		use = jwkset.UseEnc
	case sig:
		use = jwkset.UseSig
	}
	return use
}

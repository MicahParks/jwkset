package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"slices"
	"testing"
)

func TestSetFromPEM(t *testing.T) {
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("Failed to generate key. %s", err)
	}
	der, err := x509.MarshalECPrivateKey(private)
	if err != nil {
		t.Fatalf("Failed to marshal key. %s", err)
	}
	key := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
	// The object identifier of P-256, as "openssl ecparam -name prime256v1 -genkey" writes it.
	parameters := pem.EncodeToMemory(&pem.Block{
		Type:  "EC PARAMETERS",
		Bytes: []byte{0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07},
	})
	unknown := pem.EncodeToMemory(&pem.Block{Type: "UNKNOWN", Bytes: der})

	testCases := map[string]struct {
		pem  []byte
		kids []string
		err  bool
	}{
		"Key":                {pem: key, kids: []string{"UniqueKeyID1"}},
		"ParametersSkipped":  {pem: slices.Concat(parameters, key, parameters, key), kids: []string{"UniqueKeyID1", "UniqueKeyID2"}},
		"UnknownTypeRefused": {pem: slices.Concat(key, unknown), err: true},
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			jwks, err := setFromPEM(tc.pem)
			if tc.err {
				if err == nil {
					t.Fatal("Expected an error.")
				}
				return
			}
			if err != nil {
				t.Fatalf("Failed to create JWK Set. %s", err)
			}
			keys, err := jwks.KeyReadAll(t.Context())
			if err != nil {
				t.Fatalf("Failed to read keys. %s", err)
			}
			var kids []string
			for _, jwk := range keys {
				if !private.Equal(jwk.Key()) {
					t.Fatal("Expected the key that was read.")
				}
				kids = append(kids, jwk.MarshalPublic().KID)
			}
			if !slices.Equal(kids, tc.kids) {
				t.Fatalf("Expected kids %v, got %v.", tc.kids, kids)
			}
		})
	}
}

package tool

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/MicahParks/jwkset"
)

func TestGenerate(t *testing.T) {
	testCases := map[string]struct {
		req     GenerateReq
		wantKTY jwkset.KTY
		wantALG jwkset.ALG
		wantPEM bool
		wantErr error
	}{
		"RSA":            {req: GenerateReq{KeyType: KeyTypeRSA, RSABits: 2048, ALG: jwkset.AlgRS256}, wantKTY: jwkset.KtyRSA, wantALG: jwkset.AlgRS256, wantPEM: true},
		"ECDSA":          {req: GenerateReq{KeyType: KeyTypeECDSA, ECCurve: jwkset.CrvP384}, wantKTY: jwkset.KtyEC, wantPEM: true},
		"Ed25519":        {req: GenerateReq{KeyType: KeyTypeEd25519}, wantKTY: jwkset.KtyOKP, wantALG: jwkset.AlgEdDSA, wantPEM: true},
		"Ed25519ALG":     {req: GenerateReq{KeyType: KeyTypeEd25519, ALG: jwkset.AlgEd25519}, wantKTY: jwkset.KtyOKP, wantALG: jwkset.AlgEd25519, wantPEM: true},
		"X25519":         {req: GenerateReq{KeyType: KeyTypeX25519}, wantKTY: jwkset.KtyOKP, wantPEM: true},
		"MLDSA44":        {req: GenerateReq{KeyType: KeyTypeMLDSA, ALG: jwkset.AlgMLDSA44}, wantKTY: jwkset.KtyAKP, wantALG: jwkset.AlgMLDSA44, wantPEM: true},
		"MLDSA87":        {req: GenerateReq{KeyType: KeyTypeMLDSA, ALG: jwkset.AlgMLDSA87, USE: jwkset.UseSig}, wantKTY: jwkset.KtyAKP, wantALG: jwkset.AlgMLDSA87, wantPEM: true},
		"Symmetric":      {req: GenerateReq{KeyType: KeyTypeSymmetric, ALG: jwkset.AlgHS256}, wantKTY: jwkset.KtyOct, wantALG: jwkset.AlgHS256},
		"RSABits":        {req: GenerateReq{KeyType: KeyTypeRSA, RSABits: 3072}, wantErr: ErrRequest},
		"ECCurve":        {req: GenerateReq{KeyType: KeyTypeECDSA, ECCurve: jwkset.CrvX25519}, wantErr: ErrRequest},
		"MLDSAMissing":   {req: GenerateReq{KeyType: KeyTypeMLDSA}, wantErr: ErrRequest},
		"MLDSAOtherALG":  {req: GenerateReq{KeyType: KeyTypeMLDSA, ALG: jwkset.AlgES256}, wantErr: ErrRequest},
		"UnknownKeyType": {req: GenerateReq{KeyType: "DSA"}, wantErr: ErrRequest},
		"UnknownALG":     {req: GenerateReq{KeyType: KeyTypeEd25519, ALG: "nope"}, wantErr: ErrRequest},
		"UnknownUse":     {req: GenerateReq{KeyType: KeyTypeEd25519, USE: "nope"}, wantErr: ErrRequest},
		"UnknownKeyOps":  {req: GenerateReq{KeyType: KeyTypeEd25519, KEYOPS: []jwkset.KEYOPS{"nope"}}, wantErr: ErrRequest},
		"Ed25519Wrong":   {req: GenerateReq{KeyType: KeyTypeEd25519, ALG: jwkset.AlgES256}, wantErr: jwkset.ErrOptions},
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			resp, err := Generate(tc.req)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("Expected error %v, got %v.", tc.wantErr, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("Failed to generate. %s", err)
			}
			var m jwkset.JWKMarshal
			err = json.Unmarshal([]byte(resp.JWK), &m)
			if err != nil {
				t.Fatalf("Failed to parse the JWK. %s", err)
			}
			if m.KTY != tc.wantKTY || m.ALG != tc.wantALG {
				t.Fatalf("Expected kty %q and alg %q, got %q and %q.", tc.wantKTY, tc.wantALG, m.KTY, m.ALG)
			}
			if (resp.PKCS8 != "") != tc.wantPEM || (resp.PKIX != "") != tc.wantPEM {
				t.Fatalf("Expected PEM: %t. Got PKCS #8 %t and PKIX %t.", tc.wantPEM, resp.PKCS8 != "", resp.PKIX != "")
			}
		})
	}
}

func TestInspectAndPEM(t *testing.T) {
	_, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("Failed to generate the Ed25519 key. %s", err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, edPriv.Public(), edPriv)
	if err != nil {
		t.Fatalf("Failed to create the certificate. %s", err)
	}
	certificate := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))

	testCases := map[string]struct {
		req GenerateReq
	}{
		"RSA":     {req: GenerateReq{KeyType: KeyTypeRSA, RSABits: 2048}},
		"ECDSA":   {req: GenerateReq{KeyType: KeyTypeECDSA, ECCurve: jwkset.CrvP256}},
		"Ed25519": {req: GenerateReq{KeyType: KeyTypeEd25519, ALG: jwkset.AlgEd25519}},
		"X25519":  {req: GenerateReq{KeyType: KeyTypeX25519}},
		"MLDSA65": {req: GenerateReq{KeyType: KeyTypeMLDSA, ALG: jwkset.AlgMLDSA65}},
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			gen, err := Generate(tc.req)
			if err != nil {
				t.Fatalf("Failed to generate. %s", err)
			}

			inspected, err := Inspect(InspectReq{JWK: gen.JWK})
			if err != nil {
				t.Fatalf("Failed to inspect the private JWK. %s", err)
			}
			if inspected.PKCS8 != gen.PKCS8 || inspected.PKIX != gen.PKIX {
				t.Fatalf("The inspected private JWK's PEM does not match the generated PEM.")
			}

			fromPKCS8, err := PEM(PEMReq{PEM: gen.PKCS8})
			if err != nil {
				t.Fatalf("Failed to read the PKCS #8 key. %s", err)
			}
			private, err := Inspect(InspectReq{JWK: fromPKCS8.JWK})
			if err != nil {
				t.Fatalf("Failed to inspect the JWK from PKCS #8. %s", err)
			}
			if private.PKCS8 != gen.PKCS8 {
				t.Fatalf("The JWK from PKCS #8 does not hold the generated key.")
			}

			fromPKIX, err := PEM(PEMReq{PEM: gen.PKIX})
			if err != nil {
				t.Fatalf("Failed to read the PKIX key. %s", err)
			}
			public, err := Inspect(InspectReq{JWK: fromPKIX.JWK})
			if err != nil {
				t.Fatalf("Failed to inspect the public JWK. %s", err)
			}
			if public.PKCS8 != "" || public.PKIX != gen.PKIX {
				t.Fatalf("The public JWK should give only the generated PKIX key.")
			}
		})
	}

	errCases := map[string]struct {
		inspect *InspectReq
		pem     *PEMReq
	}{
		"InspectEmpty":   {inspect: &InspectReq{}},
		"InspectJSON":    {inspect: &InspectReq{JWK: "{"}},
		"InspectInvalid": {inspect: &InspectReq{JWK: `{"kty":"EC","crv":"P-256","x":"AA","y":"AA"}`}},
		"PEMEmpty":       {pem: &PEMReq{}},
		"PEMNotPEM":      {pem: &PEMReq{PEM: "not PEM"}},
		"PEMUnknownALG":  {pem: &PEMReq{PEM: certificate, ALG: "nope"}},
		"PEMWrongALG":    {pem: &PEMReq{PEM: certificate, ALG: jwkset.AlgES256}},
	}
	for name, tc := range errCases {
		t.Run(name, func(t *testing.T) {
			if tc.inspect != nil {
				_, err = Inspect(*tc.inspect)
			} else {
				_, err = PEM(*tc.pem)
			}
			if !errors.Is(err, ErrRequest) {
				t.Fatalf("Expected ErrRequest, got %v.", err)
			}
		})
	}

	resp, err := PEM(PEMReq{PEM: certificate, KID: "cert"})
	if err != nil {
		t.Fatalf("Failed to read the certificate. %s", err)
	}
	var m jwkset.JWKMarshal
	err = json.Unmarshal([]byte(resp.JWK), &m)
	if err != nil {
		t.Fatalf("Failed to parse the JWK. %s", err)
	}
	if len(m.X5C) != 1 || m.KID != "cert" || m.ALG != jwkset.AlgEdDSA {
		t.Fatalf("Expected a JWK with the certificate, kid, and EdDSA alg. Got %s.", resp.JWK)
	}
}

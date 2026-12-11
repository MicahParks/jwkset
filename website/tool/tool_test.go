package tool

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/MicahParks/jwkset"
)

func parse(t *testing.T, s string) jwkset.JWKMarshal {
	t.Helper()
	var m jwkset.JWKMarshal
	err := json.Unmarshal([]byte(s), &m)
	if err != nil {
		t.Fatalf("Failed to parse the JWK. %s", err)
	}
	return m
}

func private(m jwkset.JWKMarshal) bool {
	return m.D != "" || m.P != "" || m.Q != "" || m.DP != "" || m.DQ != "" || m.QI != "" || m.K != "" || m.PRIV != ""
}

func TestGenerate(t *testing.T) {
	testCases := map[string]struct {
		req          GenerateReq
		wantKTY      jwkset.KTY
		wantALG      jwkset.ALG
		wantMaterial Material
		wantSize     int
		wantErr      error
	}{
		"RSA":            {req: GenerateReq{KeyType: KeyTypeRSA, RSABits: 2048, ALG: jwkset.AlgRS256}, wantKTY: jwkset.KtyRSA, wantALG: jwkset.AlgRS256, wantMaterial: MaterialPrivate},
		"ECDSA":          {req: GenerateReq{KeyType: KeyTypeECDSA, ECCurve: jwkset.CrvP384}, wantKTY: jwkset.KtyEC, wantMaterial: MaterialPrivate},
		"Ed25519":        {req: GenerateReq{KeyType: KeyTypeEd25519}, wantKTY: jwkset.KtyOKP, wantALG: jwkset.AlgEdDSA, wantMaterial: MaterialPrivate},
		"Ed25519ALG":     {req: GenerateReq{KeyType: KeyTypeEd25519, ALG: jwkset.AlgEd25519}, wantKTY: jwkset.KtyOKP, wantALG: jwkset.AlgEd25519, wantMaterial: MaterialPrivate},
		"X25519":         {req: GenerateReq{KeyType: KeyTypeX25519}, wantKTY: jwkset.KtyOKP, wantMaterial: MaterialPrivate},
		"MLDSA44":        {req: GenerateReq{KeyType: KeyTypeMLDSA, ALG: jwkset.AlgMLDSA44}, wantKTY: jwkset.KtyAKP, wantALG: jwkset.AlgMLDSA44, wantMaterial: MaterialPrivate},
		"MLDSA87":        {req: GenerateReq{KeyType: KeyTypeMLDSA, ALG: jwkset.AlgMLDSA87, USE: jwkset.UseSig}, wantKTY: jwkset.KtyAKP, wantALG: jwkset.AlgMLDSA87, wantMaterial: MaterialPrivate},
		"HS256":          {req: GenerateReq{KeyType: KeyTypeSymmetric, ALG: jwkset.AlgHS256}, wantKTY: jwkset.KtyOct, wantALG: jwkset.AlgHS256, wantMaterial: MaterialSecret, wantSize: 32},
		"HS384":          {req: GenerateReq{KeyType: KeyTypeSymmetric, ALG: jwkset.AlgHS384}, wantKTY: jwkset.KtyOct, wantALG: jwkset.AlgHS384, wantMaterial: MaterialSecret, wantSize: 48},
		"A128KW":         {req: GenerateReq{KeyType: KeyTypeSymmetric, ALG: jwkset.AlgA128KW}, wantKTY: jwkset.KtyOct, wantALG: jwkset.AlgA128KW, wantMaterial: MaterialSecret, wantSize: 16},
		"A192GCMKW":      {req: GenerateReq{KeyType: KeyTypeSymmetric, ALG: jwkset.AlgA192GCMKW}, wantKTY: jwkset.KtyOct, wantALG: jwkset.AlgA192GCMKW, wantMaterial: MaterialSecret, wantSize: 24},
		"A256GCM":        {req: GenerateReq{KeyType: KeyTypeSymmetric, ALG: jwkset.AlgA256GCM}, wantKTY: jwkset.KtyOct, wantALG: jwkset.AlgA256GCM, wantMaterial: MaterialSecret, wantSize: 32},
		"Dir":            {req: GenerateReq{KeyType: KeyTypeSymmetric, ALG: jwkset.AlgDir}, wantKTY: jwkset.KtyOct, wantALG: jwkset.AlgDir, wantMaterial: MaterialSecret, wantSize: 64},
		"SymmetricNoALG": {req: GenerateReq{KeyType: KeyTypeSymmetric}, wantKTY: jwkset.KtyOct, wantMaterial: MaterialSecret, wantSize: 64},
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
			tc.req.KID = "my-kid"
			tc.req.KEYOPS = append(tc.req.KEYOPS, jwkset.KeyOpsSign)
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
			m := parse(t, resp.JWK)
			if m.KTY != tc.wantKTY || m.ALG != tc.wantALG || m.KID != "my-kid" {
				t.Fatalf("Expected kty %q, alg %q, and kid %q. Got %q, %q, and %q.", tc.wantKTY, tc.wantALG, "my-kid", m.KTY, m.ALG, m.KID)
			}
			if !private(m) {
				t.Fatalf("Expected the JWK to hold its private material.")
			}
			if resp.Material != tc.wantMaterial {
				t.Fatalf("Expected material %q, got %q.", tc.wantMaterial, resp.Material)
			}
			if resp.Thumbprint == "" {
				t.Fatalf("Expected a thumbprint.")
			}
			if tc.wantMaterial == MaterialSecret {
				if resp.PublicJWK != "" || resp.PKCS8 != "" || resp.PKIX != "" {
					t.Fatalf("Expected no public JWK or PEM for a symmetric key.")
				}
				k, err := base64.RawURLEncoding.DecodeString(m.K)
				if err != nil {
					t.Fatalf("Failed to decode k. %s", err)
				}
				if len(k) != tc.wantSize {
					t.Fatalf("Expected a %d-byte key, got %d bytes.", tc.wantSize, len(k))
				}
				return
			}
			if resp.PKCS8 == "" || resp.PKIX == "" {
				t.Fatalf("Expected PKCS #8 and PKIX.")
			}
			pub := parse(t, resp.PublicJWK)
			if private(pub) {
				t.Fatalf("The public JWK holds private material: %s", resp.PublicJWK)
			}
			if pub.KTY != m.KTY || pub.ALG != m.ALG || pub.KID != m.KID || len(pub.KEYOPS) != 1 {
				t.Fatalf("The public JWK's metadata differs from the JWK's.\n%s\n%s", resp.PublicJWK, resp.JWK)
			}
			inspected, err := Inspect(InspectReq{JWK: resp.PublicJWK})
			if err != nil {
				t.Fatalf("Failed to inspect the public JWK. %s", err)
			}
			if got := inspected.Keys[0]; got.Material != MaterialPublic || got.Thumbprint != resp.Thumbprint || got.PKIX != resp.PKIX || got.PKCS8 != "" {
				t.Fatalf("The public JWK should inspect as public with the same thumbprint and PKIX.")
			}
		})
	}
}

func TestThumbprintKID(t *testing.T) {
	resp, err := Generate(GenerateReq{KeyType: KeyTypeEd25519, KID: "ignored", ThumbprintKID: true})
	if err != nil {
		t.Fatalf("Failed to generate. %s", err)
	}
	if m := parse(t, resp.JWK); m.KID != resp.Thumbprint {
		t.Fatalf("Expected the kid %q to be the thumbprint %q.", m.KID, resp.Thumbprint)
	}
	if m := parse(t, resp.PublicJWK); m.KID != resp.Thumbprint {
		t.Fatalf("Expected the public JWK's kid %q to be the thumbprint %q.", m.KID, resp.Thumbprint)
	}

	fromPEM, err := PEM(PEMReq{PEM: resp.PKIX, ThumbprintKID: true})
	if err != nil {
		t.Fatalf("Failed to read the PKIX key. %s", err)
	}
	if m := parse(t, fromPEM.JWK); m.KID != resp.Thumbprint || fromPEM.Thumbprint != resp.Thumbprint {
		t.Fatalf("Expected the PEM's kid and thumbprint to be %q. Got %q and %q.", resp.Thumbprint, m.KID, fromPEM.Thumbprint)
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
			if inspected.Set || len(inspected.Keys) != 1 || inspected.PublicSet != "" {
				t.Fatalf("Expected one key and no set.")
			}
			if got := inspected.Keys[0]; got.PKCS8 != gen.PKCS8 || got.PKIX != gen.PKIX || got.PublicJWK != gen.PublicJWK || got.Material != MaterialPrivate {
				t.Fatalf("The inspected private JWK does not match the generated key.")
			}

			fromPKCS8, err := PEM(PEMReq{PEM: gen.PKCS8})
			if err != nil {
				t.Fatalf("Failed to read the PKCS #8 key. %s", err)
			}
			if fromPKCS8.Material != MaterialPrivate || fromPKCS8.Thumbprint != gen.Thumbprint || fromPKCS8.PKCS8 != "" {
				t.Fatalf("The JWK from PKCS #8 should be private, keep the thumbprint, and carry no PEM.")
			}

			fromPKIX, err := PEM(PEMReq{PEM: gen.PKIX})
			if err != nil {
				t.Fatalf("Failed to read the PKIX key. %s", err)
			}
			if fromPKIX.Material != MaterialPublic || fromPKIX.PublicJWK != fromPKIX.JWK || fromPKIX.Thumbprint != gen.Thumbprint {
				t.Fatalf("The JWK from PKIX should be public, its own public JWK, with the same thumbprint.")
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
		"InspectArray":   {inspect: &InspectReq{JWK: `[]`}},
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
	m := parse(t, resp.JWK)
	if len(m.X5C) != 1 || m.KID != "cert" || m.ALG != jwkset.AlgEdDSA || resp.Material != MaterialPublic {
		t.Fatalf("Expected a public JWK with the certificate, kid, and EdDSA alg. Got %s.", resp.JWK)
	}
}

func TestInspectSet(t *testing.T) {
	ec, err := Generate(GenerateReq{KeyType: KeyTypeECDSA, ECCurve: jwkset.CrvP256, KID: "ec"})
	if err != nil {
		t.Fatalf("Failed to generate. %s", err)
	}
	ed, err := Generate(GenerateReq{KeyType: KeyTypeEd25519, KID: "ed"})
	if err != nil {
		t.Fatalf("Failed to generate. %s", err)
	}
	oct, err := Generate(GenerateReq{KeyType: KeyTypeSymmetric, ALG: jwkset.AlgHS256, KID: "oct"})
	if err != nil {
		t.Fatalf("Failed to generate. %s", err)
	}
	set := `{"keys": [` + ec.JWK + `, ` + ed.PublicJWK + `, ` + oct.JWK + `, {"kty":"EC","crv":"P-256","x":"AA","y":"AA"}, {"kty":"XYZ"}, 1]}`

	resp, err := Inspect(InspectReq{JWK: set})
	if err != nil {
		t.Fatalf("Failed to inspect the set. %s", err)
	}
	if !resp.Set || len(resp.Keys) != 6 {
		t.Fatalf("Expected a set of 6 keys, got set %t with %d.", resp.Set, len(resp.Keys))
	}
	wantMaterial := []Material{MaterialPrivate, MaterialPublic, MaterialSecret, "", "", ""}
	for i, key := range resp.Keys {
		if key.Material != wantMaterial[i] {
			t.Fatalf("Key %d: expected material %q, got %q.", i, wantMaterial[i], key.Material)
		}
		if (key.Error != "") != (wantMaterial[i] == "") {
			t.Fatalf("Key %d: unexpected error %q.", i, key.Error)
		}
	}

	var public jwkset.JWKSMarshal
	err = json.Unmarshal([]byte(resp.PublicSet), &public)
	if err != nil {
		t.Fatalf("Failed to parse the public set. %s", err)
	}
	if len(public.Keys) != 2 || public.Keys[0].KID != "ec" || public.Keys[1].KID != "ed" {
		t.Fatalf("Expected the public set to hold ec and ed. Got %s.", resp.PublicSet)
	}
	for _, m := range public.Keys {
		if private(m) {
			t.Fatalf("The public set holds private material: %s", resp.PublicSet)
		}
	}

	empty, err := Inspect(InspectReq{JWK: `{"keys": []}`})
	if err != nil {
		t.Fatalf("Failed to inspect an empty set. %s", err)
	}
	if !empty.Set || len(empty.Keys) != 0 || empty.PublicSet != "" {
		t.Fatalf("Expected an empty set with no public set.")
	}
}

func TestPublicJWKKeepsMetadata(t *testing.T) {
	gen, err := Generate(GenerateReq{KeyType: KeyTypeEd25519})
	if err != nil {
		t.Fatalf("Failed to generate. %s", err)
	}
	m := parse(t, gen.JWK)
	m.ALG = ""
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatalf("Failed to marshal the JWK. %s", err)
	}
	resp, err := Inspect(InspectReq{JWK: string(b)})
	if err != nil {
		t.Fatalf("Failed to inspect. %s", err)
	}
	if pub := parse(t, resp.Keys[0].PublicJWK); pub.ALG != "" || private(pub) {
		t.Fatalf("Expected a public JWK without alg or private material. Got %s.", resp.Keys[0].PublicJWK)
	}
}

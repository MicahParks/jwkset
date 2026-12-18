package jwkset

import (
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

const (
	anyStr     = "any"
	invalidStr = "invalid"
)

func TestNewJWKFromRawJSON(t *testing.T) {
	marshalOptions := JWKMarshalOptions{
		Private: true,
	}
	jwk, err := NewJWKFromRawJSON([]byte(edExpected), marshalOptions, JWKValidateOptions{})
	if err != nil {
		t.Fatalf("Failed to create JWK from raw JSON. %s", err)
	}
	if jwk.MarshalPublic().KID != edID {
		t.Fatalf("Incorrect KID. %s", jwk.MarshalPublic().KID)
	}

	_, err = NewJWKFromRawJSON([]byte("invalid"), JWKMarshalOptions{}, JWKValidateOptions{})
	if err == nil {
		t.Fatal("Expected an error.")
	}
}

func TestJSON(t *testing.T) {
	testJSON(t, NewSet())
}

func TestJWK_X5T(t *testing.T) {
	type thumbprintScenario int
	const (
		thumbprintScenarioCorrect thumbprintScenario = iota
		thumbprintScenarioIncorrect
		thumbprintScenarioMissing
		thumbprintScenarioNoCert
	)
	testCases := map[string]struct {
		x5tScenario     thumbprintScenario
		x5tS256Scenario thumbprintScenario
	}{
		"CorrectX5TAndX5T#S256": {},
		"MissingX5T": {
			x5tScenario: thumbprintScenarioMissing,
		},
		"MissingX5T#S256": {
			x5tS256Scenario: thumbprintScenarioMissing,
		},
		"MissingX5TAndX5T#S256": {
			x5tScenario:     thumbprintScenarioMissing,
			x5tS256Scenario: thumbprintScenarioMissing,
		},
		"IncorrectX5T": {
			x5tScenario: thumbprintScenarioIncorrect,
		},
		"IncorrectX5T#S256": {
			x5tS256Scenario: thumbprintScenarioIncorrect,
		},
		"IncorrectX5TAndX5T#S256": {
			x5tScenario:     thumbprintScenarioIncorrect,
			x5tS256Scenario: thumbprintScenarioIncorrect,
		},
		"NoCertX5T": {
			x5tScenario:     thumbprintScenarioNoCert,
			x5tS256Scenario: thumbprintScenarioMissing,
		},
		"NoCertX5T#S256": {
			x5tScenario:     thumbprintScenarioMissing,
			x5tS256Scenario: thumbprintScenarioNoCert,
		},
		"NoCertX5TAndX5T#S256": {
			x5tScenario:     thumbprintScenarioNoCert,
			x5tS256Scenario: thumbprintScenarioNoCert,
		},
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			block, _ := pem.Decode([]byte(ed25519Cert))
			cert, err := LoadCertificateDER(block.Bytes)
			if err != nil {
				t.Fatalf("Failed to load certificate. %s", err)
			}
			metadata := JWKMetadataOptions{
				KID: myKeyID,
			}
			x509Options := JWKX509Options{
				X5C: []*x509.Certificate{cert},
			}
			options := JWKOptions{
				Metadata: metadata,
				X509:     x509Options,
			}
			jwk, err := NewJWKFromKey(cert.PublicKey, options)
			if err != nil {
				t.Fatalf("Failed to create JWK from key. %s", err)
			}
			marshal := jwk.MarshalPublic()
			switch tc.x5tScenario {
			case thumbprintScenarioCorrect:
				// Do nothing.
			case thumbprintScenarioIncorrect:
				marshal.X5T = invalidStr
			case thumbprintScenarioMissing:
				marshal.X5T = ""
			case thumbprintScenarioNoCert:
				marshal.X5C = nil
			}
			switch tc.x5tS256Scenario {
			case thumbprintScenarioCorrect:
				// Do nothing.
			case thumbprintScenarioIncorrect:
				marshal.X5TS256 = invalidStr
			case thumbprintScenarioMissing:
				marshal.X5TS256 = ""
			case thumbprintScenarioNoCert:
				marshal.X5C = nil
			}
			jwk, err = NewJWKFromMarshal(marshal, JWKMarshalOptions{}, JWKValidateOptions{})
			if err != nil {
				if tc.x5tScenario == thumbprintScenarioIncorrect || tc.x5tS256Scenario == thumbprintScenarioIncorrect {
					return
				}
				t.Fatalf("Failed to create JWK from marshal. %s", err)
			}
			if jwk.MarshalPublic().KID != myKeyID {
				t.Fatalf("Incorrect KID. %s", jwk.MarshalPublic().KID)
			}
		})
	}
}

func TestJWK_Validate(t *testing.T) {
	jwk := JWK{}
	err := jwk.Validate()
	if err == nil {
		t.Fatalf("Expected to fail validation for empty JWK.")
	}

	jwk.options.Validate.SkipAll = true
	err = jwk.Validate()
	if err != nil {
		t.Fatalf("Failed to skip validation. %s", err)
	}
	jwk.options.Validate.SkipAll = false

	jwk.marshal.KTY = KtyOKP
	jwk.marshal.USE = invalidStr
	err = jwk.Validate()
	if err == nil {
		t.Fatalf("Expected to fail validation for invalid use.")
	}
	jwk.marshal.USE = ""

	jwk.marshal.KEYOPS = []KeyOp{invalidStr}
	err = jwk.Validate()
	if err == nil {
		t.Fatalf("Expected to fail validation for invalid key operations.")
	}
	jwk.marshal.KEYOPS = nil

	jwk.options.Metadata.ALG = AlgEdDSA
	err = jwk.Validate()
	if err == nil {
		t.Fatalf("Expected to fail validation for options not matching algorithm.")
	}
	jwk.options.Metadata.ALG = ""

	jwk.options.Metadata.KID = anyStr
	err = jwk.Validate()
	if err == nil {
		t.Fatalf("Expected to fail validation for options not matching key ID.")
	}
	jwk.options.Metadata.KID = ""

	jwk.options.Metadata.KEYOPS = []KeyOp{KeyOpSign}
	err = jwk.Validate()
	if err == nil {
		t.Fatalf("Expected to fail validation for options not matching key operations.")
	}
	jwk.options.Metadata.KEYOPS = nil

	jwk.options.Metadata.USE = UseSig
	err = jwk.Validate()
	if err == nil {
		t.Fatalf("Expected to fail validation for options not matching use.")
	}
	jwk.options.Metadata.USE = ""
}

func TestJWK_Validate_X5C(t *testing.T) {
	ecdsaPrivate := makeECDSAP256(t)
	ecdhPrivate, err := ecdsaPrivate.ECDH()
	if err != nil {
		t.Fatalf("Failed to convert ECDSA key to ECDH. %s", err)
	}
	otherECDSA, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("Failed to generate ECDSA key. %s", err)
	}
	otherECDH, err := otherECDSA.ECDH()
	if err != nil {
		t.Fatalf("Failed to convert ECDSA key to ECDH. %s", err)
	}
	ed25519Private := makeEdDSA(t)
	rsaPrivate := makeRSA(t)
	x25519Private := makeECDHX25519Private(t)

	ecdsaCertificate := selfSignedCertificate(t, ecdsaPrivate)
	ed25519Certificate := selfSignedCertificate(t, ed25519Private)
	rsaCertificate := selfSignedCertificate(t, rsaPrivate)
	x25519Certificate, err := LoadCertificateDER(loadPEM(t, x25519Cert).Bytes)
	if err != nil {
		t.Fatalf("Failed to load X25519 certificate. %s", err)
	}

	testCases := map[string]struct {
		key      any
		cert     *x509.Certificate
		mismatch bool
	}{
		"ECDSAPublic":           {key: &ecdsaPrivate.PublicKey, cert: ecdsaCertificate},
		"ECDSAPrivate":          {key: ecdsaPrivate, cert: ecdsaCertificate},
		"Ed25519Private":        {key: ed25519Private, cert: ed25519Certificate},
		"RSAPrivate":            {key: rsaPrivate, cert: rsaCertificate},
		"ECDHP256Public":        {key: ecdhPrivate.PublicKey(), cert: ecdsaCertificate},
		"ECDHP256Private":       {key: ecdhPrivate, cert: ecdsaCertificate},
		"X25519Public":          {key: x25519Private.PublicKey(), cert: x25519Certificate},
		"X25519Private":         {key: x25519Private, cert: x25519Certificate},
		"ECDSAWithRSACert":      {key: ecdsaPrivate, cert: rsaCertificate, mismatch: true},
		"ECDHWithOtherP256Cert": {key: otherECDH, cert: ecdsaCertificate, mismatch: true},
		"X25519WithEd25519Cert": {key: x25519Private, cert: ed25519Certificate, mismatch: true},
	}
	for name, tt := range testCases {
		t.Run(name, func(t *testing.T) {
			options := JWKOptions{
				X509: JWKX509Options{X5C: []*x509.Certificate{tt.cert}},
			}
			jwk, err := NewJWKFromKey(tt.key, options)
			if tt.mismatch {
				if !errors.Is(err, ErrX509Mismatch) {
					t.Fatalf("Should get ErrX509Mismatch when the key does not match the certificate. %s", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("Failed to create JWK with a matching certificate. %s", err)
			}

			// The marshaled JWK has the certificate in "x5c" and should be read back.
			_, err = NewJWKFromMarshal(jwk.MarshalPrivate(), JWKMarshalOptions{Private: true}, JWKValidateOptions{})
			if err != nil {
				t.Fatalf("Failed to read JWK with a matching certificate. %s", err)
			}
		})
	}
}

func TestJWK_Ed25519ALG(t *testing.T) {
	private := makeEdDSA(t)
	certificate := selfSignedCertificate(t, private)

	testCases := map[string]struct {
		alg     Alg
		x5c     bool
		want    Alg
		wantErr error
	}{
		"Default":           {want: AlgEd25519},
		"EdDSA":             {alg: AlgEdDSA, want: AlgEdDSA},
		"Ed25519":           {alg: AlgEd25519, want: AlgEd25519},
		"Ed448":             {alg: AlgEd448, wantErr: ErrOptions},
		"Invalid":           {alg: AlgES256, wantErr: ErrOptions},
		"Unregistered":      {alg: "custom", want: "custom"},
		"X5CDefault":        {x5c: true, want: AlgEd25519},
		"X5CEdDSA":          {alg: AlgEdDSA, x5c: true, want: AlgEdDSA},
		"X5CEd25519":        {alg: AlgEd25519, x5c: true, want: AlgEd25519},
		"X5CInvalid":        {alg: AlgES256, x5c: true, wantErr: ErrX509Mismatch},
		"X5CInvalidOptions": {alg: AlgES256, x5c: true, wantErr: ErrOptions},
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			options := JWKOptions{
				Metadata: JWKMetadataOptions{ALG: tc.alg},
			}
			var jwk JWK
			var err error
			if tc.x5c {
				options.X509.X5C = []*x509.Certificate{certificate}
				jwk, err = NewJWKFromX5C(options)
			} else {
				jwk, err = NewJWKFromKey(private, options)
			}
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("Expected error %v, got %v.", tc.wantErr, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("Failed to create JWK. %s", err)
			}
			if jwk.MarshalPublic().ALG != tc.want {
				t.Fatalf("Expected ALG %q, got %q.", tc.want, jwk.MarshalPublic().ALG)
			}
			raw, err := json.Marshal(jwk.MarshalPrivate())
			if err != nil {
				t.Fatalf("Failed to marshal JWK. %s", err)
			}
			parsed, err := NewJWKFromRawJSON(raw, JWKMarshalOptions{Private: true}, JWKValidateOptions{})
			if err != nil {
				t.Fatalf("Failed to read JWK. %s", err)
			}
			if parsed.MarshalPublic().ALG != tc.want {
				t.Fatalf("Expected ALG %q after reading, got %q.", tc.want, parsed.MarshalPublic().ALG)
			}
		})
	}
}

func selfSignedCertificate(t *testing.T, key crypto.Signer) *x509.Certificate {
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatalf("Failed to create certificate. %s", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("Failed to parse certificate. %s", err)
	}
	return cert
}

func TestJWK_Validate_Padding(t *testing.T) {
	testCases := map[string]struct {
		rawJSON        string
		marshalOptions JWKMarshalOptions
		strictErrIs    error // When non-nil, the strict padding validation error must match this error.
	}{
		"RSAModulus": {
			rawJSON: `
{
  "kty": "RSA",
  "n": "AOpF5dwoCpmW2Th5kBaKDZmygOlyQSJm3JqwGvPTTViHCs4ZitlLF9za9-DPxP3zoNaryEYlFfLhYOFVS7mUjMGtLNTkLafBSIIoF28sy_z1GruxJ2aFchazBimxI1B0MXTKdIw4V268klrOECO5FIcHar7EV9W0XqToFon3oVvHWw3qkPV4o-A7Gdrh3Yh7vRUE_T5XCLYD9jO41nAqYhWYRGN-Kxu51x6VMa595TXTrpzgYGDba1MLQzB9qcHRIvRskt7Gh8M0zgcyo6c6jvktaEzh0j2kdL2JCAFHhMXUZedRUOpeqkEehpxDDR0Deiz7UPlMe6l8Ots97Wm357bgajDcxnqaGGEF5GIkr7xHw15DrTfOWPY35f0sHjNTOn9AU2bPWTy6oHZPhoFjHdSNp3UOIunnf1eXRlTa7YZ5PLmbFFyjNNSnQdcOHgKx1lJExJqXCAJ2pBkp0dX65uiqCLz4WZBcmCHGToi4mvQ5wpFqgUJ_6N8HXpP5ZLZ-hQ",
  "e": "AQAB"
}`,
			strictErrIs: ErrPadding,
		},
		"ECDSA": {
			rawJSON: `
{
  "kty": "EC",
  "crv": "P-521",
  "x": "aQnZOuwyXH1APmjESTgHLVUH49Ry19Ay7hgHiOB4Nsv5m_JN18wW-ByFtGtHatVJ_OHL5TuLOTSsp8ctniKTn3E",
  "y": "TZAwFszO_oiyvncIviOJdi8MU8VDfZo8Y3q0Z-AxaPDUFQS8aRDCHUzukj6RCNZsRCWd0HGOayIhV_uQZrB_Xbc",
  "d": "AZHsd9nLaXHFWH4wjiW5XcCrIO9AWl4Y0aV64kagRFPnWjljC6VxCsFF5IM0vTzCWKdlwFLEIgJO0pfwWlQMXKef"
}
`,
			strictErrIs: ErrPadding,
		},
		"Ed25519": {
			rawJSON: `
{
  "kty": "OKP",
  "crv": "Ed25519",
  "x": "8vD0Rexp6F8V6JbRvp3KXa5mJeVd9IrGh9fwwhgInfk="
}`,
		},
		"Ed25519Private": {
			rawJSON: `
{
  "kty": "OKP",
  "crv": "Ed25519",
  "x": "44Z2r8ZJX6rvWYzXXoxt0IaDnXdubKCXAqNq8-0Q9Yg=",
  "d": "M-KPMMAB7n7FYx0r-ZUYuOtUeCymFzsr0p6b_60HWWc="
}`,
			marshalOptions: JWKMarshalOptions{Private: true},
		},
		// The final base64url character of "x" differs from the canonical encoding only in its unused trailing bits.
		"Ed25519TrailingBits": {
			rawJSON: `
{
  "kty": "OKP",
  "crv": "Ed25519",
  "x": "8vD0Rexp6F8V6JbRvp3KXa5mJeVd9IrGh9fwwhgInfl"
}`,
		},
		"X25519": {
			rawJSON: `
{
  "kty": "OKP",
  "crv": "X25519",
  "x": "fGMcCrO_gWS7rva_PpXiS7D5-2OppjZQLlZmdRUSN0g="
}`,
		},
		"X25519Private": {
			rawJSON: `
{
  "kty": "OKP",
  "crv": "X25519",
  "x": "fGMcCrO_gWS7rva_PpXiS7D5-2OppjZQLlZmdRUSN0g=",
  "d": "GIu7AbclXA1FtVswPBUileBckbJu2B9UUhZPTebrox4="
}`,
			marshalOptions: JWKMarshalOptions{Private: true},
		},
		"Oct": {
			rawJSON: `
{
  "kty": "oct",
  "k": "GawgguFyGrWKav7AX4VKUg=="
}`,
			marshalOptions: JWKMarshalOptions{Private: true},
		},
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			jwk, err := NewJWKFromRawJSON([]byte(tc.rawJSON), tc.marshalOptions, JWKValidateOptions{})
			if err != nil {
				t.Fatalf("Failed to create JWK from raw JSON. %s", err)
			}
			err = jwk.Validate()
			if err != nil {
				t.Fatalf("Failed to validate JWK with acceptably invalid padding. %s", err)
			}
			jwk.options.Validate.StrictPadding = true
			err = jwk.Validate()
			if err == nil {
				t.Fatalf("Expected to fail validation for invalid padding.")
			}
			if tc.strictErrIs != nil && !errors.Is(err, tc.strictErrIs) {
				t.Fatalf("Expected strict padding validation error to match %s. Got: %s", tc.strictErrIs, err)
			}
		})
	}
}

func TestJWK_Validate_Padding_X5T(t *testing.T) {
	block, _ := pem.Decode([]byte(ed25519Cert))
	cert, err := LoadCertificateDER(block.Bytes)
	if err != nil {
		t.Fatalf("Failed to load certificate. %s", err)
	}
	options := JWKOptions{
		X509: JWKX509Options{
			X5C: []*x509.Certificate{cert},
		},
	}
	jwk, err := NewJWKFromKey(cert.PublicKey, options)
	if err != nil {
		t.Fatalf("Failed to create JWK from key. %s", err)
	}
	marshal := jwk.MarshalPublic()
	marshal.X5T += "="
	marshal.X5TS256 += "="
	jwk, err = NewJWKFromMarshal(marshal, JWKMarshalOptions{}, JWKValidateOptions{})
	if err != nil {
		t.Fatalf("Failed to create JWK from marshal with padded thumbprints. %s", err)
	}
	err = jwk.Validate()
	if err != nil {
		t.Fatalf("Failed to validate JWK with acceptably invalid thumbprint padding. %s", err)
	}
	jwk.options.Validate.StrictPadding = true
	err = jwk.Validate()
	if err == nil {
		t.Fatalf("Expected to fail validation for invalid thumbprint padding.")
	}
}

func TestJWK_Thumbprint(t *testing.T) {
	t.Parallel()

	// https://www.rfc-editor.org/rfc/rfc7638#section-3.1
	const rsaJSON = `
{
  "kty": "RSA",
  "n": "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw",
  "e": "AQAB",
  "alg": "RS256",
  "kid": "2011-04-29"
}`
	// https://www.rfc-editor.org/rfc/rfc7517#appendix-A.1
	const p256JSON = `
{
  "kty": "EC",
  "crv": "P-256",
  "x": "MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4",
  "y": "4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM",
  "use": "enc",
  "kid": "1"
}`
	// https://www.rfc-editor.org/rfc/rfc8037#appendix-A.2
	const ed25519JSON = `
{
  "kty": "OKP",
  "crv": "Ed25519",
  "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"
}`
	const (
		rsaThumbprint     = "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"
		p256Thumbprint    = "cn-I_WNMClehiVp51i_0VpOENW1upEerA8sEam5hn-s"
		ed25519Thumbprint = "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k"
		x25519Thumbprint  = "u809Vppx5ixWMOohxWr2aM3m5bD0LQ67g_GPmubQus4"
	)

	testCases := map[string]struct {
		rawJSON        string
		key            func(t *testing.T) JWK
		hash           crypto.Hash
		wantThumbprint string
		wantErr        error
	}{
		"RSA": {
			rawJSON:        rsaJSON,
			hash:           crypto.SHA256,
			wantThumbprint: rsaThumbprint,
		},
		"RSASHA512": {
			rawJSON:        rsaJSON,
			hash:           crypto.SHA512,
			wantThumbprint: "DpvEwocfn3FjeWWQjcJHzWrpKTIymKwgoL1xVgQcud48-qZDSRCr1zfWZQdHAJn_ciqXqPTSARyg-L-NyNGpVA",
		},
		"RSALeadingZero": {
			rawJSON: `
{
  "kty": "RSA",
  "n": "ANL8e2oKHmxnEErrj4iyV2abTfZ53a0Jm1xKbNmogBW1oTO_C4VseHG23wALVU_Os8LtUSu2jxRcboQ0dS-rUqHPwSRAj3m1ikV4wWQohVeJ96JJ44TLLZ-uLWf9lvuSbBmOB3OZ_cgVwK8Jfd5are_0TecOgn9IeEMkOb_uuWBo0EdPxQ1tkL86mN-vEEDInALWkqs7PCiWYJ2G_XO3dM4HQGR87uqjEL0S-YWo659Z_dQmzqWyEg9PKjS8q3ZLfmxU1oQCOLzEBYelnmbtHzOJRXdjXEcK91z5LCDR2kPhv8QZ4iKm8NC7NYxeOPnLBQrq_pBIFPGsGqScyp6gyoM",
  "e": "AQAB"
}`,
			hash:           crypto.SHA256,
			wantThumbprint: rsaThumbprint,
		},
		"P256": {
			rawJSON:        p256JSON,
			hash:           crypto.SHA256,
			wantThumbprint: p256Thumbprint,
		},
		"P256Padded": {
			rawJSON: `
{
  "kty": "EC",
  "crv": "P-256",
  "x": "MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4=",
  "y": "4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM="
}`,
			hash:           crypto.SHA256,
			wantThumbprint: p256Thumbprint,
		},
		// https://www.rfc-editor.org/rfc/rfc7517#appendix-A.2
		"P256Private": {
			rawJSON: `
{
  "kty": "EC",
  "crv": "P-256",
  "x": "MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4",
  "y": "4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM",
  "d": "870MB6gfuTJ4HtUnUvYMyJpr5eUZNP4Bk43bVdj3eAE",
  "use": "enc",
  "kid": "1"
}`,
			hash:           crypto.SHA256,
			wantThumbprint: p256Thumbprint,
		},
		"P256ECDH": {
			key: func(t *testing.T) JWK {
				jwk, err := NewJWKFromRawJSON(json.RawMessage(p256JSON), JWKMarshalOptions{}, JWKValidateOptions{})
				if err != nil {
					t.Fatalf("Failed to create JWK from raw JSON. %s", err)
				}
				pub, err := jwk.Key().(*ecdsa.PublicKey).ECDH()
				if err != nil {
					t.Fatalf("Failed to convert ECDSA public key to ECDH. %s", err)
				}
				jwk, err = NewJWKFromKey(pub, JWKOptions{})
				if err != nil {
					t.Fatalf("Failed to create JWK from key. %s", err)
				}
				return jwk
			},
			hash:           crypto.SHA256,
			wantThumbprint: p256Thumbprint,
		},
		// https://www.rfc-editor.org/rfc/rfc7515#appendix-A.1
		"Oct": {
			rawJSON: `
{
  "kty": "oct",
  "k": "AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow",
  "kid": "HMAC key used in JWS spec Appendix A.1 example"
}`,
			hash:           crypto.SHA256,
			wantThumbprint: "y_x3gCJnL6oKGBBIXScabduwxTVy2Wd2bzRVEUbdUzc",
		},
		// https://www.rfc-editor.org/rfc/rfc8037#appendix-A.3
		"Ed25519": {
			rawJSON:        ed25519JSON,
			hash:           crypto.SHA256,
			wantThumbprint: ed25519Thumbprint,
		},
		// https://www.rfc-editor.org/rfc/rfc8037#appendix-A.1
		"Ed25519Private": {
			rawJSON: `
{
  "kty": "OKP",
  "crv": "Ed25519",
  "d": "nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A",
  "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"
}`,
			hash:           crypto.SHA256,
			wantThumbprint: ed25519Thumbprint,
		},
		// https://www.rfc-editor.org/rfc/rfc7748#section-6.1
		"X25519": {
			rawJSON: `
{
  "kty": "OKP",
  "crv": "X25519",
  "x": "hSDwCYkwp1R0i33ctD73Wg2_Og0mOBr066SpjqqbTmo"
}`,
			hash:           crypto.SHA256,
			wantThumbprint: x25519Thumbprint,
		},
		"X25519Private": {
			rawJSON: `
{
  "kty": "OKP",
  "crv": "X25519",
  "x": "hSDwCYkwp1R0i33ctD73Wg2_Og0mOBr066SpjqqbTmo",
  "d": "dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo"
}`,
			hash:           crypto.SHA256,
			wantThumbprint: x25519Thumbprint,
		},
		"ZeroHash": {
			rawJSON: ed25519JSON,
			hash:    0,
			wantErr: ErrOptions,
		},
		"UnlinkedHash": {
			rawJSON: ed25519JSON,
			hash:    crypto.MD4,
			wantErr: ErrOptions,
		},
		"ZeroJWK": {
			key: func(t *testing.T) JWK {
				return JWK{}
			},
			hash:    crypto.SHA256,
			wantErr: ErrUnsupportedKey,
		},
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var jwk JWK
			if tc.key != nil {
				jwk = tc.key(t)
			} else {
				var err error
				jwk, err = NewJWKFromRawJSON(json.RawMessage(tc.rawJSON), JWKMarshalOptions{Private: true}, JWKValidateOptions{})
				if err != nil {
					t.Fatalf("Failed to create JWK from raw JSON. %s", err)
				}
			}
			got, err := jwk.Thumbprint(tc.hash)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("Expected error %v, got %v", tc.wantErr, err)
			}
			if got != tc.wantThumbprint {
				t.Fatalf("Expected thumbprint %q, got %q", tc.wantThumbprint, got)
			}
		})
	}
}

func TestCmpBase64Int(t *testing.T) {
	intA := int64(123_456_789)
	bytesA := big.NewInt(intA).Bytes()
	intB := int64(987_654_321)
	bytesB := big.NewInt(intB).Bytes()
	testCases := map[string]struct {
		first   string
		second  string
		strict  bool
		wantErr bool
	}{
		"SameStrict": {
			first:   base64.RawURLEncoding.EncodeToString(bytesA),
			second:  base64.RawURLEncoding.EncodeToString(bytesA),
			strict:  true,
			wantErr: false,
		},
		"SameNotStrict": {
			first:   base64.RawURLEncoding.EncodeToString(bytesA),
			second:  base64.RawURLEncoding.EncodeToString(bytesA),
			strict:  false,
			wantErr: false,
		},
		"DifferentPaddingStrict": {
			first:   base64.RawURLEncoding.EncodeToString(bytesA),
			second:  base64.URLEncoding.EncodeToString(bytesA),
			strict:  true,
			wantErr: true,
		},
		"DifferentPaddingNotStrict": {
			first:   base64.RawURLEncoding.EncodeToString(bytesA),
			second:  base64.URLEncoding.EncodeToString(bytesA),
			strict:  false,
			wantErr: false,
		},
		"DifferentStrict": {
			first:   base64.RawURLEncoding.EncodeToString(bytesA),
			second:  base64.RawURLEncoding.EncodeToString(bytesB),
			strict:  true,
			wantErr: true,
		},
		"DifferentNotStrict": {
			first:   base64.RawURLEncoding.EncodeToString(bytesA),
			second:  base64.RawURLEncoding.EncodeToString(bytesB),
			strict:  false,
			wantErr: true,
		},
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			err := cmpBase64Int(tc.first, tc.second, tc.strict)
			if tc.wantErr == (err == nil) {
				t.Fatalf("Expected error %v, got %v", tc.wantErr, err)
			}
		})
	}
}

func TestCmpBase64Octet(t *testing.T) {
	octetsA := []byte{0x07, 0x5B, 0xCD, 0x15}
	octetsB := []byte{0x07, 0x5B, 0xCD, 0x16}
	testCases := map[string]struct {
		first   string
		second  string
		strict  bool
		wantErr bool
	}{
		"SameStrict": {
			first:   base64.RawURLEncoding.EncodeToString(octetsA),
			second:  base64.RawURLEncoding.EncodeToString(octetsA),
			strict:  true,
			wantErr: false,
		},
		"SameNotStrict": {
			first:   base64.RawURLEncoding.EncodeToString(octetsA),
			second:  base64.RawURLEncoding.EncodeToString(octetsA),
			strict:  false,
			wantErr: false,
		},
		"DifferentPaddingStrict": {
			first:   base64.RawURLEncoding.EncodeToString(octetsA),
			second:  base64.URLEncoding.EncodeToString(octetsA),
			strict:  true,
			wantErr: true,
		},
		"DifferentPaddingNotStrict": {
			first:   base64.RawURLEncoding.EncodeToString(octetsA),
			second:  base64.URLEncoding.EncodeToString(octetsA),
			strict:  false,
			wantErr: false,
		},
		"DifferentStrict": {
			first:   base64.RawURLEncoding.EncodeToString(octetsA),
			second:  base64.RawURLEncoding.EncodeToString(octetsB),
			strict:  true,
			wantErr: true,
		},
		"DifferentNotStrict": {
			first:   base64.RawURLEncoding.EncodeToString(octetsA),
			second:  base64.RawURLEncoding.EncodeToString(octetsB),
			strict:  false,
			wantErr: true,
		},
		// The canonical encoding of octetsA is "B1vNFQ". The final character of "B1vNFR" differs from the canonical
		// encoding only in its unused trailing bits, so it decodes to octetsA unless strict decoding is used.
		"TrailingBitsStrict": {
			first:   "B1vNFR",
			second:  base64.RawURLEncoding.EncodeToString(octetsA),
			strict:  true,
			wantErr: true,
		},
		"TrailingBitsNotStrict": {
			first:   "B1vNFR",
			second:  base64.RawURLEncoding.EncodeToString(octetsA),
			strict:  false,
			wantErr: false,
		},
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			err := cmpBase64Octet(tc.first, tc.second, tc.strict)
			if tc.wantErr == (err == nil) {
				t.Fatalf("Expected error %v, got %v", tc.wantErr, err)
			}
		})
	}
}

func testJSON(t *testing.T, jwks *Set) {
	b, err := base64.RawURLEncoding.DecodeString(x25519PrivateKey)
	if err != nil {
		t.Fatalf("Failed to decode ECDH X25519 private key. %s", err)
	}
	x25519Priv, err := ecdh.X25519().NewPrivateKey(b)
	if err != nil {
		t.Fatalf("Failed to generate ECDH X25519 key. %s", err)
	}
	writeKey(t, jwks, x25519Priv, x25519ID)

	block, _ := pem.Decode([]byte(ecPrivateKey))
	eKey, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		t.Fatalf("Failed to parse EC private key. %s", err)
	}
	writeKey(t, jwks, eKey, eID)

	edPriv, err := base64.RawURLEncoding.DecodeString(edPrivateKey)
	if err != nil {
		t.Fatalf("Failed to decode EdDSA private key. %s", err)
	}
	edPub, err := base64.RawURLEncoding.DecodeString(edPublicKey)
	if err != nil {
		t.Fatalf("Failed to decode EdDSA public key. %s", err)
	}
	ed := ed25519.PrivateKey(append(edPriv, edPub...))
	writeKey(t, jwks, ed, edID)

	block, _ = pem.Decode([]byte(rsaPrivateKey))
	rKey, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		t.Fatalf("Failed to parse RSA private key. %s", err)
	}
	writeKey(t, jwks, rKey, rID)

	hKey := []byte(hmacSecret)
	writeKey(t, jwks, hKey, hID)

	jsonRepresentation, err := jwks.JSONPublic()
	if err != nil {
		t.Fatalf("Failed to get JSON. %s", err)
	}
	compareJSON(t, jsonRepresentation, false)

	jsonRepresentation, err = jwks.JSONPrivate()
	if err != nil {
		t.Fatalf("Failed to get JSON. %s", err)
	}
	compareJSON(t, jsonRepresentation, true)
}

func compareJSON(t *testing.T, actual json.RawMessage, private bool) {
	type jwksUnmarshal struct {
		Keys []map[string]any `json:"keys"`
	}

	var keys jwksUnmarshal
	err := json.Unmarshal(actual, &keys)
	if err != nil {
		t.Fatalf("Failed to unmarshal actual JSON. %s", err)
	}

	wrongLength := false
	var expectedKeys int
	if private && len(keys.Keys) != 5 {
		expectedKeys = 5
		wrongLength = true
	} else if !private && len(keys.Keys) != 4 {
		expectedKeys = 4
		wrongLength = true
	}
	if wrongLength {
		t.Fatalf("Expected %d keys. Got %d. HMAC keys should not have a JSON representation.", expectedKeys, len(keys.Keys))
	}

	for _, key := range keys.Keys {
		kty, ok := key["kty"].(string)
		if !ok {
			t.Fatal("Failed to get key type.")
		}

		var expectedJSON json.RawMessage
		var matchingAttributes []string
		switch Kty(kty) {
		case KtyEC:
			expectedJSON = json.RawMessage(ecExpected)
			matchingAttributes = []string{"kty", "kid", "crv", "x", "y"}
			if private {
				matchingAttributes = append(matchingAttributes, "d")
			}
		case KtyOKP:
			matchingAttributes = []string{"crv", "kty", "kid", "x"}
			if private {
				matchingAttributes = append(matchingAttributes, "d")
			}
			switch Crv(key["crv"].(string)) {
			case CrvEd25519:
				matchingAttributes = append(matchingAttributes, "alg")
				expectedJSON = json.RawMessage(edExpected)
			case CrvX25519:
				expectedJSON = json.RawMessage(x25519Expected)
			default:
				t.Fatalf("Unknown OKP curve %q.", key["crv"].(string))
			}
		case KtyRSA:
			expectedJSON = json.RawMessage(rsaExpected)
			matchingAttributes = []string{"kty", "kid", "n", "e"}
			if private {
				matchingAttributes = append(matchingAttributes, "d", "p", "q", "dp", "dq", "qi")
			}
		case KtyOct:
			if private {
				expectedJSON = json.RawMessage(hmacExpected)
				matchingAttributes = []string{"kty", "kid", "k"}
			} else {
				t.Fatal("HMAC keys should not have a JSON representation.")
			}
		}
		var expectedMap map[string]any
		err = json.Unmarshal(expectedJSON, &expectedMap)
		if err != nil {
			t.Fatalf("Failed to unmarshal expected JSON. %s", err)
		}

		for _, attribute := range matchingAttributes {
			actualAttr, ok := key[attribute].(string)
			if !ok {
				t.Fatalf("Failed to get actual attribute %s.", attribute)
			}
			expectedAttr, ok := expectedMap[attribute].(string)
			if !ok {
				t.Fatalf("Failed to get expected attribute %s.", attribute)
			}
			if actualAttr != expectedAttr {
				t.Fatalf("Attribute %s does not match.\n  Actual: %q\n  Expected: %q", attribute, actualAttr, expectedAttr)
			}
		}
	}
}

func writeKey(t *testing.T, jwks *Set, key any, keyID string) {
	metadata := JWKMetadataOptions{
		KID: keyID,
	}
	options := JWKOptions{
		Metadata: metadata,
	}
	jwk, err := NewJWKFromKey(key, options)
	if err != nil {
		t.Fatalf("Failed to create JWK from key ID %q. %s", keyID, err)
	}
	jwks.KeyAppend(jwk)
}

const (
	x25519ID = "myX25519Key"
	eID      = "myECKey"
	edID     = "myEdDSAKey"
	hID      = "myHMACKey"
	rID      = "myRSAKey"
)

/*
These assets were generated using this tool:
https://mkjwk.org/
*/
const (
	x25519Expected = `{
    "kty": "OKP",
    "d": "GIu7AbclXA1FtVswPBUileBckbJu2B9UUhZPTebrox4",
    "crv": "X25519",
    "kid": "myX25519Key",
    "x": "fGMcCrO_gWS7rva_PpXiS7D5-2OppjZQLlZmdRUSN0g"
}`
	x25519PrivateKey = `GIu7AbclXA1FtVswPBUileBckbJu2B9UUhZPTebrox4`
	ecExpected       = `{
    "kty": "EC",
    "d": "Vp3epfDd9viOo1w6Co7DpIP2lPnqwIB8HcOrI7Jt0II",
    "crv": "P-256",
    "kid": "myECKey",
    "x": "24yKWYrRffYdpQzbnkzbhABivplltO-eimNwqK3xeAM",
    "y": "qGxS4s4TH35_VK4Bk119s16tFGKegwHJc3pL2p2Zy30"
}`
	ecPrivateKey = `-----BEGIN PRIVATE KEY-----
MEECAQAwEwYHKoZIzj0CAQYIKoZIzj0DAQcEJzAlAgEBBCBWnd6l8N32+I6jXDoK
jsOkg/aU+erAgHwdw6sjsm3Qgg==
-----END PRIVATE KEY-----`
	edExpected = `{
    "alg": "Ed25519",
    "kty": "OKP",
    "d": "tKqo1bnSif18g2hE0D7zPDNgSTKQKwBMEl2UvhJZ-bs",
    "crv": "Ed25519",
    "kid": "myEdDSAKey",
    "x": "eX81_IFCbcbhBDD-wgUYbYk8E6DLnPnl39YXx_ru7ao"
}`
	edPrivateKey = "tKqo1bnSif18g2hE0D7zPDNgSTKQKwBMEl2UvhJZ-bs"
	edPublicKey  = "eX81_IFCbcbhBDD-wgUYbYk8E6DLnPnl39YXx_ru7ao"
	hmacExpected = `{
    "kty": "oct",
    "kid": "myHMACKey",
    "k": "bXlITUFDU2VjcmV0"
}`
	rsaExpected = `{
    "p": "5x2fw5e3bz20IxlbU3Jxn9OOAeMuVGqC-BP2XYk6-2T9T_TeKRgEEIoHtt0lre3QZrefB-6UjNfXU6pfuMr4BsSpT-tAjiUI1c8EmHC5hhpCDJ8LWekWrTJDPApfQjpZK-HO0UdIZCIILyVr82KuZax5RKBMTMfDPjF2NQxwqFc",
    "kty": "RSA",
    "q": "wbu1LZuDBRq8PZ-G2SJNU_t-b1Zev3Hn6iLFNYF5Y3CYRVtAg_TWpErfrM-4YUXucLQGsLOaCnRNQ81GXFb9e6W7sY8UeyAlqFxxtm0FZ2CnpxxS9EYq57AP5EfpyOi7DNUe0fe0wTwC5o_sq-pMOeCsuWgiXjgTpDoydwtjIFM",
    "d": "c0w8JqtmAAX5TC5Ba0KaGft-uAi-Q0rngcob_l8dVcF6pRqN0QKhwZAKKlb57hwHLdzl6Rc9YmVjWBemVo-Pi-ZKpeXSnkxFEc_50NMMGOp4TIjBaoJcrQ3KP5T7djwPc0aZ51z7XtUZ8Q_G0gEGAywnG6zUTJlqS8ctybBcol0LDl--Ps52I2pupZ1RiIRsgPF0zrGTsGrnxdtFVxOVRqNTZ26fEOSqRRTXxC4PNN4PDR2OSTDc-G1F_OPGJutgPnt7dpgw0vAkGD0b4FxtMXTXoS3cgB5zug4ySi9-1jBvAvNkWt0i3OoYPPLarDjlesRTHs5P_iOWjt6nFBeLpQ",
    "e": "AQAB",
    "kid": "myRSAKey",
    "qi": "eJxCTg3NoEUcK8eCMBp0ukJ1SZD11UbWrL-Js6YaAr-Mx5nrWozMfcyaerSrwGYcCmD3Ga3bhv28TyGCujCsT35aWqOyi9S51M8AJ6VoiLgYSufuI7DnlUHjKpoPezhSM-RWW1QFdLR9InCBsfQctiy0Hf8IjaKqtPotx6zTR2E",
    "dp": "xHCRkxYpfAveSNcMoOjtWwPd-Ay5HFdL6sBM70PtNjCofoWLLzKSgdxQokVl-Wfhcu0v5vYKnYv4Icz2f4NFPbt6jctPm4Iu-Ex1g3yMtEctTL0CUPGlrKDENQw723bsxDeyKn-EMFgczLXqA30k7painIoDUF-avAoehwiD2RE",
    "dq": "BK60wlVv5T-wLQ0eBUF-_PinJanAwH_QSyhr-88VUAH4rDR4argQOAhXP6YFntRB3xd60eqFXptRAsKDYNf5aHOpBbGfnRo5zsftN6uK5eTAKJnWp3DKuK7Ys3vJesGlQ7oi9JA4HjOFHm18GuuezAdSJWkO65gPYXjGn3n2-2E",
    "n": "rubLp0fQtgIIy1xq-fM-mDxlobK7qUf1UIH4DQHUSWXzauvRNaV2cj4iIhooJVej24v0EOH3ZNzdt8MTj7X9r5P1GSIFfNydcP_00T8zeYec0x7XjdNsZ2EY5rYV3Eo-rRivz08y5622Bt82o0td4QvMovmYKGwTKIiIe0mCByOOVbIACPEvZsCiI-Fbd_ovFv1zAl_-G8DAXCQHz-MwpW_ouZmdlnFz0kMCPf58cEUvLCczt4C8xCRYYqQyz84Nal0BiZ4x8ZiZ6k_z8SRN_QB5bk9aetwKgjBPWsBpwnuccXjGyGqSIWa91tTxeGMC4nsHWT89LDH_0dn-9DZ0NQ"
}`
	rsaPrivateKey = `-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCu5sunR9C2AgjL
XGr58z6YPGWhsrupR/VQgfgNAdRJZfNq69E1pXZyPiIiGiglV6Pbi/QQ4fdk3N23
wxOPtf2vk/UZIgV83J1w//TRPzN5h5zTHteN02xnYRjmthXcSj6tGK/PTzLnrbYG
3zajS13hC8yi+ZgobBMoiIh7SYIHI45VsgAI8S9mwKIj4Vt3+i8W/XMCX/4bwMBc
JAfP4zClb+i5mZ2WcXPSQwI9/nxwRS8sJzO3gLzEJFhipDLPzg1qXQGJnjHxmJnq
T/PxJE39AHluT1p63AqCME9awGnCe5xxeMbIapIhZr3W1PF4YwLiewdZPz0sMf/R
2f70NnQ1AgMBAAECggEAc0w8JqtmAAX5TC5Ba0KaGft+uAi+Q0rngcob/l8dVcF6
pRqN0QKhwZAKKlb57hwHLdzl6Rc9YmVjWBemVo+Pi+ZKpeXSnkxFEc/50NMMGOp4
TIjBaoJcrQ3KP5T7djwPc0aZ51z7XtUZ8Q/G0gEGAywnG6zUTJlqS8ctybBcol0L
Dl++Ps52I2pupZ1RiIRsgPF0zrGTsGrnxdtFVxOVRqNTZ26fEOSqRRTXxC4PNN4P
DR2OSTDc+G1F/OPGJutgPnt7dpgw0vAkGD0b4FxtMXTXoS3cgB5zug4ySi9+1jBv
AvNkWt0i3OoYPPLarDjlesRTHs5P/iOWjt6nFBeLpQKBgQDnHZ/Dl7dvPbQjGVtT
cnGf044B4y5UaoL4E/ZdiTr7ZP1P9N4pGAQQige23SWt7dBmt58H7pSM19dTql+4
yvgGxKlP60COJQjVzwSYcLmGGkIMnwtZ6RatMkM8Cl9COlkr4c7RR0hkIggvJWvz
Yq5lrHlEoExMx8M+MXY1DHCoVwKBgQDBu7Utm4MFGrw9n4bZIk1T+35vVl6/cefq
IsU1gXljcJhFW0CD9NakSt+sz7hhRe5wtAaws5oKdE1DzUZcVv17pbuxjxR7ICWo
XHG2bQVnYKenHFL0RirnsA/kR+nI6LsM1R7R97TBPALmj+yr6kw54Ky5aCJeOBOk
OjJ3C2MgUwKBgQDEcJGTFil8C95I1wyg6O1bA934DLkcV0vqwEzvQ+02MKh+hYsv
MpKB3FCiRWX5Z+Fy7S/m9gqdi/ghzPZ/g0U9u3qNy0+bgi74THWDfIy0Ry1MvQJQ
8aWsoMQ1DDvbduzEN7Iqf4QwWBzMteoDfSTulqKcigNQX5q8Ch6HCIPZEQKBgASu
tMJVb+U/sC0NHgVBfvz4pyWpwMB/0Esoa/vPFVAB+Kw0eGq4EDgIVz+mBZ7UQd8X
etHqhV6bUQLCg2DX+WhzqQWxn50aOc7H7TeriuXkwCiZ1qdwyriu2LN7yXrBpUO6
IvSQOB4zhR5tfBrrnswHUiVpDuuYD2F4xp959vthAoGAeJxCTg3NoEUcK8eCMBp0
ukJ1SZD11UbWrL+Js6YaAr+Mx5nrWozMfcyaerSrwGYcCmD3Ga3bhv28TyGCujCs
T35aWqOyi9S51M8AJ6VoiLgYSufuI7DnlUHjKpoPezhSM+RWW1QFdLR9InCBsfQc
tiy0Hf8IjaKqtPotx6zTR2E=
-----END PRIVATE KEY-----`
)

func TestJWK_Validate_UseKeyOps(t *testing.T) {
	enc := []KeyOp{KeyOpEncrypt, KeyOpDecrypt, KeyOpWrapKey, KeyOpUnwrapKey, KeyOpDeriveKey, KeyOpDeriveBits}
	testCases := map[string]struct {
		use      Use
		keyOps   []KeyOp
		validate JWKValidateOptions
		err      bool
	}{
		"None":                    {},
		"UseSig":                  {use: UseSig},
		"UseUnregistered":         {use: "custom"},
		"KeyOpsUnregistered":      {keyOps: []KeyOp{"custom"}},
		"KeyOpsEmptyValue":        {keyOps: []KeyOp{""}},
		"SigConsistent":           {use: UseSig, keyOps: []KeyOp{KeyOpSign, KeyOpVerify}},
		"EncConsistent":           {use: UseEnc, keyOps: enc},
		"SigWithUnregisteredOp":   {use: UseSig, keyOps: []KeyOp{KeyOpVerify, "custom"}},
		"UnregisteredUseAnyOp":    {use: "custom", keyOps: []KeyOp{KeyOpEncrypt, KeyOpSign}},
		"Duplicate":               {keyOps: []KeyOp{KeyOpSign, KeyOpVerify, KeyOpSign}, err: true},
		"DuplicateUnregistered":   {keyOps: []KeyOp{"custom", "custom"}, err: true},
		"DuplicateSkipKeyOps":     {keyOps: []KeyOp{KeyOpSign, KeyOpSign}, validate: JWKValidateOptions{SkipKeyOps: true}},
		"DuplicateSkipUse":        {keyOps: []KeyOp{KeyOpSign, KeyOpSign}, validate: JWKValidateOptions{SkipUse: true}, err: true},
		"SigConflict":             {use: UseSig, keyOps: []KeyOp{KeyOpVerify, KeyOpEncrypt}, err: true},
		"SigConflictDeriveBits":   {use: UseSig, keyOps: []KeyOp{KeyOpDeriveBits}, err: true},
		"EncConflict":             {use: UseEnc, keyOps: []KeyOp{KeyOpVerify}, err: true},
		"ConflictSkipUse":         {use: UseSig, keyOps: []KeyOp{KeyOpEncrypt}, validate: JWKValidateOptions{SkipUse: true}},
		"ConflictSkipKeyOps":      {use: UseSig, keyOps: []KeyOp{KeyOpEncrypt}, validate: JWKValidateOptions{SkipKeyOps: true}},
		"ConflictSkipAll":         {use: UseSig, keyOps: []KeyOp{KeyOpEncrypt}, validate: JWKValidateOptions{SkipAll: true}},
		"ConflictAndDuplicateEnc": {use: UseEnc, keyOps: []KeyOp{KeyOpEncrypt, KeyOpEncrypt}, err: true},
	}
	key := makeECDSAP256(t)
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			options := JWKOptions{
				Metadata: JWKMetadataOptions{KID: name, KEYOPS: tc.keyOps, USE: tc.use},
				Validate: tc.validate,
			}
			check := func(err error) {
				if tc.err {
					if !errors.Is(err, ErrJWKValidation) {
						t.Fatalf("Should get ErrJWKValidation. %v", err)
					}
					return
				}
				if err != nil {
					t.Fatalf("Should be valid. %s", err)
				}
			}

			// Building a JWK.
			jwk, err := NewJWKFromKey(key, options)
			check(err)

			// Reading a JWK.
			marshal := JWKMarshal{KTY: KtyEC, CRV: CrvP256, KID: name, KEYOPS: tc.keyOps, USE: tc.use}
			public := newJWK(t, &key.PublicKey, JWKOptions{}).MarshalPublic()
			marshal.X, marshal.Y = public.X, public.Y
			_, err = NewJWKFromMarshal(marshal, JWKMarshalOptions{}, tc.validate)
			check(err)

			if !tc.err {
				read, err := NewJWKFromMarshal(jwk.MarshalPrivate(), JWKMarshalOptions{}, tc.validate)
				if err != nil {
					t.Fatalf("Failed to read the JWK built. %s", err)
				}
				if read.MarshalPublic().USE != tc.use || !slices.Equal(read.MarshalPublic().KEYOPS, tc.keyOps) {
					t.Fatal("Reading the JWK should keep use and key_ops.")
				}
			}
		})
	}
}

func TestJWK_Copies(t *testing.T) {
	key := makeEdDSA(t)
	cert := selfSignedCertificate(t, key)
	keyOps := []KeyOp{KeyOpSign, KeyOpVerify}
	x5c := []*x509.Certificate{cert}
	options := JWKOptions{
		Metadata: JWKMetadataOptions{KID: "copies", KEYOPS: keyOps},
		X509:     JWKX509Options{X5C: x5c},
	}
	jwk, err := NewJWKFromKey(key, options)
	if err != nil {
		t.Fatalf("Failed to build a JWK. %s", err)
	}

	// Changing the options after building the JWK does not change it.
	keyOps[0] = KeyOpEncrypt
	x5c[0] = nil
	if jwk.MarshalPublic().KEYOPS[0] != KeyOpSign || jwk.X509().X5C[0] != cert {
		t.Fatal("Changing the options given should not change the JWK.")
	}
	err = jwk.Validate()
	if err != nil {
		t.Fatalf("The JWK should still be valid after its options change. %s", err)
	}

	// Changing what MarshalPublic, MarshalPrivate, and X509 return does not change the JWK.
	for _, m := range []JWKMarshal{jwk.MarshalPublic(), jwk.MarshalPrivate()} {
		m.KEYOPS[1] = KeyOpDecrypt
		m.X5C[0] = "changed"
	}
	x := jwk.X509()
	x.X5C[0] = nil
	for _, m := range []JWKMarshal{jwk.MarshalPublic(), jwk.MarshalPrivate()} {
		if m.KEYOPS[1] != KeyOpVerify || m.X5C[0] == "changed" || jwk.X509().X5C[0] != cert {
			t.Fatal("Changing what MarshalPublic, MarshalPrivate, or X509 returns should not change the JWK.")
		}
	}
	err = jwk.Validate()
	if err != nil {
		t.Fatalf("The JWK should still be valid. %s", err)
	}

	rsaJWK := newJWK(t, makeRSA(t), JWKOptions{})
	rsaJWK.MarshalPrivate().OTH[0].R = "changed"
	if rsaJWK.MarshalPrivate().OTH[0].R == "changed" {
		t.Fatal(`Changing the "oth" MarshalPrivate returns should not change the JWK.`)
	}
}

// TestSkippedKeyReasons checks that every skipped key's error wraps one of the sentinels SkippedKeyError documents, so
// a caller can sort skips by reason.
func TestSkippedKeyReasons(t *testing.T) {
	good := newJWK(t, makeECDSAP256(t), JWKOptions{Metadata: JWKMetadataOptions{KID: "good"}}).MarshalPublic()
	octJWK := newJWK(t, []byte("secret"), JWKOptions{}).MarshalPrivate()
	bad := map[string]func(m *JWKMarshal){
		"AlgMismatch":  func(m *JWKMarshal) { m.ALG = AlgRS256 },
		"BadBase64X":   func(m *JWKMarshal) { m.X = invalidB64URL },
		"BadX5C":       func(m *JWKMarshal) { m.X5C = []string{"!"} },
		"BadX5CDER":    func(m *JWKMarshal) { m.X5C = []string{"AAAA"} },
		"DuplicateOps": func(m *JWKMarshal) { m.KEYOPS = []KeyOp{KeyOpSign, KeyOpSign} },
		"EmptyKty":     func(m *JWKMarshal) { m.KTY = "" },
		"MissingY":     func(m *JWKMarshal) { m.Y = "" },
		"OctPublic":    func(m *JWKMarshal) { *m = octJWK },
		"OffCurve":     func(m *JWKMarshal) { m.Y = m.X },
		"UnknownCurve": func(m *JWKMarshal) { m.CRV = CrvSECP256K1 },
		"UnknownKty":   func(m *JWKMarshal) { m.KTY = "custom" },
		"UseConflict":  func(m *JWKMarshal) { m.USE, m.KEYOPS = UseEnc, []KeyOp{KeyOpSign} },
		"X5UNotHTTPS":  func(m *JWKMarshal) { m.X5U = "http://example.com/cert" },
		"X5UNotURL":    func(m *JWKMarshal) { m.X5U = "not a URL" },
	}
	sentinels := []error{ErrUnsupportedKey, ErrKeyUnmarshalParameter, ErrInvalidKey, ErrJWKValidation, ErrOptions}
	jwks := JWKSMarshal{Keys: []JWKMarshal{good}}
	var names []string
	for name, mutate := range bad {
		m := good
		m.KID = name
		mutate(&m)
		if name == "OctPublic" {
			m.KID = name
		}
		jwks.Keys = append(jwks.Keys, m)
		names = append(names, name)
	}
	keys, err := jwks.JWKSlice(JWKMarshalOptions{}, JWKValidateOptions{})
	if len(keys) != 1 || keys[0].MarshalPublic().KID != "good" {
		for _, k := range keys {
			t.Logf("Loaded %q.", k.MarshalPublic().KID)
		}
		t.Fatalf("Only the good key should load, got %d keys.", len(keys))
	}
	skipped, ok := errors.AsType[*SkippedKeysError](err)
	if !ok {
		t.Fatalf("Should get a *SkippedKeysError. %v", err)
	}
	reported := make(map[string]bool)
	for _, k := range skipped.Keys {
		reported[k.KID] = true
		found := false
		for _, sentinel := range sentinels {
			if errors.Is(k.Err, sentinel) {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("Key %q was skipped with an error that wraps no sentinel: %v", k.KID, k.Err)
		}
		if !errors.Is(k, ErrSkippedKey) || k.Index < 1 || k.Index >= len(jwks.Keys) || jwks.Keys[k.Index].KID != k.KID {
			t.Errorf("Key %q has the wrong index or does not wrap ErrSkippedKey.", k.KID)
		}
	}
	for _, name := range names {
		if !reported[name] {
			t.Errorf("Key %q should have been skipped.", name)
		}
	}
}

// TestJWK_Validate_Tampered changes one member of a valid JWK at a time, as a JWK built by hand inside this package
// could, and checks that Validate notices.
func TestJWK_Validate_Tampered(t *testing.T) {
	cert := selfSignedCertificate(t, makeECDSAP256(t))
	jwks := map[string]JWK{
		"EC":     newJWK(t, makeECDSAP256(t), JWKOptions{}),
		"ECX5C":  newJWK(t, makeECDSAP256(t), JWKOptions{X509: JWKX509Options{X5C: []*x509.Certificate{cert}}}),
		"Ed":     newJWK(t, makeEdDSA(t), JWKOptions{}),
		"Oct":    newSetTestJWK(t, []byte("secret"), "oct"),
		"RSA":    newJWK(t, makeRSA(t), JWKOptions{}),
		"X25519": newJWK(t, makeECDHX25519Private(t), JWKOptions{}),
	}
	other := base64.RawURLEncoding.EncodeToString([]byte{1, 2, 3})
	testCases := map[string]struct {
		jwk    string
		tamper func(m *JWKMarshal)
	}{
		"ECCrv":      {jwk: "EC", tamper: func(m *JWKMarshal) { m.CRV = CrvP384 }},
		"ECD":        {jwk: "EC", tamper: func(m *JWKMarshal) { m.D = other }},
		"ECX":        {jwk: "EC", tamper: func(m *JWKMarshal) { m.X = other }},
		"ECY":        {jwk: "EC", tamper: func(m *JWKMarshal) { m.Y = other }},
		"EdD":        {jwk: "Ed", tamper: func(m *JWKMarshal) { m.D = other }},
		"EdX":        {jwk: "Ed", tamper: func(m *JWKMarshal) { m.X = other }},
		"Kty":        {jwk: "EC", tamper: func(m *JWKMarshal) { m.KTY = KtyRSA }},
		"KtyUnknown": {jwk: "EC", tamper: func(m *JWKMarshal) { m.KTY = "custom" }},
		"OctK":       {jwk: "Oct", tamper: func(m *JWKMarshal) { m.K = other }},
		"RSAD":       {jwk: "RSA", tamper: func(m *JWKMarshal) { m.D = other }},
		"RSADP":      {jwk: "RSA", tamper: func(m *JWKMarshal) { m.DP = other }},
		"RSADQ":      {jwk: "RSA", tamper: func(m *JWKMarshal) { m.DQ = other }},
		"RSAE":       {jwk: "RSA", tamper: func(m *JWKMarshal) { m.E = other }},
		"RSAN":       {jwk: "RSA", tamper: func(m *JWKMarshal) { m.N = other }},
		"RSAOthD":    {jwk: "RSA", tamper: func(m *JWKMarshal) { m.OTH[0].D = other }},
		"RSAOthLen":  {jwk: "RSA", tamper: func(m *JWKMarshal) { m.OTH = m.OTH[:1] }},
		"RSAOthR":    {jwk: "RSA", tamper: func(m *JWKMarshal) { m.OTH[1].R = other }},
		"RSAOthT":    {jwk: "RSA", tamper: func(m *JWKMarshal) { m.OTH[2].T = other }},
		"RSAP":       {jwk: "RSA", tamper: func(m *JWKMarshal) { m.P = other }},
		"RSAQ":       {jwk: "RSA", tamper: func(m *JWKMarshal) { m.Q = other }},
		"RSAQI":      {jwk: "RSA", tamper: func(m *JWKMarshal) { m.QI = other }},
		"X25519D":    {jwk: "X25519", tamper: func(m *JWKMarshal) { m.D = other }},
		"X25519X":    {jwk: "X25519", tamper: func(m *JWKMarshal) { m.X = other }},
		"X5T":        {jwk: "ECX5C", tamper: func(m *JWKMarshal) { m.X5T = other }},
		"X5TS256":    {jwk: "ECX5C", tamper: func(m *JWKMarshal) { m.X5TS256 = other }},
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			j := jwks[tc.jwk]
			if err := j.Validate(); err != nil {
				t.Fatalf("The JWK should be valid before it is changed. %s", err)
			}
			m := j.MarshalPrivate()
			tc.tamper(&m)
			j = newJWKMembers(j.key, m, j.options)
			err := j.Validate()
			if !errors.Is(err, ErrJWKValidation) {
				t.Fatalf("Should get ErrJWKValidation. %v", err)
			}
			j.options.Validate.SkipAll = true
			if err = j.Validate(); err != nil {
				t.Fatalf("SkipAll should skip validation. %s", err)
			}
		})
	}
}

func TestJWK_Validate_X509Time(t *testing.T) {
	key := makeECDSAP256(t)
	certificate := func(notBefore, notAfter time.Time) *x509.Certificate {
		template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: notBefore, NotAfter: notAfter}
		der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
		if err != nil {
			t.Fatalf("Failed to create certificate. %s", err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatalf("Failed to parse certificate. %s", err)
		}
		return cert
	}
	now := time.Now()
	testCases := map[string]struct {
		cert *x509.Certificate
		err  bool
	}{
		"Valid":       {cert: certificate(now.Add(-time.Hour), now.Add(time.Hour))},
		"Expired":     {cert: certificate(now.Add(-2*time.Hour), now.Add(-time.Hour)), err: true},
		"NotYetValid": {cert: certificate(now.Add(time.Hour), now.Add(2*time.Hour)), err: true},
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			options := JWKOptions{X509: JWKX509Options{X5C: []*x509.Certificate{tc.cert}}}
			_, err := NewJWKFromKey(key, options)
			if err != nil {
				t.Fatalf("The time should not be checked by default. %s", err)
			}
			options.Validate.CheckX509ValidTime = true
			_, err = NewJWKFromKey(key, options)
			if tc.err != errors.Is(err, ErrJWKValidation) || (!tc.err && err != nil) {
				t.Fatalf("Expected an error: %t. %v", tc.err, err)
			}
			_, err = NewJWKFromX5C(options)
			if tc.err != errors.Is(err, ErrJWKValidation) || (!tc.err && err != nil) {
				t.Fatalf("Expected an error from NewJWKFromX5C: %t. %v", tc.err, err)
			}
		})
	}
}

func TestNewJWKFromX5CInvalid(t *testing.T) {
	_, err := NewJWKFromX5C(JWKOptions{})
	if !errors.Is(err, ErrOptions) {
		t.Fatalf("Should get ErrOptions without certificates. %v", err)
	}
	_, err = NewJWKFromX5C(JWKOptions{X509: JWKX509Options{X5C: []*x509.Certificate{{PublicKey: "not a key"}}}})
	if !errors.Is(err, ErrUnsupportedKey) {
		t.Fatalf("Should get ErrUnsupportedKey for an unsupported certificate key. %v", err)
	}
	_, err = NewJWKFromX5C(JWKOptions{
		Metadata: JWKMetadataOptions{KEYOPS: []KeyOp{KeyOpSign, KeyOpSign}},
		X509:     JWKX509Options{X5C: []*x509.Certificate{selfSignedCertificate(t, makeEdDSA(t))}},
	})
	if !errors.Is(err, ErrJWKValidation) {
		t.Fatalf("Should get ErrJWKValidation for invalid metadata. %v", err)
	}
}

var privateMembers = []string{"d", "p", "q", "dp", "dq", "qi", "oth", "k", "priv"}

func TestJWK_MarshalPublicPrivate(t *testing.T) {
	testCases := map[string]struct {
		key     any
		private []string
	}{
		"EC":            {key: makeECDSAP256(t), private: []string{"d"}},
		"ECPublic":      {key: makeECDSAP256(t).Public()},
		"ECDH":          {key: makeECDHX25519Private(t), private: []string{"d"}},
		"Ed25519":       {key: makeEdDSA(t), private: []string{"d"}},
		"Ed25519Public": {key: makeEdDSA(t).Public()},
		"Oct":           {key: []byte("secret"), private: []string{"k"}},
		"RSA":           {key: makeRSA(t), private: []string{"d", "p", "q", "dp", "dq", "qi", "oth"}},
		"RSAPublic":     {key: makeRSA(t).Public()},
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			built := newJWK(t, tc.key, JWKOptions{Metadata: JWKMetadataOptions{KID: name}})
			read := newJWKFromMarshal(t, built.MarshalPrivate(), JWKMarshalOptions{Private: true})
			for from, jwk := range map[string]JWK{"built": built, "read": read} {
				for private, marshal := range map[bool]JWKMarshal{false: jwk.MarshalPublic(), true: jwk.MarshalPrivate()} {
					members := marshalMembers(t, marshal)
					if members["kid"] != name || members["kty"] == nil {
						t.Fatalf("The JWK %s should keep its kid and kty. %v", from, members)
					}
					for _, member := range privateMembers {
						_, got := members[member]
						want := private && slices.Contains(tc.private, member)
						if got != want {
							t.Fatalf("The JWK %s should have %q: %t, with private %t.", from, member, want, private)
						}
					}
				}
			}
		})
	}
}

func TestJWK_MarshalJSON(t *testing.T) {
	for name, key := range map[string]any{
		"EC":      makeECDSAP256(t),
		"ECDH":    makeECDHX25519Private(t),
		"Ed25519": makeEdDSA(t),
		"RSA":     makeRSA(t),
	} {
		t.Run(name, func(t *testing.T) {
			jwk := newJWK(t, key, JWKOptions{Metadata: JWKMetadataOptions{KID: name}})
			raw, err := json.Marshal(jwk)
			if err != nil {
				t.Fatalf("Failed to marshal the JWK. %s", err)
			}
			members := make(map[string]any)
			err = json.Unmarshal(raw, &members)
			if err != nil {
				t.Fatalf("Failed to unmarshal the JWK. %s", err)
			}
			for _, member := range privateMembers {
				if _, ok := members[member]; ok {
					t.Fatalf("The JSON should not have the private member %q.", member)
				}
			}
			read, err := NewJWKFromRawJSON(raw, JWKMarshalOptions{Private: true}, JWKValidateOptions{StrictPadding: true})
			if err != nil {
				t.Fatalf("Failed to read the JSON back. %s", err)
			}
			if !reflect.DeepEqual(read.MarshalPrivate(), jwk.MarshalPublic()) {
				t.Fatalf("The JSON should be the public key, got %s.", raw)
			}
			set, err := NewSet(jwk).JSONPublic()
			if err != nil {
				t.Fatalf("Failed to marshal the JWK Set. %s", err)
			}
			if string(set) != `{"keys":[`+string(raw)+`]}` {
				t.Fatalf("The JWK should marshal the same alone and in a set, got %s and %s.", raw, set)
			}
		})
	}

	_, err := json.Marshal(newJWK(t, []byte("secret"), JWKOptions{}))
	if !errors.Is(err, ErrOptions) {
		t.Fatalf("A symmetric key has no public form, so marshaling one should fail with ErrOptions. %v", err)
	}
	_, err = json.Marshal(JWK{})
	if !errors.Is(err, ErrUnsupportedKey) {
		t.Fatalf("Marshaling a zero JWK should fail with ErrUnsupportedKey. %v", err)
	}
}

func TestJWK_FormatOmitsPrivate(t *testing.T) {
	for name, key := range map[string]any{"EC": makeECDSAP256(t), "RSA": makeRSA(t)} {
		jwk := newJWK(t, key, JWKOptions{})
		if strings.Contains(fmt.Sprintf("%+v", jwk), jwk.MarshalPrivate().D) {
			t.Fatalf(`%s: Formatting a JWK should not print its "d".`, name)
		}
	}
}

func marshalMembers(t *testing.T, marshal JWKMarshal) map[string]any {
	raw, err := json.Marshal(marshal)
	if err != nil {
		t.Fatalf("Failed to marshal. %s", err)
	}
	members := make(map[string]any)
	err = json.Unmarshal(raw, &members)
	if err != nil {
		t.Fatalf("Failed to unmarshal. %s", err)
	}
	return members
}

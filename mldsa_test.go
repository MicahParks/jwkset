//go:build go1.27 && !fips140v1.0

package jwkset

import (
	"context"
	"crypto"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"testing"
)

func TestMLDSA_RFC9964(t *testing.T) {
	// https://www.rfc-editor.org/rfc/rfc9964#appendix-A.1
	testCases := map[string]struct {
		params mldsa.Parameters
		alg    ALG
		kid    string
	}{
		"MLDSA44": {params: mldsa.MLDSA44(), alg: AlgMLDSA44, kid: "T4xl70S7MT6Zeq6r9V9fPJGVn76wfnXJ21-gyo0Gu6o"},
		"MLDSA65": {params: mldsa.MLDSA65(), alg: AlgMLDSA65, kid: "Suiu29qbfuaBaR4Ats-c6XQBePB_OpAxAwcTR_0KXVM"},
		"MLDSA87": {params: mldsa.MLDSA87(), alg: AlgMLDSA87, kid: "tRn1JNIkgMsABVQBlXeDHxAIcclh-2IX0UdDEzPt5XU"},
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			private, err := mldsa.NewPrivateKey(tc.params, make([]byte, mldsa.PrivateKeySize))
			if err != nil {
				t.Fatalf("Failed to create ML-DSA key. %s", err)
			}
			jwk, err := NewJWKFromKey(private, JWKOptions{
				Marshal:  JWKMarshalOptions{Private: true},
				Metadata: JWKMetadataOptions{KID: tc.kid},
			})
			if err != nil {
				t.Fatalf("Failed to create JWK. %s", err)
			}
			m := jwk.Marshal()
			if m.KTY != KtyAKP || m.ALG != tc.alg {
				t.Fatalf("Expected kty %q and alg %q, got %q and %q.", KtyAKP, tc.alg, m.KTY, m.ALG)
			}
			if m.PRIV != "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" {
				t.Fatalf("The private key should be the seed. Got %q.", m.PRIV)
			}
			thumbprint, err := jwk.Thumbprint(crypto.SHA256)
			if err != nil {
				t.Fatalf("Failed to compute thumbprint. %s", err)
			}
			if thumbprint != tc.kid {
				t.Fatalf("Expected thumbprint %q, got %q.", tc.kid, thumbprint)
			}

			raw, err := json.Marshal(m)
			if err != nil {
				t.Fatalf("Failed to marshal JWK. %s", err)
			}
			parsed, err := NewJWKFromRawJSON(raw, JWKMarshalOptions{Private: true}, JWKValidateOptions{})
			if err != nil {
				t.Fatalf("Failed to read private JWK. %s", err)
			}
			parsedPrivate, ok := parsed.Key().(*mldsa.PrivateKey)
			if !ok || !parsedPrivate.Equal(private) {
				t.Fatalf("The read private key does not match. Got %T.", parsed.Key())
			}
			parsed, err = NewJWKFromRawJSON(raw, JWKMarshalOptions{}, JWKValidateOptions{})
			if err != nil {
				t.Fatalf("Failed to read public JWK. %s", err)
			}
			parsedPublic, ok := parsed.Key().(*mldsa.PublicKey)
			if !ok || !parsedPublic.Equal(private.PublicKey()) {
				t.Fatalf("The read public key does not match. Got %T.", parsed.Key())
			}
			if parsed.Marshal().PRIV != "" {
				t.Fatalf("A public JWK should not have a private key.")
			}

			public, err := NewJWKFromKey(private.PublicKey(), JWKOptions{Marshal: JWKMarshalOptions{Private: true}})
			if err != nil {
				t.Fatalf("Failed to create JWK from public key. %s", err)
			}
			if public.Marshal().PUB != m.PUB || public.Marshal().PRIV != "" {
				t.Fatalf("The public JWK does not match the private JWK's public key.")
			}
		})
	}
}

func TestMLDSA_NewJWKFromKey(t *testing.T) {
	private := makeMLDSA44(t)
	testCases := map[string]struct {
		key     any
		alg     ALG
		wantErr error
	}{
		"DefaultALG":   {key: private},
		"MatchingALG":  {key: private, alg: AlgMLDSA44},
		"OtherMLDSA":   {key: private, alg: AlgMLDSA65, wantErr: ErrOptions},
		"EdDSA":        {key: private.PublicKey(), alg: AlgEdDSA, wantErr: ErrOptions},
		"NilPublic":    {key: (*mldsa.PublicKey)(nil), wantErr: ErrInvalidKey},
		"NilPrivate":   {key: (*mldsa.PrivateKey)(nil), wantErr: ErrInvalidKey},
		"ZeroPublic":   {key: &mldsa.PublicKey{}, wantErr: ErrInvalidKey},
		"ZeroPrivate":  {key: &mldsa.PrivateKey{}, wantErr: ErrInvalidKey},
		"ZeroValueALG": {key: &mldsa.PublicKey{}, alg: AlgMLDSA44, wantErr: ErrInvalidKey},
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			jwk, err := NewJWKFromKey(tc.key, JWKOptions{Metadata: JWKMetadataOptions{ALG: tc.alg}})
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("Expected error %v, got %v.", tc.wantErr, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("Failed to create JWK. %s", err)
			}
			if jwk.Marshal().ALG != AlgMLDSA44 {
				t.Fatalf("Expected ALG %q, got %q.", AlgMLDSA44, jwk.Marshal().ALG)
			}
		})
	}
}

func TestMLDSA_Unmarshal(t *testing.T) {
	private := makeMLDSA44(t)
	other := makeMLDSA44(t)
	valid, err := keyMarshal(private, JWKOptions{Marshal: JWKMarshalOptions{Private: true}})
	if err != nil {
		t.Fatalf("Failed to marshal key. %s", err)
	}

	testCases := map[string]struct {
		edit    func(m *JWKMarshal)
		wantErr error
	}{
		"Valid":           {edit: func(m *JWKMarshal) {}},
		"Padded":          {edit: func(m *JWKMarshal) { m.PRIV += "=" }},
		"MissingALG":      {edit: func(m *JWKMarshal) { m.ALG = "" }, wantErr: ErrKeyUnmarshalParameter},
		"MissingPUB":      {edit: func(m *JWKMarshal) { m.PUB = "" }, wantErr: ErrKeyUnmarshalParameter},
		"UnsupportedALG":  {edit: func(m *JWKMarshal) { m.ALG = AlgES256 }, wantErr: ErrUnsupportedKey},
		"WrongALG":        {edit: func(m *JWKMarshal) { m.ALG = AlgMLDSA65 }, wantErr: ErrKeyUnmarshalParameter},
		"ShortPUB":        {edit: func(m *JWKMarshal) { m.PUB = m.PUB[:len(m.PUB)-4] }, wantErr: ErrKeyUnmarshalParameter},
		"ShortSeed":       {edit: func(m *JWKMarshal) { m.PRIV = base64.RawURLEncoding.EncodeToString(make([]byte, 31)) }, wantErr: ErrKeyUnmarshalParameter},
		"ExpandedPrivate": {edit: func(m *JWKMarshal) { m.PRIV = base64.RawURLEncoding.EncodeToString(make([]byte, 2560)) }, wantErr: ErrKeyUnmarshalParameter},
		"MismatchedPRIV": {
			edit:    func(m *JWKMarshal) { m.PRIV = base64.RawURLEncoding.EncodeToString(other.Bytes()) },
			wantErr: ErrKeyUnmarshalParameter,
		},
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			m := valid
			tc.edit(&m)
			jwk, err := NewJWKFromMarshal(m, JWKMarshalOptions{Private: true}, JWKValidateOptions{})
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("Expected error %v, got %v.", tc.wantErr, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("Failed to read JWK. %s", err)
			}
			if !private.Equal(jwk.Key().(crypto.PrivateKey)) {
				t.Fatalf("The read key does not match.")
			}
		})
	}
}

func TestMLDSA_Validate(t *testing.T) {
	private := makeMLDSA44(t)
	other := makeMLDSA44(t)
	otherMarshal, err := keyMarshal(other, JWKOptions{Marshal: JWKMarshalOptions{Private: true}})
	if err != nil {
		t.Fatalf("Failed to marshal key. %s", err)
	}

	testCases := map[string]struct {
		edit func(j *JWK)
	}{
		"ALG":  {edit: func(j *JWK) { j.marshal.ALG = AlgMLDSA65; j.options.Metadata.ALG = AlgMLDSA65 }},
		"PUB":  {edit: func(j *JWK) { j.marshal.PUB = otherMarshal.PUB }},
		"PRIV": {edit: func(j *JWK) { j.marshal.PRIV = otherMarshal.PRIV }},
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			jwk, err := NewJWKFromKey(private, JWKOptions{Marshal: JWKMarshalOptions{Private: true}})
			if err != nil {
				t.Fatalf("Failed to create JWK. %s", err)
			}
			tc.edit(&jwk)
			if !errors.Is(jwk.Validate(), ErrJWKValidation) {
				t.Fatalf("Expected ErrJWKValidation.")
			}
		})
	}
}

func TestMLDSA_X509(t *testing.T) {
	private := makeMLDSA44(t)
	certificate := selfSignedCertificate(t, private)

	pkcs8, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatalf("Failed to marshal PKCS #8 key. %s", err)
	}
	key, err := LoadX509KeyInfer(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})
	if err != nil {
		t.Fatalf("Failed to load PKCS #8 key. %s", err)
	}
	if !private.Equal(key.(crypto.PrivateKey)) {
		t.Fatalf("The PKCS #8 key does not match.")
	}
	pkix, err := x509.MarshalPKIXPublicKey(private.PublicKey())
	if err != nil {
		t.Fatalf("Failed to marshal PKIX key. %s", err)
	}
	key, err = LoadX509KeyInfer(&pem.Block{Type: "PUBLIC KEY", Bytes: pkix})
	if err != nil {
		t.Fatalf("Failed to load PKIX key. %s", err)
	}
	if !private.PublicKey().Equal(key.(crypto.PublicKey)) {
		t.Fatalf("The PKIX key does not match.")
	}

	testCases := map[string]struct {
		key     any
		alg     ALG
		wantErr error
	}{
		"X5C":         {},
		"X5CALG":      {alg: AlgMLDSA44},
		"X5COtherALG": {alg: AlgMLDSA65, wantErr: ErrX509Mismatch},
		"Key":         {key: private},
		"KeyMismatch": {key: makeMLDSA44(t), wantErr: ErrX509Mismatch},
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			options := JWKOptions{
				Marshal:  JWKMarshalOptions{Private: true},
				Metadata: JWKMetadataOptions{ALG: tc.alg},
				X509:     JWKX509Options{X5C: []*x509.Certificate{certificate}},
			}
			var jwk JWK
			var err error
			if tc.key == nil {
				jwk, err = NewJWKFromX5C(options)
			} else {
				jwk, err = NewJWKFromKey(tc.key, options)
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
			if jwk.Marshal().ALG != AlgMLDSA44 {
				t.Fatalf("Expected ALG %q, got %q.", AlgMLDSA44, jwk.Marshal().ALG)
			}
			_, err = NewJWKFromMarshal(jwk.Marshal(), JWKMarshalOptions{Private: true}, JWKValidateOptions{})
			if err != nil {
				t.Fatalf("Failed to read JWK with its certificate. %s", err)
			}
		})
	}
}

func TestMLDSA_Storage(t *testing.T) {
	private := makeMLDSA44(t)
	jwk, err := NewJWKFromKey(private, JWKOptions{Metadata: JWKMetadataOptions{KID: "mldsa"}})
	if err != nil {
		t.Fatalf("Failed to create JWK. %s", err)
	}
	store := NewMemoryStorage()
	err = store.KeyWrite(context.Background(), jwk)
	if err != nil {
		t.Fatalf("Failed to write JWK. %s", err)
	}
	raw, err := store.JSONPublic(context.Background())
	if err != nil {
		t.Fatalf("Failed to marshal JWK Set. %s", err)
	}
	var set JWKSMarshal
	err = json.Unmarshal(raw, &set)
	if err != nil {
		t.Fatalf("Failed to unmarshal JWK Set. %s", err)
	}
	keys, err := set.JWKSlice()
	if err != nil {
		t.Fatalf("Failed to read JWK Set. %s", err)
	}
	if len(keys) != 1 || !private.PublicKey().Equal(keys[0].Key().(crypto.PublicKey)) {
		t.Fatalf("The JWK Set does not hold the ML-DSA public key.")
	}
}

func makeMLDSA44(t *testing.T) *mldsa.PrivateKey {
	private, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatalf("Failed to generate ML-DSA key. %s", err)
	}
	return private
}

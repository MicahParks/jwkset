package jwkset

import (
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"testing"
)

// ianaAlgs is every "Algorithm Name" in the IANA "JSON Web Signature and Encryption Algorithms" registry, checked
// 2026-12-17 against https://www.iana.org/assignments/jose/web-signature-encryption-algorithms.csv.
var ianaAlgs = []Alg{
	"HS256", "HS384", "HS512", "RS256", "RS384", "RS512", "ES256", "ES384", "ES512", "PS256", "PS384", "PS512", "none",
	"RSA1_5", "RSA-OAEP", "RSA-OAEP-256", "A128KW", "A192KW", "A256KW", "dir", "ECDH-ES", "ECDH-ES+A128KW",
	"ECDH-ES+A192KW", "ECDH-ES+A256KW", "A128GCMKW", "A192GCMKW", "A256GCMKW", "PBES2-HS256+A128KW",
	"PBES2-HS384+A192KW", "PBES2-HS512+A256KW", "A128CBC-HS256", "A192CBC-HS384", "A256CBC-HS512", "A128GCM",
	"A192GCM", "A256GCM", "EdDSA", "RS1", "RSA-OAEP-384", "RSA-OAEP-512", "A128CBC", "A192CBC", "A256CBC", "A128CTR",
	"A192CTR", "A256CTR", "HS1", "ES256K", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "Ed25519", "Ed448", "HPKE-0",
	"HPKE-1", "HPKE-2", "HPKE-3", "HPKE-4", "HPKE-5", "HPKE-6", "HPKE-7", "HPKE-0-KE", "HPKE-1-KE", "HPKE-2-KE",
	"HPKE-3-KE", "HPKE-5-KE", "HPKE-7-KE",
}

func TestAlgRegistry(t *testing.T) {
	for _, alg := range ianaAlgs {
		if !alg.IANARegistered() {
			t.Errorf("%q should be registered.", alg)
		}
	}
	if len(algShapes) != len(ianaAlgs) {
		t.Errorf("The alg table has %d algs, but the IANA registry has %d.", len(algShapes), len(ianaAlgs))
	}
	for alg, shapes := range algShapes {
		if alg != AlgNone && len(shapes) == 0 {
			t.Errorf("%q fits no key.", alg)
		}
	}
	for _, alg := range []Alg{"", "invalid", "hs256", "ES256 "} {
		if alg.IANARegistered() {
			t.Errorf("%q should not be registered.", alg)
		}
	}
}

func TestAlgIANADeprecated(t *testing.T) {
	testCases := map[string]struct {
		alg  Alg
		want bool
	}{
		"Empty":        {alg: "", want: false},
		"EdDSA":        {alg: AlgEdDSA, want: true},
		"Ed25519":      {alg: AlgEd25519, want: false},
		"None":         {alg: AlgNone, want: true},
		"RS256":        {alg: AlgRS256, want: false},
		"RSA1_5":       {alg: AlgRSA1_5, want: true},
		"RSAOAEP":      {alg: AlgRSAOAEP, want: false},
		"Unregistered": {alg: "custom", want: false},
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			if got := tc.alg.IANADeprecated(); got != tc.want {
				t.Fatalf("IANADeprecated() = %t, want %t.", got, tc.want)
			}
			if tc.want && !tc.alg.IANARegistered() {
				t.Fatal("A deprecated alg should be registered.")
			}
		})
	}
}

func TestAlgIANAProhibited(t *testing.T) {
	prohibited := map[Alg]bool{AlgRS1: true, AlgA128CBC: true, AlgA192CBC: true, AlgA256CBC: true, AlgA128CTR: true, AlgA192CTR: true, AlgA256CTR: true, AlgHS1: true}
	for _, alg := range ianaAlgs {
		if got := alg.IANAProhibited(); got != prohibited[alg] {
			t.Errorf("%q IANAProhibited() = %t, want %t.", alg, got, prohibited[alg])
		}
	}
	if Alg("").IANAProhibited() {
		t.Error(`"" should not be prohibited.`)
	}
}

type algTestKeys struct {
	ecdhP256 *ecdh.PrivateKey
	ed25519  crypto.PrivateKey
	oct      []byte
	p256     *ecdsa.PrivateKey
	p384     *ecdsa.PrivateKey
	p521     *ecdsa.PrivateKey
	rsa      crypto.PrivateKey
	x25519   *ecdh.PrivateKey
}

func makeAlgTestKeys(t *testing.T) algTestKeys {
	ecdhP256, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("Failed to generate ECDH key. %s", err)
	}
	return algTestKeys{
		ecdhP256: ecdhP256,
		ed25519:  makeEdDSA(t),
		oct:      []byte("a symmetric key of no particular length"),
		p256:     makeECDSAP256(t),
		p384:     makeECDSAP384(t),
		p521:     makeECDSAP521(t),
		rsa:      makeRSA(t),
		x25519:   makeECDHX25519Private(t),
	}
}

func TestAlgFits(t *testing.T) {
	keys := makeAlgTestKeys(t)
	testCases := map[string]struct {
		key  any
		alg  Alg
		fits bool
	}{
		"ECDHP256ECDHES":       {key: keys.ecdhP256, alg: AlgECDHES, fits: true},
		"ECDHP256ES256":        {key: keys.ecdhP256, alg: AlgES256, fits: true},
		"ECDHP256HPKE7KE":      {key: keys.ecdhP256, alg: AlgHPKE7KE, fits: true},
		"Ed25519Default":       {key: keys.ed25519, alg: "", fits: true},
		"Ed25519ECDHES":        {key: keys.ed25519, alg: AlgECDHES},
		"Ed25519Ed25519":       {key: keys.ed25519, alg: AlgEd25519, fits: true},
		"Ed25519Ed448":         {key: keys.ed25519, alg: AlgEd448},
		"Ed25519EdDSA":         {key: keys.ed25519, alg: AlgEdDSA, fits: true},
		"Ed25519ES256":         {key: keys.ed25519, alg: AlgES256},
		"Ed25519Unregistered":  {key: keys.ed25519, alg: "custom", fits: true},
		"OctA128KW":            {key: keys.oct, alg: AlgA128KW, fits: true},
		"OctA256CBCHS512":      {key: keys.oct, alg: AlgA256CBCHS512, fits: true},
		"OctA256GCM":           {key: keys.oct, alg: AlgA256GCM, fits: true},
		"OctA256GCMKW":         {key: keys.oct, alg: AlgA256GCMKW, fits: true},
		"OctDir":               {key: keys.oct, alg: AlgDir, fits: true},
		"OctEdDSA":             {key: keys.oct, alg: AlgEdDSA},
		"OctES256":             {key: keys.oct, alg: AlgES256},
		"OctHS1":               {key: keys.oct, alg: AlgHS1, fits: true},
		"OctHS256":             {key: keys.oct, alg: AlgHS256, fits: true},
		"OctNone":              {key: keys.oct, alg: AlgNone},
		"OctPBES2":             {key: keys.oct, alg: AlgPBES2HS512A256KW, fits: true},
		"OctRS256":             {key: keys.oct, alg: AlgRS256},
		"P256ECDHES":           {key: keys.p256, alg: AlgECDHES, fits: true},
		"P256ECDHESA256KW":     {key: keys.p256, alg: AlgECDHESA256KW, fits: true},
		"P256ES256":            {key: keys.p256, alg: AlgES256, fits: true},
		"P256ES256K":           {key: keys.p256, alg: AlgES256K},
		"P256ES384":            {key: keys.p256, alg: AlgES384},
		"P256HPKE0":            {key: keys.p256, alg: AlgHPKE0, fits: true},
		"P256HPKE1":            {key: keys.p256, alg: AlgHPKE1},
		"P256RS256":            {key: keys.p256, alg: AlgRS256},
		"P256Unregistered":     {key: keys.p256, alg: "custom", fits: true},
		"P384ES256":            {key: keys.p384, alg: AlgES256},
		"P384ES384":            {key: keys.p384, alg: AlgES384, fits: true},
		"P384HPKE1KE":          {key: keys.p384, alg: AlgHPKE1KE, fits: true},
		"P521ES512":            {key: keys.p521, alg: AlgES512, fits: true},
		"P521ES384":            {key: keys.p521, alg: AlgES384},
		"P521HPKE2":            {key: keys.p521, alg: AlgHPKE2, fits: true},
		"RSAEdDSA":             {key: keys.rsa, alg: AlgEdDSA},
		"RSAES256":             {key: keys.rsa, alg: AlgES256},
		"RSAHS256":             {key: keys.rsa, alg: AlgHS256},
		"RSANone":              {key: keys.rsa, alg: AlgNone},
		"RSAPS512":             {key: keys.rsa, alg: AlgPS512, fits: true},
		"RSARS1":               {key: keys.rsa, alg: AlgRS1, fits: true},
		"RSARS256":             {key: keys.rsa, alg: AlgRS256, fits: true},
		"RSARSA15":             {key: keys.rsa, alg: AlgRSA1_5, fits: true},
		"RSARSAOAEP512":        {key: keys.rsa, alg: AlgRSAOAEP512, fits: true},
		"RSAUnregistered":      {key: keys.rsa, alg: "custom", fits: true},
		"X25519ECDHES":         {key: keys.x25519, alg: AlgECDHES, fits: true},
		"X25519ECDHESA128KW":   {key: keys.x25519, alg: AlgECDHESA128KW, fits: true},
		"X25519EdDSA":          {key: keys.x25519, alg: AlgEdDSA},
		"X25519HPKE3":          {key: keys.x25519, alg: AlgHPKE3, fits: true},
		"X25519HPKE4":          {key: keys.x25519, alg: AlgHPKE4, fits: true},
		"X25519HPKE5":          {key: keys.x25519, alg: AlgHPKE5},
		"X25519HPKE0":          {key: keys.x25519, alg: AlgHPKE0},
		"X25519Unregistered":   {key: keys.x25519, alg: "custom", fits: true},
		"ECDHP256Unregistered": {key: keys.ecdhP256, alg: "custom", fits: true},
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			options := JWKOptions{
				Marshal:  JWKMarshalOptions{Private: true},
				Metadata: JWKMetadataOptions{ALG: tc.alg, KID: name},
			}

			// Building the JWK checks the alg against the key.
			jwk, err := NewJWKFromKey(tc.key, options)
			if !tc.fits {
				if !errors.Is(err, ErrOptions) {
					t.Fatalf("Building a JWK should fail with ErrOptions. %v", err)
				}
				if errors.Is(err, ErrUnsupportedKey) {
					t.Fatal("Building a JWK with a mismatched alg should not be an unsupported key.")
				}
				skipAll := options
				skipAll.Validate.SkipAll = true
				built, err := NewJWKFromKey(tc.key, skipAll)
				if err != nil {
					t.Fatalf("SkipAll should skip the alg check when building a JWK. %s", err)
				}
				if built.Marshal().ALG != tc.alg {
					t.Fatalf("Expected alg %q, got %q.", tc.alg, built.Marshal().ALG)
				}
			} else if err != nil {
				t.Fatalf("Failed to build a JWK. %s", err)
			}

			// Reading the JWK checks the alg against the key too, so a JWK Set skips the key.
			if tc.fits {
				_, err = NewJWKFromMarshal(jwk.Marshal(), JWKMarshalOptions{Private: true}, JWKValidateOptions{})
				if err != nil {
					t.Fatalf("Failed to read a JWK. %s", err)
				}
				return
			}
			options.Metadata.ALG = ""
			jwk, err = NewJWKFromKey(tc.key, options)
			if err != nil {
				t.Fatalf("Failed to build a JWK without the alg. %s", err)
			}
			marshal := jwk.Marshal()
			marshal.ALG = tc.alg
			_, err = NewJWKFromMarshal(marshal, JWKMarshalOptions{Private: true}, JWKValidateOptions{})
			if !errors.Is(err, ErrUnsupportedKey) || !errors.Is(err, ErrKeyUnmarshalParameter) {
				t.Fatalf("Reading a JWK should fail with ErrUnsupportedKey and ErrKeyUnmarshalParameter. %v", err)
			}
			read, err := NewJWKFromMarshal(marshal, JWKMarshalOptions{Private: true}, JWKValidateOptions{SkipAll: true})
			if err != nil {
				t.Fatalf("SkipAll should skip the alg check when reading a JWK. %s", err)
			}
			if read.Marshal().ALG != tc.alg {
				t.Fatalf("Expected alg %q, got %q.", tc.alg, read.Marshal().ALG)
			}
			loaded, err := JWKSMarshal{Keys: []JWKMarshal{marshal}}.JWKSlice(JWKMarshalOptions{Private: true}, JWKValidateOptions{})
			if len(loaded) != 0 {
				t.Fatalf("JWKSlice should skip the key, got %d keys.", len(loaded))
			}
			skipped, ok := errors.AsType[*SkippedKeysError](err)
			if !ok || len(skipped.Keys) != 1 || skipped.Keys[0].KID != name || !errors.Is(skipped.Keys[0].Err, ErrUnsupportedKey) {
				t.Fatalf("JWKSlice should report the skipped key as unsupported. %v", err)
			}
		})
	}
}

func TestAlgFitsX5C(t *testing.T) {
	ed := makeEdDSA(t)
	edCert := selfSignedCertificate(t, ed)
	ec := makeECDSAP384(t)
	ecCert := selfSignedCertificate(t, ec)

	testCases := map[string]struct {
		cert *x509.Certificate
		alg  Alg
		want Alg
		err  bool
	}{
		"EC":             {cert: ecCert, alg: AlgES384, want: AlgES384},
		"ECNoAlg":        {cert: ecCert, want: ""},
		"ECWrongCurve":   {cert: ecCert, alg: AlgES256, err: true},
		"ECWrongKty":     {cert: ecCert, alg: AlgRS256, err: true},
		"Ed25519":        {cert: edCert, alg: AlgEd25519, want: AlgEd25519},
		"Ed25519Default": {cert: edCert, want: AlgEd25519},
		"Ed25519EdDSA":   {cert: edCert, alg: AlgEdDSA, want: AlgEdDSA},
		"Ed25519Wrong":   {cert: edCert, alg: AlgES256, err: true},
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			jwk, err := NewJWKFromX5C(JWKOptions{
				Metadata: JWKMetadataOptions{ALG: tc.alg},
				X509:     JWKX509Options{X5C: []*x509.Certificate{tc.cert}},
			})
			if tc.err {
				if !errors.Is(err, ErrX509Mismatch) || !errors.Is(err, ErrOptions) {
					t.Fatalf("Should fail with ErrX509Mismatch and ErrOptions. %v", err)
				}
				jwk, err = NewJWKFromX5C(JWKOptions{
					Metadata: JWKMetadataOptions{ALG: tc.alg},
					Validate: JWKValidateOptions{SkipAll: true},
					X509:     JWKX509Options{X5C: []*x509.Certificate{tc.cert}},
				})
				if err != nil {
					t.Fatalf("SkipAll should skip the alg check when building a JWK from a certificate. %s", err)
				}
				if jwk.Marshal().ALG != tc.alg {
					t.Fatalf("Expected alg %q, got %q.", tc.alg, jwk.Marshal().ALG)
				}
				return
			}
			if err != nil {
				t.Fatalf("Failed to build a JWK from a certificate. %s", err)
			}
			if jwk.Marshal().ALG != tc.want {
				t.Fatalf("Expected alg %q, got %q.", tc.want, jwk.Marshal().ALG)
			}
		})
	}
}

// TestX5CWithoutAlg reads JWKs that carry a certificate and no alg, which RFC 7517 Section 4.4 makes optional.
func TestX5CWithoutAlg(t *testing.T) {
	testCases := map[string]struct {
		key crypto.Signer
	}{
		"EC":      {key: makeECDSAP256(t)},
		"Ed25519": {key: makeEdDSA(t)},
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			cert := selfSignedCertificate(t, tc.key)
			jwk, err := NewJWKFromX5C(JWKOptions{
				Metadata: JWKMetadataOptions{KID: name},
				X509:     JWKX509Options{X5C: []*x509.Certificate{cert}},
			})
			if err != nil {
				t.Fatalf("Failed to build a JWK from a certificate. %s", err)
			}
			marshal := jwk.Marshal()
			marshal.ALG = ""
			read, err := NewJWKFromMarshal(marshal, JWKMarshalOptions{}, JWKValidateOptions{})
			if err != nil {
				t.Fatalf("A JWK with a certificate and no alg should load. %s", err)
			}
			if read.Marshal().ALG != "" {
				t.Fatalf("Reading should not add an alg, got %q.", read.Marshal().ALG)
			}
			written, err := NewSet(read).MarshalWithOptions(JWKMarshalOptions{})
			if err != nil {
				t.Fatalf("Failed to write the JWK Set. %s", err)
			}
			if written.Keys[0].ALG != "" || len(written.Keys[0].X5C) != 1 {
				t.Fatalf("Writing the JWK Set should keep the certificate and add no alg, got alg %q.", written.Keys[0].ALG)
			}
		})
	}
}

// TestReadKeepsAlg checks that a JWK read from JSON is written back with the alg it had, including the deprecated
// EdDSA, rather than this package's default for new keys.
func TestReadKeepsAlg(t *testing.T) {
	ed := makeEdDSA(t)
	for _, alg := range []Alg{"", AlgEdDSA, AlgEd25519} {
		t.Run(string(alg), func(t *testing.T) {
			jwk, err := NewJWKFromKey(ed, JWKOptions{Metadata: JWKMetadataOptions{ALG: AlgEd25519}})
			if err != nil {
				t.Fatalf("Failed to build a JWK. %s", err)
			}
			marshal := jwk.Marshal()
			marshal.ALG = alg
			read, err := NewJWKFromMarshal(marshal, JWKMarshalOptions{}, JWKValidateOptions{})
			if err != nil {
				t.Fatalf("Failed to read a JWK. %s", err)
			}
			written, err := NewSet(read).MarshalWithOptions(JWKMarshalOptions{})
			if err != nil {
				t.Fatalf("Failed to write the JWK Set. %s", err)
			}
			for _, key := range written.Keys {
				if key.ALG != alg {
					t.Fatalf("Expected alg %q to be kept, got %q.", alg, key.ALG)
				}
			}
		})
	}
}

func TestMarshalECDSAUnsupportedCurve(t *testing.T) {
	p224, err := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	if err != nil {
		t.Fatalf("Failed to generate a P-224 key. %s", err)
	}
	p256 := makeECDSAP256(t)
	generic := *p256
	generic.Curve = elliptic.P256().Params()

	testCases := map[string]struct {
		key any
	}{
		"P224Private":         {key: p224},
		"P224Public":          {key: &p224.PublicKey},
		"CurveParamsPrivate":  {key: &generic},
		"CurveParamsPublic":   {key: &generic.PublicKey},
		"CurveParamsNoParams": {key: &ecdsa.PublicKey{Curve: noParamsCurve{Curve: elliptic.P256()}}},
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			for _, private := range []bool{false, true} {
				_, err := NewJWKFromKey(tc.key, JWKOptions{Marshal: JWKMarshalOptions{Private: private}})
				if !errors.Is(err, ErrUnsupportedKey) {
					t.Fatalf("Should get ErrUnsupportedKey with Private %t. %v", private, err)
				}
			}
		})
	}
}

type noParamsCurve struct {
	elliptic.Curve
}

func (noParamsCurve) Params() *elliptic.CurveParams {
	return nil
}

package jwkset

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"fmt"
	"math"
	"math/big"
	"slices"
	"strings"
)

// OtherPrime describes one prime beyond the second of an RSA private key, an element of "oth".
// https://www.rfc-editor.org/rfc/rfc7518#section-6.3.2.7
type OtherPrime struct {
	R string `json:"r,omitempty"` // https://www.rfc-editor.org/rfc/rfc7518#section-6.3.2.7.1
	D string `json:"d,omitempty"` // https://www.rfc-editor.org/rfc/rfc7518#section-6.3.2.7.2
	T string `json:"t,omitempty"` // https://www.rfc-editor.org/rfc/rfc7518#section-6.3.2.7.3
}

// JWKMarshal is used to marshal or unmarshal a JSON Web Key.
// https://www.rfc-editor.org/rfc/rfc7517
// https://www.rfc-editor.org/rfc/rfc7518
// https://www.rfc-editor.org/rfc/rfc8037
// https://www.rfc-editor.org/rfc/rfc9964
//
// You can find the full list at https://www.iana.org/assignments/jose/jose.xhtml under "JSON Web Key Parameters".
//
// Use JWK.MarshalPublic or JWK.MarshalPrivate to get one from a JWK.
type JWKMarshal struct {
	KTY     Kty          `json:"kty,omitempty"`      // https://www.rfc-editor.org/rfc/rfc7517#section-4.1
	USE     Use          `json:"use,omitempty"`      // https://www.rfc-editor.org/rfc/rfc7517#section-4.2
	KEYOPS  []KeyOp      `json:"key_ops,omitempty"`  // https://www.rfc-editor.org/rfc/rfc7517#section-4.3
	ALG     Alg          `json:"alg,omitempty"`      // https://www.rfc-editor.org/rfc/rfc7517#section-4.4 and https://www.rfc-editor.org/rfc/rfc7518#section-4.1
	KID     string       `json:"kid,omitempty"`      // https://www.rfc-editor.org/rfc/rfc7517#section-4.5
	X5U     string       `json:"x5u,omitempty"`      // https://www.rfc-editor.org/rfc/rfc7517#section-4.6
	X5C     []string     `json:"x5c,omitempty"`      // https://www.rfc-editor.org/rfc/rfc7517#section-4.7
	X5T     string       `json:"x5t,omitempty"`      // https://www.rfc-editor.org/rfc/rfc7517#section-4.8
	X5TS256 string       `json:"x5t#S256,omitempty"` // https://www.rfc-editor.org/rfc/rfc7517#section-4.9
	CRV     Crv          `json:"crv,omitempty"`      // https://www.rfc-editor.org/rfc/rfc7518#section-6.2.1.1 and https://www.rfc-editor.org/rfc/rfc8037.html#section-2
	X       string       `json:"x,omitempty"`        // https://www.rfc-editor.org/rfc/rfc7518#section-6.2.1.2 and https://www.rfc-editor.org/rfc/rfc8037.html#section-2
	Y       string       `json:"y,omitempty"`        // https://www.rfc-editor.org/rfc/rfc7518#section-6.2.1.3
	D       string       `json:"d,omitempty"`        // https://www.rfc-editor.org/rfc/rfc7518#section-6.3.2.1 and https://www.rfc-editor.org/rfc/rfc7518#section-6.2.2.1 and https://www.rfc-editor.org/rfc/rfc8037.html#section-2
	N       string       `json:"n,omitempty"`        // https://www.rfc-editor.org/rfc/rfc7518#section-6.3.1.1
	E       string       `json:"e,omitempty"`        // https://www.rfc-editor.org/rfc/rfc7518#section-6.3.1.2
	P       string       `json:"p,omitempty"`        // https://www.rfc-editor.org/rfc/rfc7518#section-6.3.2.2
	Q       string       `json:"q,omitempty"`        // https://www.rfc-editor.org/rfc/rfc7518#section-6.3.2.3
	DP      string       `json:"dp,omitempty"`       // https://www.rfc-editor.org/rfc/rfc7518#section-6.3.2.4
	DQ      string       `json:"dq,omitempty"`       // https://www.rfc-editor.org/rfc/rfc7518#section-6.3.2.5
	QI      string       `json:"qi,omitempty"`       // https://www.rfc-editor.org/rfc/rfc7518#section-6.3.2.6
	OTH     []OtherPrime `json:"oth,omitempty"`      // https://www.rfc-editor.org/rfc/rfc7518#section-6.3.2.7
	K       string       `json:"k,omitempty"`        // https://www.rfc-editor.org/rfc/rfc7518#section-6.4.1
	PUB     string       `json:"pub,omitempty"`      // https://www.rfc-editor.org/rfc/rfc9964#section-3
	PRIV    string       `json:"priv,omitempty"`     // https://www.rfc-editor.org/rfc/rfc9964#section-3

	// err is why JWKSMarshal.UnmarshalJSON could not decode the JWK.
	err error
}

// UnmarshalJSON matches member names exactly, as RFC 8259 Section 8.3 compares them, so a "KID" member is not read as
// "kid" but ignored with the other unknown members, as RFC 7517 Section 4 requires. Of a repeated member, the last is
// used.
func (j *JWKMarshal) UnmarshalJSON(b []byte) error {
	type jwkMarshal JWKMarshal
	return unmarshalExact(b, (*jwkMarshal)(j))
}

func (j JWKMarshal) clone() JWKMarshal {
	j.KEYOPS = slices.Clone(j.KEYOPS)
	j.X5C = slices.Clone(j.X5C)
	j.OTH = slices.Clone(j.OTH)
	return j
}

// hasPrivate reports whether any private member is set. RFC 7518 Section 6.3.2 requires "d" of every RSA private key.
func (j JWKMarshal) hasPrivate() bool {
	return j.D != "" || j.K != "" || j.PRIV != ""
}

// public returns the members that are not private.
func (j JWKMarshal) public() JWKMarshal {
	j.D, j.P, j.Q, j.DP, j.DQ, j.QI = "", "", "", "", "", ""
	j.OTH = nil
	j.K = ""
	j.PRIV = ""
	return j
}

// JWKSMarshal is used to marshal or unmarshal a JSON Web Key Set.
type JWKSMarshal struct {
	// Keys is nil after unmarshaling JSON without the "keys" array RFC 7517 Section 5 requires.
	Keys []JWKMarshal `json:"keys"`
}

// UnmarshalJSON decodes each JWK by itself, so one that cannot be decoded does not fail the JWK Set. RFC 7517 Section 5
// says to ignore JWKs of an unknown key type, and Section 4 lets one reuse a member name for another type of value. Such
// a JWK stays in Keys with only its "kty" and "kid", and JWKSlice, ToSet, and NewJWKFromMarshal return its error.
func (j *JWKSMarshal) UnmarshalJSON(b []byte) error {
	var set struct {
		Keys []json.RawMessage `json:"keys"`
	}
	err := unmarshalExact(b, &set)
	if err != nil {
		return err
	}
	j.Keys = nil
	if set.Keys == nil {
		return nil
	}
	j.Keys = make([]JWKMarshal, len(set.Keys))
	for i, raw := range set.Keys {
		var m JWKMarshal
		err = json.Unmarshal(raw, &m)
		if err != nil {
			m = JWKMarshal{KTY: m.KTY, KID: m.KID, err: err}
		}
		j.Keys[i] = m
	}
	return nil
}

// unmarshalExact is json.Unmarshal, except that member names match exactly and a repeated member replaces the one before
// it instead of merging with it.
func unmarshalExact(b []byte, v any) error {
	return jsonv2.Unmarshal(b, v, json.DefaultOptionsV1(), jsonv2.MatchCaseInsensitiveNames(false), json.MergeWithLegacySemantics(false))
}

// JWKSlice converts the JWKSMarshal to a []JWK, validating each key with the given options.
//
// A key that cannot be used is skipped, as RFC 7517 Section 5 says to ignore JWKs whose key type is not understood, that
// are missing required members, or whose values are out of the supported ranges. The keys returned are always the ones
// that were not skipped. When any key is skipped, the error is a *SkippedKeysError naming each one, and errors.Is(err,
// ErrSkippedKey) is true. No other error is returned, so a caller that tolerates skipped keys can ignore it.
func (j JWKSMarshal) JWKSlice(marshalOptions JWKMarshalOptions, validateOptions JWKValidateOptions) ([]JWK, error) {
	keys := make([]JWK, 0, len(j.Keys))
	var skipped []*SkippedKeyError
	for i, marshal := range j.Keys {
		jwk, err := NewJWKFromMarshal(marshal, marshalOptions, validateOptions)
		if err != nil {
			skipped = append(skipped, &SkippedKeyError{Index: i, KID: marshal.KID, Err: err})
			continue
		}
		keys = append(keys, jwk)
	}
	if len(skipped) > 0 {
		return keys, &SkippedKeysError{Keys: skipped}
	}
	return keys, nil
}

// ToSet converts the JWKSMarshal to a Set. Keys are validated and skipped as JWKSlice does, with the same error.
func (j JWKSMarshal) ToSet(marshalOptions JWKMarshalOptions, validateOptions JWKValidateOptions) (*Set, error) {
	keys, err := j.JWKSlice(marshalOptions, validateOptions)
	return NewSet(keys...), err
}

// MarshalJSON marshals the JWK Set with a "keys" array even when it holds no keys, as RFC 7517 Section 5 requires.
func (j JWKSMarshal) MarshalJSON() ([]byte, error) {
	type jwksMarshal JWKSMarshal
	if j.Keys == nil {
		j.Keys = []JWKMarshal{}
	}
	return json.Marshal(jwksMarshal(j))
}

// keyMarshal returns the JWK members of a key, with its private key material when private is true. A symmetric key is all
// private, so it is an error without.
func keyMarshal(key any, options JWKOptions, private bool) (JWKMarshal, error) {
	m := JWKMarshal{}
	m.ALG = options.Metadata.ALG
	switch key := key.(type) {
	case *ecdh.PublicKey:
		err := ecdhPublicMarshal(&m, key)
		if err != nil {
			return JWKMarshal{}, err
		}
	case *ecdh.PrivateKey:
		if key == nil || key.Curve() == nil {
			return JWKMarshal{}, fmt.Errorf("%w: ECDH private key is nil or has no curve", ErrInvalidKey)
		}
		err := ecdhPublicMarshal(&m, key.PublicKey())
		if err != nil {
			return JWKMarshal{}, err
		}
		if private {
			// Fixed length for every curve, so it matches the EC "d" encoding for P-256, P-384, and P-521.
			m.D = base64.RawURLEncoding.EncodeToString(key.Bytes())
		}
	case *ecdsa.PrivateKey:
		d, err := ecdsaPrivateBytes(key)
		if err != nil {
			return JWKMarshal{}, err
		}
		err = ecdsaPublicMarshal(&m, &key.PublicKey)
		if err != nil {
			return JWKMarshal{}, err
		}
		if private {
			m.D = base64.RawURLEncoding.EncodeToString(d)
		}
	case *ecdsa.PublicKey:
		err := ecdsaPublicMarshal(&m, key)
		if err != nil {
			return JWKMarshal{}, err
		}
	case ed25519.PrivateKey:
		if len(key) != ed25519.PrivateKeySize {
			return JWKMarshal{}, fmt.Errorf("%w: %s private key should be %d bytes", ErrInvalidKey, CrvEd25519, ed25519.PrivateKeySize)
		}
		pub := key.Public().(ed25519.PublicKey)
		if !ed25519.NewKeyFromSeed(key.Seed()).Public().(ed25519.PublicKey).Equal(pub) {
			return JWKMarshal{}, fmt.Errorf("%w: %s public key does not match the private key", ErrInvalidKey, CrvEd25519)
		}
		m.CRV = CrvEd25519
		m.X = base64.RawURLEncoding.EncodeToString(pub)
		m.KTY = KtyOKP
		if private {
			m.D = base64.RawURLEncoding.EncodeToString(key.Seed())
		}
	case ed25519.PublicKey:
		if len(key) != ed25519.PublicKeySize {
			return JWKMarshal{}, fmt.Errorf("%w: %s public key should be %d bytes", ErrInvalidKey, CrvEd25519, ed25519.PublicKeySize)
		}
		m.CRV = CrvEd25519
		m.X = base64.RawURLEncoding.EncodeToString(key)
		m.KTY = KtyOKP
	case *rsa.PrivateKey:
		if key == nil {
			return JWKMarshal{}, fmt.Errorf("%w: %s private key is nil", ErrInvalidKey, KtyRSA)
		}
		err := validateRSAPrivateKey(key)
		if err != nil {
			return JWKMarshal{}, err
		}
		rsaPublicMarshal(&m, &key.PublicKey)
		if private {
			err = rsaPrivateMarshal(&m, key)
			if err != nil {
				return JWKMarshal{}, err
			}
		}
	case *rsa.PublicKey:
		if key == nil {
			return JWKMarshal{}, fmt.Errorf("%w: %s public key is nil", ErrInvalidKey, KtyRSA)
		}
		err := validateRSAPublicKey(key)
		if err != nil {
			return JWKMarshal{}, err
		}
		rsaPublicMarshal(&m, key)
	case []byte:
		if len(key) == 0 {
			return JWKMarshal{}, fmt.Errorf("%w: symmetric key (%s) is empty", ErrInvalidKey, KtyOct)
		}
		if private {
			m.KTY = KtyOct
			m.K = base64.RawURLEncoding.EncodeToString(key)
		} else {
			return JWKMarshal{}, fmt.Errorf("%w: a symmetric key (%s) has no public form", ErrOptions, KtyOct)
		}
	default:
		ok, err := akpMarshal(&m, key, private)
		if err != nil {
			return JWKMarshal{}, err
		}
		if !ok {
			return JWKMarshal{}, fmt.Errorf("%w: %T", ErrUnsupportedKey, key)
		}
	}
	haveX5C := len(options.X509.X5C) > 0
	if haveX5C {
		for i, cert := range options.X509.X5C {
			m.X5C = append(m.X5C, base64.StdEncoding.EncodeToString(cert.Raw))
			if i == 0 {
				h1 := sha1.Sum(cert.Raw)
				m.X5T = base64.RawURLEncoding.EncodeToString(h1[:])
				h256 := sha256.Sum256(cert.Raw)
				m.X5TS256 = base64.RawURLEncoding.EncodeToString(h256[:])
			}
		}
	}
	m.KID = options.Metadata.KID
	m.KEYOPS = slices.Clone(options.Metadata.KEYOPS)
	m.USE = options.Metadata.USE
	m.X5U = options.X509.X5U
	return m, nil
}

func keyUnmarshal(marshal JWKMarshal, options JWKMarshalOptions, validateOptions JWKValidateOptions) (JWK, error) {
	if marshal.err != nil {
		return JWK{}, fmt.Errorf("%w: %w", ErrKeyUnmarshalParameter, marshal.err)
	}
	marshalCopy := JWKMarshal{}
	var key any
	switch marshal.KTY {
	case KtyEC:
		if marshal.CRV == "" || marshal.X == "" || marshal.Y == "" {
			return JWK{}, fmt.Errorf(`%w: %s requires parameters "crv", "x", and "y"`, ErrKeyUnmarshalParameter, KtyEC)
		}
		var curve elliptic.Curve
		switch marshal.CRV {
		case CrvP256:
			curve = elliptic.P256()
		case CrvP384:
			curve = elliptic.P384()
		case CrvP521:
			curve = elliptic.P521()
		default:
			return JWK{}, fmt.Errorf("%w: %w: unsupported curve type %q", ErrKeyUnmarshalParameter, ErrUnsupportedKey, marshal.CRV)
		}
		size := (curve.Params().BitSize + 7) / 8
		x, err := ecFixedSize(marshal.X, "x", size)
		if err != nil {
			return JWK{}, err
		}
		y, err := ecFixedSize(marshal.Y, "y", size)
		if err != nil {
			return JWK{}, err
		}
		point := make([]byte, 0, 1+2*size)
		point = append(point, 4)
		point = append(point, x...)
		point = append(point, y...)
		publicKey, err := ecdsa.ParseUncompressedPublicKey(curve, point)
		if err != nil {
			return JWK{}, fmt.Errorf(`%w: %w: %s key parameters "x" and "y": %w`, ErrKeyUnmarshalParameter, ErrInvalidKey, KtyEC, err)
		}
		marshalCopy.CRV = marshal.CRV
		marshalCopy.X = marshal.X
		marshalCopy.Y = marshal.Y
		if options.Private && marshal.D != "" {
			d, err := ecFixedSize(marshal.D, "d", size)
			if err != nil {
				return JWK{}, err
			}
			privateKey, err := ecdsa.ParseRawPrivateKey(curve, d)
			if err != nil {
				return JWK{}, fmt.Errorf(`%w: %w: %s key parameter "d": %w`, ErrKeyUnmarshalParameter, ErrInvalidKey, KtyEC, err)
			}
			if !privateKey.PublicKey.Equal(publicKey) {
				return JWK{}, fmt.Errorf(`%w: %w: %s key parameters "x" and "y" do not match "d"`, ErrKeyUnmarshalParameter, ErrInvalidKey, KtyEC)
			}
			key = privateKey
			marshalCopy.D = marshal.D
		} else {
			key = publicKey
		}
	case KtyOKP:
		if marshal.CRV == "" || marshal.X == "" {
			return JWK{}, fmt.Errorf(`%w: %s requires parameters "crv" and "x"`, ErrKeyUnmarshalParameter, KtyOKP)
		}
		public, err := base64urlTrailingPadding(marshal.X)
		if err != nil {
			return JWK{}, fmt.Errorf(`%w: failed to decode %s key parameter "x": %w`, ErrKeyUnmarshalParameter, KtyOKP, err)
		}
		marshalCopy.CRV = marshal.CRV
		marshalCopy.X = marshal.X
		var private []byte
		if options.Private && marshal.D != "" {
			private, err = base64urlTrailingPadding(marshal.D)
			if err != nil {
				return JWK{}, fmt.Errorf(`%w: failed to decode %s key parameter "d": %w`, ErrKeyUnmarshalParameter, KtyOKP, err)
			}
		}
		switch marshal.CRV {
		case CrvEd25519:
			if len(public) != ed25519.PublicKeySize {
				return JWK{}, fmt.Errorf("%w: %s key should be %d bytes", ErrKeyUnmarshalParameter, KtyOKP, ed25519.PublicKeySize)
			}
			if options.Private && marshal.D != "" {
				if len(private) != ed25519.SeedSize {
					return JWK{}, fmt.Errorf(`%w: %s with curve %s key parameter "d" should be %d bytes`, ErrKeyUnmarshalParameter, KtyOKP, CrvEd25519, ed25519.SeedSize)
				}
				privateKey := ed25519.NewKeyFromSeed(private)
				if !privateKey.Public().(ed25519.PublicKey).Equal(ed25519.PublicKey(public)) {
					return JWK{}, fmt.Errorf(`%w: %w: %s with curve %s key parameter "x" does not match "d"`, ErrKeyUnmarshalParameter, ErrInvalidKey, KtyOKP, CrvEd25519)
				}
				key = privateKey
				marshalCopy.D = marshal.D
			} else {
				key = ed25519.PublicKey(public)
			}
		case CrvX25519:
			const x25519PublicKeySize = 32
			if len(public) != x25519PublicKeySize {
				return JWK{}, fmt.Errorf("%w: %s with curve %s public key should be %d bytes", ErrKeyUnmarshalParameter, KtyOKP, CrvX25519, x25519PublicKeySize)
			}
			if options.Private && marshal.D != "" {
				const x25519PrivateKeySize = 32
				if len(private) != x25519PrivateKeySize {
					return JWK{}, fmt.Errorf("%w: %s with curve %s private key should be %d bytes", ErrKeyUnmarshalParameter, KtyOKP, CrvX25519, x25519PrivateKeySize)
				}
				privateKey, err := ecdh.X25519().NewPrivateKey(private)
				if err != nil {
					return JWK{}, fmt.Errorf("%w: %w: failed to create X25519 private key: %w", ErrKeyUnmarshalParameter, ErrInvalidKey, err)
				}
				if !bytes.Equal(privateKey.PublicKey().Bytes(), public) {
					return JWK{}, fmt.Errorf(`%w: %w: %s with curve %s key parameter "x" does not match "d"`, ErrKeyUnmarshalParameter, ErrInvalidKey, KtyOKP, CrvX25519)
				}
				key = privateKey
				marshalCopy.D = marshal.D
			} else {
				key, err = ecdh.X25519().NewPublicKey(public)
				if err != nil {
					return JWK{}, fmt.Errorf("%w: %w: failed to create X25519 public key: %w", ErrKeyUnmarshalParameter, ErrInvalidKey, err)
				}
			}
		default:
			return JWK{}, fmt.Errorf("%w: %w: unsupported curve type %q", ErrKeyUnmarshalParameter, ErrUnsupportedKey, marshal.CRV)
		}
	case KtyRSA:
		if marshal.N == "" || marshal.E == "" {
			return JWK{}, fmt.Errorf(`%w: %s requires parameters "n" and "e"`, ErrKeyUnmarshalParameter, KtyRSA)
		}
		n, err := base64urlTrailingPadding(marshal.N)
		if err != nil {
			return JWK{}, fmt.Errorf(`%w: failed to decode %s key parameter "n": %w`, ErrKeyUnmarshalParameter, KtyRSA, err)
		}
		e, err := base64urlTrailingPadding(marshal.E)
		if err != nil {
			return JWK{}, fmt.Errorf(`%w: failed to decode %s key parameter "e": %w`, ErrKeyUnmarshalParameter, KtyRSA, err)
		}
		exponent := new(big.Int).SetBytes(e)
		if exponent.BitLen() > 31 {
			return JWK{}, fmt.Errorf(`%w: %w: %s key parameter "e" is out of range`, ErrKeyUnmarshalParameter, ErrInvalidKey, KtyRSA)
		}
		publicKey := rsa.PublicKey{
			N: new(big.Int).SetBytes(n),
			E: int(exponent.Int64()),
		}
		err = validateRSAPublicKey(&publicKey)
		if err != nil {
			return JWK{}, fmt.Errorf("%w: %w", ErrKeyUnmarshalParameter, err)
		}
		marshalCopy.N = marshal.N
		marshalCopy.E = marshal.E
		if options.Private && rsaHasPrivate(marshal) {
			privateKey, err := rsaPrivateUnmarshal(marshal, publicKey)
			if err != nil {
				return JWK{}, err
			}
			key = privateKey
			marshalCopy.D = marshal.D
			marshalCopy.P = marshal.P
			marshalCopy.Q = marshal.Q
			marshalCopy.DP = marshal.DP
			marshalCopy.DQ = marshal.DQ
			marshalCopy.QI = marshal.QI
			marshalCopy.OTH = slices.Clone(marshal.OTH)
		} else {
			key = &publicKey
		}
	case KtyAKP:
		var err error
		key, err = akpUnmarshal(marshal, options)
		if err != nil {
			return JWK{}, err
		}
		marshalCopy.PUB = marshal.PUB
		if options.Private {
			marshalCopy.PRIV = marshal.PRIV
		}
	case KtyOct:
		if options.Private {
			if marshal.K == "" {
				return JWK{}, fmt.Errorf(`%w: %s requires parameter "k"`, ErrKeyUnmarshalParameter, KtyOct)
			}
			k, err := base64urlTrailingPadding(marshal.K)
			if err != nil {
				return JWK{}, fmt.Errorf(`%w: failed to decode %s key parameter "k": %w`, ErrKeyUnmarshalParameter, KtyOct, err)
			}
			if len(k) == 0 {
				return JWK{}, fmt.Errorf(`%w: %w: %s key parameter "k" is empty`, ErrKeyUnmarshalParameter, ErrInvalidKey, KtyOct)
			}
			key = k
			marshalCopy.K = marshal.K
		} else {
			return JWK{}, fmt.Errorf("%w: incorrect options to unmarshal symmetric key (%s)", ErrOptions, KtyOct)
		}
	default:
		return JWK{}, fmt.Errorf("%w: %s (kty)", ErrUnsupportedKey, marshal.KTY)
	}
	marshalCopy.KTY = marshal.KTY
	if !validateOptions.SkipAll {
		err := algFits(marshal.ALG, marshalCopy.KTY, marshalCopy.CRV)
		if err != nil {
			return JWK{}, fmt.Errorf("%w: %w: %w", ErrKeyUnmarshalParameter, ErrUnsupportedKey, err)
		}
	}
	x5c := make([]*x509.Certificate, len(marshal.X5C))
	for i, cert := range marshal.X5C {
		raw, err := base64.StdEncoding.DecodeString(cert)
		if err != nil {
			return JWK{}, fmt.Errorf("%w: failed to Base64 decode X.509 certificate: %w", ErrKeyUnmarshalParameter, err)
		}
		x5c[i], err = x509.ParseCertificate(raw)
		if err != nil {
			return JWK{}, fmt.Errorf("%w: failed to parse X.509 certificate: %w", ErrKeyUnmarshalParameter, err)
		}
	}
	jwkX509 := JWKX509Options{
		X5C: x5c,
		X5U: marshal.X5U,
	}
	marshalCopy.X5C = slices.Clone(marshal.X5C)
	marshalCopy.X5T = marshal.X5T
	marshalCopy.X5TS256 = marshal.X5TS256
	marshalCopy.X5U = marshal.X5U
	metadata := JWKMetadataOptions{
		ALG:    marshal.ALG,
		KID:    marshal.KID,
		KEYOPS: slices.Clone(marshal.KEYOPS),
		USE:    marshal.USE,
	}
	marshalCopy.ALG = marshal.ALG
	marshalCopy.KID = marshal.KID
	marshalCopy.KEYOPS = slices.Clone(marshal.KEYOPS)
	marshalCopy.USE = marshal.USE
	opts := JWKOptions{
		Metadata: metadata,
		Validate: validateOptions,
		X509:     jwkX509,
	}
	return newJWKMembers(key, marshalCopy, opts), nil
}

// base64urlTrailingPadding removes trailing padding before decoding a string from base64url. Some non-RFC compliant
// JWKS contain padding at the end values for base64url encoded public keys.
//
// Trailing padding is required to be removed from base64url encoded keys.
// RFC 7517 defines base64url the same as RFC 7515 Section 2:
// https://datatracker.ietf.org/doc/html/rfc7517#section-1.1
// https://datatracker.ietf.org/doc/html/rfc7515#section-2
func base64urlTrailingPadding(s string) ([]byte, error) {
	s = strings.TrimRight(s, "=")
	return base64.RawURLEncoding.DecodeString(s)
}

// ecFixedSize decodes an EC coordinate or private key, given as the parameter named param, to exactly size bytes. RFC
// 7518 Section 6.2.1.2 fixes the size, but some producers drop leading zero bytes or add them, so a short value is
// left-padded with zeros, and leading zero bytes past the size are removed.
func ecFixedSize(s, param string, size int) ([]byte, error) {
	b, err := base64urlTrailingPadding(s)
	if err != nil {
		return nil, fmt.Errorf(`%w: failed to decode %s key parameter %q: %w`, ErrKeyUnmarshalParameter, KtyEC, param, err)
	}
	if len(b) > size {
		extra := b[:len(b)-size]
		if !bytes.Equal(extra, make([]byte, len(extra))) {
			return nil, fmt.Errorf(`%w: %w: %s key parameter %q is too long for the curve`, ErrKeyUnmarshalParameter, ErrInvalidKey, KtyEC, param)
		}
		return b[len(extra):], nil
	}
	fixed := make([]byte, size)
	copy(fixed[size-len(b):], b)
	return fixed, nil
}

// ecCrv returns the JWK curve of an ECDSA curve. RFC 7518 Section 6.2.1.1 registers only P-256, P-384, and P-521 for EC
// keys that this package marshals.
func ecCrv(curve elliptic.Curve) (Crv, error) {
	switch curve {
	case nil:
		return "", fmt.Errorf("%w: %s key has no curve", ErrInvalidKey, KtyEC)
	case elliptic.P256():
		return CrvP256, nil
	case elliptic.P384():
		return CrvP384, nil
	case elliptic.P521():
		return CrvP521, nil
	}
	name := "unknown"
	if params := curve.Params(); params != nil {
		name = params.Name
	}
	return "", fmt.Errorf("%w: %s curve %s", ErrUnsupportedKey, KtyEC, name)
}

// ecPointMarshal sets the "x" and "y" of an uncompressed point, 0x04 || X || Y.
func ecPointMarshal(m *JWKMarshal, crv Crv, point []byte) {
	l := (len(point) - 1) / 2
	m.KTY = KtyEC
	m.CRV = crv
	m.X = base64.RawURLEncoding.EncodeToString(point[1 : 1+l])
	m.Y = base64.RawURLEncoding.EncodeToString(point[1+l:])
}

func ecdsaPublicMarshal(m *JWKMarshal, pub *ecdsa.PublicKey) error {
	if pub == nil {
		return fmt.Errorf("%w: %s public key is nil", ErrInvalidKey, KtyEC)
	}
	crv, err := ecCrv(pub.Curve)
	if err != nil {
		return err
	}
	if pub.X == nil || pub.Y == nil { //nolint:staticcheck // Bytes panics on a nil coordinate.
		return fmt.Errorf("%w: %s public key has no point", ErrInvalidKey, KtyEC)
	}
	point, err := pub.Bytes()
	if err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidKey, err)
	}
	ecPointMarshal(m, crv, point)
	return nil
}

// ecdsaPrivateBytes returns the fixed-size private key of RFC 7518 Section 6.2.2.1 after checking that the key's public
// point is the one its private key derives, which PrivateKey.Bytes does not check.
func ecdsaPrivateBytes(key *ecdsa.PrivateKey) ([]byte, error) {
	if key == nil {
		return nil, fmt.Errorf("%w: %s private key is nil", ErrInvalidKey, KtyEC)
	}
	_, err := ecCrv(key.Curve)
	if err != nil {
		return nil, err
	}
	if key.D == nil || key.X == nil || key.Y == nil { //nolint:staticcheck // Bytes and Equal panic on a nil value.
		return nil, fmt.Errorf("%w: %s private key is incomplete", ErrInvalidKey, KtyEC)
	}
	d, err := key.Bytes()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidKey, err)
	}
	derived, err := ecdsa.ParseRawPrivateKey(key.Curve, d)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidKey, err)
	}
	if !derived.PublicKey.Equal(&key.PublicKey) {
		return nil, fmt.Errorf("%w: %s public key does not match the private key", ErrInvalidKey, KtyEC)
	}
	return d, nil
}

func validateRSAPublicKey(pub *rsa.PublicKey) error {
	if pub.N == nil || pub.N.Sign() != 1 {
		return fmt.Errorf(`%w: %s key parameter "n" is required`, ErrInvalidKey, KtyRSA)
	}
	if pub.E < 2 || pub.E > math.MaxInt32 {
		return fmt.Errorf(`%w: %s key parameter "e" is out of range`, ErrInvalidKey, KtyRSA)
	}
	return nil
}

func validateRSAPrivateKey(key *rsa.PrivateKey) error {
	err := validateRSAPublicKey(&key.PublicKey)
	if err != nil {
		return err
	}
	if key.D == nil {
		return fmt.Errorf(`%w: %s key parameter "d" is required`, ErrInvalidKey, KtyRSA)
	}
	if len(key.Primes) < 2 {
		return fmt.Errorf("%w: %s key requires at least 2 primes", ErrInvalidKey, KtyRSA)
	}
	one := big.NewInt(1)
	if key.D.Cmp(one) <= 0 {
		return fmt.Errorf(`%w: %s key parameter "d" is out of range`, ErrInvalidKey, KtyRSA)
	}
	// crypto/rsa does not check keys of more than two primes, so the checks of RFC 8017 Section 3.2 are made here: the
	// primes multiply to "n", and "d" is the inverse of "e" modulo each prime minus one.
	modulus := big.NewInt(1)
	for _, prime := range key.Primes {
		if prime == nil {
			return fmt.Errorf("%w: %s key has a nil prime", ErrInvalidKey, KtyRSA)
		}
		if prime.Cmp(one) <= 0 {
			return fmt.Errorf("%w: %s key has a prime out of range", ErrInvalidKey, KtyRSA)
		}
		modulus.Mul(modulus, prime)
	}
	if modulus.Cmp(key.N) != 0 {
		return fmt.Errorf(`%w: %s key primes do not multiply to "n"`, ErrInvalidKey, KtyRSA)
	}
	de := new(big.Int).Mul(big.NewInt(int64(key.E)), key.D)
	for _, prime := range key.Primes {
		if new(big.Int).Mod(de, new(big.Int).Sub(prime, one)).Cmp(one) != 0 {
			return fmt.Errorf(`%w: %s key parameter "d" is not the inverse of "e" for every prime`, ErrInvalidKey, KtyRSA)
		}
	}
	err = key.Validate()
	if err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidKey, err)
	}
	return nil
}

func rsaPublicMarshal(m *JWKMarshal, pub *rsa.PublicKey) {
	m.KTY = KtyRSA
	m.N = base64.RawURLEncoding.EncodeToString(pub.N.Bytes())
	m.E = base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes())
}

// rsaPrivateMarshal sets the private parameters of a validated RSA key. The CRT values of RFC 7518 Section 6.3.2 are
// computed from "d" and the primes, so the key's Precomputed field is neither read nor written.
func rsaPrivateMarshal(m *JWKMarshal, key *rsa.PrivateKey) error {
	one := big.NewInt(1)
	exponent := func(prime *big.Int) string {
		return base64.RawURLEncoding.EncodeToString(new(big.Int).Mod(key.D, new(big.Int).Sub(prime, one)).Bytes())
	}
	p, q := key.Primes[0], key.Primes[1]
	qi := new(big.Int).ModInverse(q, p)
	if qi == nil {
		return fmt.Errorf(`%w: %s key primes "p" and "q" are not coprime`, ErrInvalidKey, KtyRSA)
	}
	m.D = base64.RawURLEncoding.EncodeToString(key.D.Bytes())
	m.P = base64.RawURLEncoding.EncodeToString(p.Bytes())
	m.Q = base64.RawURLEncoding.EncodeToString(q.Bytes())
	m.DP = exponent(p)
	m.DQ = exponent(q)
	m.QI = base64.RawURLEncoding.EncodeToString(qi.Bytes())
	m.OTH = nil
	product := new(big.Int).Mul(p, q)
	for i, r := range key.Primes[2:] {
		t := new(big.Int).ModInverse(product, r)
		if t == nil {
			return fmt.Errorf(`%w: %s key prime %d in "oth" is not coprime with the primes before it`, ErrInvalidKey, KtyRSA, i)
		}
		m.OTH = append(m.OTH, OtherPrime{
			R: base64.RawURLEncoding.EncodeToString(r.Bytes()),
			D: exponent(r),
			T: base64.RawURLEncoding.EncodeToString(t.Bytes()),
		})
		product.Mul(product, r)
	}
	return nil
}

// rsaHasPrivate reports whether an RSA JWK has any private key parameter.
func rsaHasPrivate(m JWKMarshal) bool {
	return m.D != "" || m.P != "" || m.Q != "" || m.DP != "" || m.DQ != "" || m.QI != "" || len(m.OTH) > 0
}

// rsaPrivateUnmarshal returns the RSA private key of a JWK. RFC 7518 Section 6.3.2 requires "d" and, once any of "p",
// "q", "dp", "dq", and "qi" is present, all of them. A key of "d" alone is valid JSON but unsupported, since crypto/rsa
// needs the primes. Every CRT value must match the one "d" and the primes give.
func rsaPrivateUnmarshal(marshal JWKMarshal, publicKey rsa.PublicKey) (*rsa.PrivateKey, error) {
	if marshal.D == "" {
		return nil, fmt.Errorf(`%w: %s private key requires parameter "d"`, ErrKeyUnmarshalParameter, KtyRSA)
	}
	crt := []string{marshal.P, marshal.Q, marshal.DP, marshal.DQ, marshal.QI}
	present := 0
	for _, v := range crt {
		if v != "" {
			present++
		}
	}
	if present == 0 && len(marshal.OTH) == 0 {
		return nil, fmt.Errorf(`%w: %w: %s private key with "d" alone: the primes are required`, ErrKeyUnmarshalParameter, ErrUnsupportedKey, KtyRSA)
	}
	if present != len(crt) {
		return nil, fmt.Errorf(`%w: %s private key requires all of "p", "q", "dp", "dq", and "qi" once any is present`, ErrKeyUnmarshalParameter, KtyRSA)
	}
	decode := func(param, s string) (*big.Int, error) {
		b, err := base64urlTrailingPadding(s)
		if err != nil {
			return nil, fmt.Errorf(`%w: failed to decode %s key parameter %q: %w`, ErrKeyUnmarshalParameter, KtyRSA, param, err)
		}
		return new(big.Int).SetBytes(b), nil
	}
	d, err := decode("d", marshal.D)
	if err != nil {
		return nil, err
	}
	primes := make([]*big.Int, 0, 2+len(marshal.OTH))
	for _, prime := range []struct{ param, value string }{{"p", marshal.P}, {"q", marshal.Q}} {
		v, err := decode(prime.param, prime.value)
		if err != nil {
			return nil, err
		}
		primes = append(primes, v)
	}
	for _, o := range marshal.OTH {
		if o.R == "" || o.D == "" || o.T == "" {
			return nil, fmt.Errorf(`%w: %s requires parameters "r", "d", and "t" for each "oth"`, ErrKeyUnmarshalParameter, KtyRSA)
		}
		r, err := decode("r", o.R)
		if err != nil {
			return nil, err
		}
		primes = append(primes, r)
	}
	key := &rsa.PrivateKey{
		PublicKey: publicKey,
		D:         d,
		Primes:    primes,
	}
	key.Precompute()
	err = validateRSAPrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrKeyUnmarshalParameter, err)
	}
	computed := JWKMarshal{}
	err = rsaPrivateMarshal(&computed, key)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrKeyUnmarshalParameter, err)
	}
	given := []struct{ param, value, computed string }{
		{"dp", marshal.DP, computed.DP},
		{"dq", marshal.DQ, computed.DQ},
		{"qi", marshal.QI, computed.QI},
	}
	for i, o := range marshal.OTH {
		given = append(given,
			struct{ param, value, computed string }{fmt.Sprintf(`"oth" %d "d"`, i), o.D, computed.OTH[i].D},
			struct{ param, value, computed string }{fmt.Sprintf(`"oth" %d "t"`, i), o.T, computed.OTH[i].T},
		)
	}
	for _, g := range given {
		v, err := decode(g.param, g.value)
		if err != nil {
			return nil, err
		}
		c, _ := decode(g.param, g.computed)
		if v.Cmp(c) != 0 {
			return nil, fmt.Errorf(`%w: %w: %s key parameter %s does not match "d" and the primes`, ErrKeyUnmarshalParameter, ErrInvalidKey, KtyRSA, g.param)
		}
	}
	return key, nil
}

// ecdhPublicMarshal sets the public parameters of an ECDH key. X25519 keys are OKP keys. P-256, P-384, and P-521 keys
// are EC keys, the same as their ECDSA equivalents.
// https://www.rfc-editor.org/rfc/rfc8037#section-2
// https://www.rfc-editor.org/rfc/rfc7518#section-6.2.1
func ecdhPublicMarshal(m *JWKMarshal, key *ecdh.PublicKey) error {
	if key == nil || key.Curve() == nil {
		return fmt.Errorf("%w: ECDH public key is nil or has no curve", ErrInvalidKey)
	}
	pub := key.Bytes()
	switch key.Curve() {
	case ecdh.X25519():
		m.CRV = CrvX25519
		m.KTY = KtyOKP
		m.X = base64.RawURLEncoding.EncodeToString(pub)
	case ecdh.P256():
		ecPointMarshal(m, CrvP256, pub)
	case ecdh.P384():
		ecPointMarshal(m, CrvP384, pub)
	case ecdh.P521():
		ecPointMarshal(m, CrvP521, pub)
	default:
		return fmt.Errorf("%w: ECDH curve %s", ErrUnsupportedKey, key.Curve())
	}
	return nil
}

// keyALG returns the alg to write for a key: the given one, or the one the key implies when none is given. An Ed25519
// key defaults to Ed25519, as RFC 9864 Section 2.2 deprecates EdDSA, and an ML-DSA key's alg is fixed by its parameter
// set.
func keyALG(key any, alg Alg) (Alg, error) {
	switch key.(type) {
	case ed25519.PrivateKey, ed25519.PublicKey:
		if alg == "" {
			return AlgEd25519, nil
		}
		return alg, nil
	}
	fixed, ok := mldsaALG(key)
	if !ok || fixed == "" {
		return alg, nil
	}
	if alg != "" && alg != fixed {
		return "", fmt.Errorf("%w: invalid ALG for %s key: %q", ErrOptions, fixed, alg)
	}
	return fixed, nil
}

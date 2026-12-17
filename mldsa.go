//go:build !fips140v1.0

package jwkset

import (
	"crypto/mldsa"
	"encoding/base64"
	"fmt"
)

func mldsaParameters(alg Alg) (mldsa.Parameters, bool) {
	switch alg {
	case AlgMLDSA44:
		return mldsa.MLDSA44(), true
	case AlgMLDSA65:
		return mldsa.MLDSA65(), true
	case AlgMLDSA87:
		return mldsa.MLDSA87(), true
	}
	return mldsa.Parameters{}, false
}

// mldsaPublic returns the public key of an ML-DSA key and whether key is one. The public key is nil for a nil or zero
// key.
func mldsaPublic(key any) (*mldsa.PublicKey, bool) {
	var pub *mldsa.PublicKey
	switch key := key.(type) {
	case *mldsa.PublicKey:
		pub = key
	case *mldsa.PrivateKey:
		if key != nil {
			pub = key.PublicKey()
		}
	default:
		return nil, false
	}
	if pub == nil || *pub == (mldsa.PublicKey{}) {
		return nil, true
	}
	return pub, true
}

// mldsaALG returns the alg of an ML-DSA key and whether key is one. The alg is empty for a nil or zero key.
func mldsaALG(key any) (Alg, bool) {
	pub, ok := mldsaPublic(key)
	if !ok || pub == nil {
		return "", ok
	}
	switch pub.Parameters() {
	case mldsa.MLDSA44():
		return AlgMLDSA44, true
	case mldsa.MLDSA65():
		return AlgMLDSA65, true
	case mldsa.MLDSA87():
		return AlgMLDSA87, true
	}
	return "", true
}

// akpMarshal sets the AKP parameters of an ML-DSA key and reports whether key is one.
// https://www.rfc-editor.org/rfc/rfc9964#section-3
func akpMarshal(m *JWKMarshal, key any, options JWKMarshalOptions) (bool, error) {
	alg, ok := mldsaALG(key)
	if !ok {
		return false, nil
	}
	if alg == "" {
		return true, fmt.Errorf("%w: ML-DSA key is nil or empty", ErrInvalidKey)
	}
	pub, _ := mldsaPublic(key)
	m.KTY = KtyAKP
	m.ALG = alg
	m.PUB = base64.RawURLEncoding.EncodeToString(pub.Bytes())
	if priv, ok := key.(*mldsa.PrivateKey); ok && options.Private {
		m.PRIV = base64.RawURLEncoding.EncodeToString(priv.Bytes())
	}
	return true, nil
}

// akpUnmarshal returns the ML-DSA key of an AKP JWK. The private key is only the seed.
// https://www.rfc-editor.org/rfc/rfc9964#section-4
func akpUnmarshal(marshal JWKMarshal, options JWKMarshalOptions) (any, error) {
	if marshal.ALG == "" || marshal.PUB == "" {
		return nil, fmt.Errorf(`%w: %s requires parameters "alg" and "pub"`, ErrKeyUnmarshalParameter, KtyAKP)
	}
	params, ok := mldsaParameters(marshal.ALG)
	if !ok {
		return nil, fmt.Errorf("%w: %w: unsupported %s algorithm %q", ErrKeyUnmarshalParameter, ErrUnsupportedKey, KtyAKP, marshal.ALG)
	}
	public, err := base64urlTrailingPadding(marshal.PUB)
	if err != nil {
		return nil, fmt.Errorf(`%w: failed to decode %s key parameter "pub": %w`, ErrKeyUnmarshalParameter, KtyAKP, err)
	}
	pub, err := mldsa.NewPublicKey(params, public)
	if err != nil {
		return nil, fmt.Errorf(`%w: %s key parameter "pub": %w`, ErrKeyUnmarshalParameter, KtyAKP, err)
	}
	if !options.Private || marshal.PRIV == "" {
		return pub, nil
	}
	seed, err := base64urlTrailingPadding(marshal.PRIV)
	if err != nil {
		return nil, fmt.Errorf(`%w: failed to decode %s key parameter "priv": %w`, ErrKeyUnmarshalParameter, KtyAKP, err)
	}
	if len(seed) != mldsa.PrivateKeySize {
		return nil, fmt.Errorf(`%w: %s key parameter "priv" should be %d bytes`, ErrKeyUnmarshalParameter, KtyAKP, mldsa.PrivateKeySize)
	}
	priv, err := mldsa.NewPrivateKey(params, seed)
	if err != nil {
		return nil, fmt.Errorf(`%w: %s key parameter "priv": %w`, ErrKeyUnmarshalParameter, KtyAKP, err)
	}
	if !priv.PublicKey().Equal(pub) {
		return nil, fmt.Errorf(`%w: %s key parameters "pub" and "priv" do not match`, ErrKeyUnmarshalParameter, KtyAKP)
	}
	return priv, nil
}

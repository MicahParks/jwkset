//go:build !go1.27 || fips140v1.0

package jwkset

import (
	"fmt"
)

func mldsaALG(_ any) (ALG, bool) {
	return "", false
}

func akpMarshal(_ *JWKMarshal, _ any, _ JWKMarshalOptions) (bool, error) {
	return false, nil
}

func akpUnmarshal(_ JWKMarshal, _ JWKMarshalOptions) (any, error) {
	return nil, fmt.Errorf("%w: %s (kty) requires Go 1.27 or later, without the FIPS 140-3 Go Cryptographic Module v1.0.0", ErrUnsupportedKey, KtyAKP)
}

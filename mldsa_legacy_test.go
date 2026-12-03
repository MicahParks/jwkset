//go:build !go1.27 || fips140v1.0

package jwkset

import (
	"errors"
	"testing"
)

func TestMLDSA_Unsupported(t *testing.T) {
	marshal := JWKMarshal{
		KTY: KtyAKP,
		ALG: AlgMLDSA44,
		PUB: "AAAA",
	}
	_, err := NewJWKFromMarshal(marshal, JWKMarshalOptions{}, JWKValidateOptions{})
	if !errors.Is(err, ErrUnsupportedKey) {
		t.Fatalf("AKP keys should be unsupported. %s", err)
	}
}

package jwkset

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"reflect"
	"slices"
	"testing"
)

const (
	ecdhX25519D   = "iQCZajCYjcS3WacLOuX9OAwUqADFdwOMlv69Oyt4Erc"
	ecdhX25519X   = "dKnZoQtBYcCQ2oWeGvU52zjCnKB7XeU5xiD7NjRnVCo"
	ecdsaP256D    = "GpanYiHB-TeCKFmfAwqzIJVhziUH6QX77obHwDPERGo"
	ecdsaP256X    = "IZrURsAt0DcSytZRCBQ4SjCcbIhLLQvg53uSkRdETZ4"
	ecdsaP256Y    = "Uy2iBhx7jMXB4n8fPASCOaNjnUPd8C1toVwytGeAEdU"
	ecdsaP384D    = "P0mnrdElxUwAOcYeRlEz6uUNM6v_Bj4iBB4qxfEQ0xpKiAI5wM1lhzyoXibfWRHo"
	ecdsaP384X    = "qL8wKJLZT5qowOGc8FMYqMWurcdVL15VxHqYV5JmJYj0EjBiPv14iwUrnhEEHVS9"
	ecdsaP384Y    = "5qSWUmTjYNREUNCjDyAxu-ymHUGOtnEzO2z_pxtl5vd4W5Eb_9QcK9E9z3G3Xxjp"
	ecdsaP521D    = "AZQCR6TJTodh-iJtUxLqQsPTJ4y8eob2QYRKAdo_dfYofYkT9XvpSCDZAQzUSxjpxk9Gdgllot_44y14l4Y0eXP0"
	ecdsaP521X    = "AToMhlpxuo51_edtiBEGla-cRsvxbsDFSKLtOdhqDS9raVEsvGHFvs18Ft-66tFj5qQwuWt0kLxUZ1bK-rccUs5E"
	ecdsaP521Y    = "ACH57f11RPlibY_THfimCzB_XJIl-dbTr0JPIlqkh3fyJ5qgBn5d7rrvm7skAJZPksLR9pIsQs_0xI2du20l-yz9"
	eddsaPrivate  = "5hT6NTzNJyUCaG7mqtq2ru0EsA2z5SwnnkP0pBycP64"
	eddsaPublic   = "VYk14QSFla7FKnL_okf6TqLIyV2X6DPaDi26UpAMVnM"
	hmacSecret    = "myHMACSecret"
	invalidB64URL = "&"
	myKeyID       = "my-key-id"
	rsa2048D      = "cNNmGwtIladiUlF9v4774vjflIMQvrr-AV-_tHjXK59PY2k4b2HvpKXAoOTn4FAR8fuEeYuMRA-cky5KpBvyXdTxCpPFjI-ZS7QFiTyKk5TmJh73g--ZvyAjjUmsJhL_A02zUD8N2cEP4dKmffSdhe4JO-HVuIHKQCF6TJ_IrrP7IkA5Kji2DZR9_xPiBEele_RkB74TykrClkbXZ-fASt-gdO3e058__j0Ou5LYnzxcnA0vkxarIdqszZ3rHxI2MtqaNobKGJ6R3i9CmjxRKlBw-cDOnFz_L1v7P2QL9szxuGSYCCbKE7d04zc-7GqissY_SRdKM4cJ66SJxin6AQ"
	rsa2048DP     = "AV-vUYbJgrfbtLEc8i4N8k__BsFyiN3OjkqqqjgxJIYViOZPa7QMPwSbqhGTKJE8EzjkJw"
	rsa2048DQ     = "s-ehKBdb1qBJ8b06TOt1u6VK2AqWR_nhXPLhdnqXbHcvWGNv54wI_C0VU8Wt3SA3Jm1h"
	rsa2048E      = "AQAB"
	rsa2048N      = "mE4elfuO41dIwsjUJllqwIsNcr_pvHjnXHColxtL6wwrkcwJ8AOfaW5QJ0KuctXq2EvtkUESZLNKyA4xijsF7XtuEedLgHQheubXOp2YddCTuSiGEqRpWnYaJWDe05PzcWCNAGkXvsWL2Cz-jnjU1VCCnZDwBF5N5sNSXovfm5KVeEGZ1PwkDIc2XHGpjora37CQGh3KboqLDwwF5iRi5M1gTbW_VaGi05jv1fchRhs_6WlcUMJAUJsHLGiMgyj-XirjN3u3zGLFzuM1NkRp9eNijghq3fjkBPFCsGfPnryLwxjs6ZPg98ipFcJUwoqUk1hzOa_iJvAx-nDwnZSEFw"
	rsa2048P      = "AaGvyuF5RegGs6CbARhJhmUdWM_Ye-0M7hyqeEEKKwClJ1ExiJxAKolv6DvtNipXTdZwPw"
	rsa2048Q      = "AcQEclDgR23sTFZHzYka_wKAwC4QPHttlOSt0WAGau3PW5WPaVugh8FndYHGxzi1abU4GQ"
	rsa2048QI     = "DOMVnjENDseMasjhWwfbVSasID0254_t4REMTnoqcfV7m9iBpCT2OjO1AHOSgZc0zkm8"
	rsa2048OthD1  = "ATNJ2PNpn3NXTTtb7TYBcgQZN8jYCwKdKFhzTsLduqaHqjH5-p5okeISJ8osVaRJtJhqIQ"
	rsa2048OthR1  = "A8mD0s9gHYp108OTdGoSJECefSQ7ND0IK6XUzlXVFLU-qmQf5w94JAT6v4X9uuShzdd2SQ"
	rsa2048OthT1  = "AWj6bdr0udGInXeU0mDScIxa84-f2QFBSnbWZjwo6qDqPmk11GNbtOId3WiUAlmloZwWxg"
	rsa2048OthD2  = "AZmpHHucdyCmzCFUO82u9cre3D7lC2dCO0mBi3n1oTilPY7zngl-ZW7DshPtu5DAjiOy5w"
	rsa2048OthR2  = "A5RHuzHITMonYBSxMb0MCyoOcXAUXA3-StaIfxmij3Zc5H06QfA5lZPCdvDf8Jwcrquejw"
	rsa2048OthT2  = "t48pBgBi-seV7vh9tgFw64oiIyw7auLuHRYnUEIN7wHGmSsPl5rUrip3Pe9UKqfNdfJ8"
	rsa2048OthD3  = "AUyP-XN0Gg0GuxL8rDQxthUpUBYM9izNyJ8uX5Bgm1mPGRtkN3qwxYUUTbAeX8lPoEZC_w"
	rsa2048OthR3  = "A-Zy7gnYivX7bW0ZH2GbbZSXoMPcoehJVlBqYJi9v4Am33A8dC71varbLEC8k89Y7Mb75w"
	rsa2048OthT3  = "AssFXSpsj1ZFVjZ_tsJ2yePXdjdgQ-Wj59BcfKpzgJ6YuSEhf6kW4kbMZQULiSeNlckiYw"
)

func TestMarshalECDH(t *testing.T) {
	checkMarshal := func(marshal JWKMarshal, private bool) {
		if marshal.ALG != "" {
			t.Fatal(`Marshaled key parameter "alg" should be empty when not set.`)
		}
		if marshal.CRV != CrvX25519 {
			t.Fatal(`Marshaled key parameter "crv" does not match original key.`)
		}
		if private {
			if marshal.D != ecdhX25519D {
				t.Fatal(`Marshaled key parameter "d" does not match original key.`)
			}
		} else {
			if marshal.D != "" {
				t.Fatal("The public key should not have private members.")
			}
		}
		if marshal.KTY != KtyOKP {
			t.Fatal(`Marshaled key parameter "kty" does not match original key.`)
		}
		if marshal.X != ecdhX25519X {
			t.Fatal(`Marshaled key parameter "x" does not match original key.`)
		}
	}
	private := makeECDHX25519Private(t)

	options := JWKOptions{}
	jwk, err := NewJWKFromKey(private, options)
	if err != nil {
		t.Fatalf("Failed to marshal key with correct options. %s", err)
	}
	checkMarshal(jwk.MarshalPublic(), false)
	checkMarshal(jwk.MarshalPrivate(), true)

	jwk, err = NewJWKFromKey(private.Public(), options)
	if err != nil {
		t.Fatalf("Failed to marshal key with correct options. %s", err)
	}
	checkMarshal(jwk.MarshalPublic(), false)
	checkMarshal(jwk.MarshalPrivate(), false)
}

func TestUnmarshalECDH(t *testing.T) {
	private := makeECDHX25519Private(t)

	marshal := JWKMarshal{
		CRV: CrvX25519,
		D:   ecdhX25519D,
		KID: myKeyID,
		KTY: KtyOKP,
		X:   ecdhX25519X,
	}

	marshalOptions := JWKMarshalOptions{}
	jwk, err := NewJWKFromMarshal(marshal, marshalOptions, JWKValidateOptions{})
	if err != nil {
		t.Fatalf("Failed to unmarshal key with correct options. %s", err)
	}
	if !bytes.Equal(jwk.Key().(*ecdh.PublicKey).Bytes(), private.Public().(*ecdh.PublicKey).Bytes()) {
		t.Fatalf("Unmarshaled key does not match original key.")
	}

	marshalOptions.Private = true
	jwk, err = NewJWKFromMarshal(marshal, marshalOptions, JWKValidateOptions{})
	if err != nil {
		t.Fatalf("Failed to unmarshal key with correct options. %s", err)
	}
	if !bytes.Equal(private.Bytes(), jwk.Key().(*ecdh.PrivateKey).Bytes()) {
		t.Fatalf("Unmarshaled key does not match original key.")
	}
	if jwk.MarshalPublic().KID != myKeyID {
		t.Fatalf("Unmarshaled key ID does not match original key ID.")
	}

	marshal.D = invalidB64URL
	_, err = NewJWKFromMarshal(marshal, marshalOptions, JWKValidateOptions{})
	if err == nil {
		t.Fatalf(`Should get error when parameter "d" is invalid raw Base64URL. %s`, err)
	}

	marshal.X = ""
	_, err = NewJWKFromMarshal(marshal, marshalOptions, JWKValidateOptions{})
	if !errors.Is(err, ErrKeyUnmarshalParameter) {
		t.Fatalf(`Should get ErrKeyUnmarshalParameter when parameter "x" is empty. %s`, err)
	}

	marshal.X = invalidB64URL
	_, err = NewJWKFromMarshal(marshal, marshalOptions, JWKValidateOptions{})
	if err == nil {
		t.Fatalf(`Should get error when parameter "x" is invalid raw Base64URL. %s`, err)
	}

	marshal.CRV = ""
	_, err = NewJWKFromMarshal(marshal, marshalOptions, JWKValidateOptions{})
	if !errors.Is(err, ErrKeyUnmarshalParameter) {
		t.Fatalf(`Should get ErrKeyUnmarshalParameter when parameter "crv" is empty. %s`, err)
	}
	marshal.CRV = CrvX25519

	invalidSize := base64.RawURLEncoding.EncodeToString([]byte("invalidSize"))
	marshal.X = invalidSize
	marshal.D = ecdhX25519D
	_, err = NewJWKFromMarshal(marshal, marshalOptions, JWKValidateOptions{})
	if !errors.Is(err, ErrKeyUnmarshalParameter) {
		t.Fatalf(`Should get ErrKeyUnmarshalParameter when parameter "x" is invalid size. %s`, err)
	}
	marshal.X = ecdhX25519X

	marshal.D = invalidSize
	_, err = NewJWKFromMarshal(marshal, marshalOptions, JWKValidateOptions{})
	if !errors.Is(err, ErrKeyUnmarshalParameter) {
		t.Fatalf(`Should get ErrKeyUnmarshalParameter when parameter "d" is invalid size. %s`, err)
	}
}

func TestMarshalECDHNIST(t *testing.T) {
	tests := []struct {
		name  string
		ecdsa func(t *testing.T) *ecdsa.PrivateKey
		crv   Crv
		d     string
		x     string
		y     string
	}{
		{name: "P-256", ecdsa: makeECDSAP256, crv: CrvP256, d: ecdsaP256D, x: ecdsaP256X, y: ecdsaP256Y},
		{name: "P-384", ecdsa: makeECDSAP384, crv: CrvP384, d: ecdsaP384D, x: ecdsaP384X, y: ecdsaP384Y},
		{name: "P-521", ecdsa: makeECDSAP521, crv: CrvP521, d: ecdsaP521D, x: ecdsaP521X, y: ecdsaP521Y},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ecdsaPrivate := tt.ecdsa(t)
			private, err := ecdsaPrivate.ECDH()
			if err != nil {
				t.Fatalf("Failed to convert ECDSA key to ECDH. %s", err)
			}

			// An ECDH key on a NIST curve should marshal exactly like the equivalent ECDSA key.
			jwk, err := NewJWKFromKey(private, JWKOptions{})
			if err != nil {
				t.Fatalf("Failed to marshal key with correct options. %s", err)
			}
			marshal := jwk.MarshalPrivate()
			if marshal.KTY != KtyEC || marshal.CRV != tt.crv || marshal.X != tt.x || marshal.Y != tt.y || marshal.D != tt.d {
				t.Fatalf("Marshaled ECDH key does not match the ECDSA equivalent. %+v", marshal)
			}

			jwk, err = NewJWKFromKey(private.PublicKey(), JWKOptions{})
			if err != nil {
				t.Fatalf("Failed to marshal key with correct options. %s", err)
			}
			public := jwk.MarshalPrivate()
			if public.KTY != KtyEC || public.CRV != tt.crv || public.X != tt.x || public.Y != tt.y || public.D != "" {
				t.Fatalf("Marshaled ECDH public key does not match the ECDSA equivalent. %+v", public)
			}

			// EC JWKs unmarshal as ECDSA keys.
			jwk, err = NewJWKFromMarshal(marshal, JWKMarshalOptions{Private: true}, JWKValidateOptions{})
			if err != nil {
				t.Fatalf("Failed to unmarshal key with correct options. %s", err)
			}
			unmarshaled, ok := jwk.Key().(*ecdsa.PrivateKey)
			if !ok || !unmarshaled.Equal(ecdsaPrivate) {
				t.Fatalf("Unmarshaled key does not match original key.")
			}
		})
	}
}

func TestMarshalECDHInvalidKey(t *testing.T) {
	tests := []struct {
		name string
		key  any
	}{
		{name: "nil public key", key: (*ecdh.PublicKey)(nil)},
		{name: "zero value public key", key: &ecdh.PublicKey{}},
		{name: "nil private key", key: (*ecdh.PrivateKey)(nil)},
		{name: "zero value private key", key: &ecdh.PrivateKey{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := NewJWKFromKey(tt.key, JWKOptions{})
			if !errors.Is(err, ErrInvalidKey) {
				t.Fatalf("Should get ErrInvalidKey for a nil or zero value ECDH key. %s", err)
			}
		})
	}
}

func TestMarshalECDSA(t *testing.T) {
	keyOps := []KeyOp{KeyOpSign, KeyOpVerify}
	checkMarshal := func(marshal JWKMarshal, private bool) {
		if marshal.ALG != AlgES512 {
			t.Fatal(`Marshaled parameter "alg" does not match original key.`)
		}
		if marshal.KID != myKeyID {
			t.Fatal(`Marshaled parameter "kid" does not match original key.`)
		}
		if !slices.Equal(marshal.KEYOPS, keyOps) {
			t.Fatal(`Marshaled parameter "key_ops" does not match original key.`)
		}
		if marshal.USE != UseSig {
			t.Fatal(`Marshaled parameter "use" does not match original key.`)
		}
		if marshal.CRV != CrvP521 {
			t.Fatal(`Marshaled parameter "crv" does not match original key.`)
		}
		if private {
			if marshal.D != ecdsaP521D {
				t.Fatal(`Marshaled parameter "d" does not match original key.`)
			}
		} else {
			if marshal.D != "" {
				t.Fatal("The public key should not have private members.")
			}
		}
		if marshal.KTY != KtyEC {
			t.Fatal(`Marshaled parameter "kty" does not match original key.`)
		}
		if marshal.X != ecdsaP521X {
			t.Fatal(`Marshaled parameter "x" does not match original key.`)
		}
		if marshal.Y != ecdsaP521Y {
			t.Fatal(`Marshaled parameter "y" does not match original key.`)
		}
	}
	private := makeECDSAP521(t)

	metadata := JWKMetadataOptions{
		ALG:    AlgES512,
		KID:    myKeyID,
		KEYOPS: keyOps,
		USE:    UseSig,
	}
	options := JWKOptions{
		Metadata: metadata,
	}
	jwk := newJWK(t, private, options)

	checkMarshal(jwk.MarshalPublic(), false)
	checkMarshal(jwk.MarshalPrivate(), true)

	jwk = newJWK(t, private.Public(), options)
	checkMarshal(jwk.MarshalPublic(), false)
	checkMarshal(jwk.MarshalPrivate(), false)
}

func TestUnmarshalECDSA(t *testing.T) {
	checkUnmarshal := func(jwk JWK, options JWKMarshalOptions, original *ecdsa.PrivateKey) {
		if options.Private {
			private, ok := jwk.Key().(*ecdsa.PrivateKey)
			if !ok || !private.Equal(original) {
				t.Fatal("Unmarshaled private key does not match original key.")
			}
			return
		}
		public, ok := jwk.Key().(*ecdsa.PublicKey)
		if !ok || !public.Equal(&original.PublicKey) {
			t.Fatal("Unmarshaled public key does not match original key.")
		}
	}

	marshal := JWKMarshal{
		CRV: CrvP256,
		D:   ecdsaP256D,
		KTY: KtyEC,
		X:   ecdsaP256X,
		Y:   ecdsaP256Y,
	}

	key := makeECDSAP256(t)
	marshalOptions := JWKMarshalOptions{}
	jwk := newJWKFromMarshal(t, marshal, marshalOptions)
	checkUnmarshal(jwk, marshalOptions, key)

	marshalOptions.Private = true
	jwk = newJWKFromMarshal(t, marshal, marshalOptions)
	checkUnmarshal(jwk, marshalOptions, key)

	key = makeECDSAP384(t)
	marshal.CRV = CrvP384
	marshal.D = ecdsaP384D
	marshal.X = ecdsaP384X
	marshal.Y = ecdsaP384Y
	jwk = newJWKFromMarshal(t, marshal, marshalOptions)
	checkUnmarshal(jwk, marshalOptions, key)

	key = makeECDSAP521(t)
	marshal.CRV = CrvP521
	marshal.D = ecdsaP521D
	marshal.X = ecdsaP521X
	marshal.Y = ecdsaP521Y
	jwk = newJWKFromMarshal(t, marshal, marshalOptions)
	checkUnmarshal(jwk, marshalOptions, key)

	marshal.CRV = ""
	_, err := NewJWKFromMarshal(marshal, marshalOptions, JWKValidateOptions{})
	if !errors.Is(err, ErrKeyUnmarshalParameter) {
		t.Fatalf(`Should get ErrKeyUnmarshalParameter when parameter "crv" is empty. %s`, err)
	}

	marshal.CRV = "invalid"
	_, err = NewJWKFromMarshal(marshal, marshalOptions, JWKValidateOptions{})
	if !errors.Is(err, ErrKeyUnmarshalParameter) {
		t.Fatalf(`Should get ErrKeyUnmarshalParameter when parameter "crv" is invalid. %s`, err)
	}
	marshal.CRV = CrvP521

	marshal.D = invalidB64URL
	_, err = NewJWKFromMarshal(marshal, marshalOptions, JWKValidateOptions{})
	if err == nil {
		t.Fatalf(`Should get error when parameter "d" is invalid raw Base64 URL. %s`, err)
	}
	marshal.D = ecdsaP521D

	marshal.X = invalidB64URL
	_, err = NewJWKFromMarshal(marshal, marshalOptions, JWKValidateOptions{})
	if err == nil {
		t.Fatalf(`Should get error when parameter "x" is invalid raw Base64 URL. %s`, err)
	}
	marshal.X = ecdsaP521X

	marshal.Y = invalidB64URL
	_, err = NewJWKFromMarshal(marshal, marshalOptions, JWKValidateOptions{})
	if err == nil {
		t.Fatalf(`Should get error when parameter "y" is invalid raw Base64 URL. %s`, err)
	}
	marshal.Y = ecdsaP521Y
}

func TestMarshalECDSAInvalid(t *testing.T) {
	// Invalid Go keys can only be built through the deprecated fields.
	_, err := NewJWKFromKey(&ecdsa.PublicKey{
		Curve: elliptic.P256(),
		X:     new(big.Int).Lsh(big.NewInt(1), 300), //nolint:staticcheck // An invalid key.
		Y:     big.NewInt(2),                        //nolint:staticcheck // An invalid key.
	}, JWKOptions{})
	if !errors.Is(err, ErrInvalidKey) {
		t.Fatalf(`Should get ErrInvalidKey when parameter "x" is too large for the curve. %s`, err)
	}

	private := makeECDSAP256(t)
	public := private.PublicKey
	public.Y = new(big.Int).Add(public.Y, big.NewInt(1)) //nolint:staticcheck // An invalid key.
	_, err = NewJWKFromKey(&public, JWKOptions{})
	if !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("Should get ErrInvalidKey when the point is not on the curve. %s", err)
	}

	_, err = NewJWKFromKey(&ecdsa.PublicKey{}, JWKOptions{})
	if !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("Should get ErrInvalidKey when the curve is nil. %s", err)
	}

	private = makeECDSAP256(t)
	private.D = private.PublicKey.Curve.Params().N //nolint:staticcheck // An invalid key.
	_, err = NewJWKFromKey(private, JWKOptions{})
	if !errors.Is(err, ErrInvalidKey) {
		t.Fatalf(`Should get ErrInvalidKey when parameter "d" is not less than the curve order. %s`, err)
	}

	private = makeECDSAP256(t)
	private.D = nil //nolint:staticcheck // An invalid key.
	_, err = NewJWKFromKey(private, JWKOptions{})
	if !errors.Is(err, ErrInvalidKey) {
		t.Fatalf(`Should get ErrInvalidKey when parameter "d" is nil. %s`, err)
	}
}

func TestUnmarshalECDSAInvalid(t *testing.T) {
	appendByte := func(s string) string {
		raw, err := base64.RawURLEncoding.DecodeString(s)
		if err != nil {
			t.Fatalf("Failed to decode Base64URL test constant. %s", err)
		}
		return base64.RawURLEncoding.EncodeToString(append(raw, 0xFF))
	}
	plusOne := func(s string) string {
		raw, err := base64.RawURLEncoding.DecodeString(s)
		if err != nil {
			t.Fatalf("Failed to decode Base64URL test constant. %s", err)
		}
		i := new(big.Int).SetBytes(raw)
		i.Add(i, big.NewInt(1))
		b := make([]byte, len(raw))
		i.FillBytes(b)
		return base64.RawURLEncoding.EncodeToString(b)
	}

	marshalOptions := JWKMarshalOptions{
		Private: true,
	}
	valid := JWKMarshal{
		CRV: CrvP256,
		D:   ecdsaP256D,
		KTY: KtyEC,
		X:   ecdsaP256X,
		Y:   ecdsaP256Y,
	}

	marshal := valid
	marshal.X = appendByte(marshal.X)
	_, err := NewJWKFromMarshal(marshal, marshalOptions, JWKValidateOptions{})
	if !errors.Is(err, ErrKeyUnmarshalParameter) || !errors.Is(err, ErrInvalidKey) {
		t.Fatalf(`Should get ErrInvalidKey when parameter "x" is too large for the curve. %s`, err)
	}

	marshal = valid
	marshal.Y = appendByte(marshal.Y)
	_, err = NewJWKFromMarshal(marshal, marshalOptions, JWKValidateOptions{})
	if !errors.Is(err, ErrInvalidKey) {
		t.Fatalf(`Should get ErrInvalidKey when parameter "y" is too large for the curve. %s`, err)
	}

	marshal = valid
	marshal.Y = plusOne(marshal.Y)
	_, err = NewJWKFromMarshal(marshal, marshalOptions, JWKValidateOptions{})
	if !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("Should get ErrInvalidKey when the point is not on the curve. %s", err)
	}

	marshal = valid
	marshal.D = appendByte(marshal.D)
	_, err = NewJWKFromMarshal(marshal, marshalOptions, JWKValidateOptions{})
	if !errors.Is(err, ErrInvalidKey) {
		t.Fatalf(`Should get ErrInvalidKey when parameter "d" is too large for the curve. %s`, err)
	}

	marshal = valid
	marshal.D = base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	_, err = NewJWKFromMarshal(marshal, marshalOptions, JWKValidateOptions{})
	if !errors.Is(err, ErrInvalidKey) {
		t.Fatalf(`Should get ErrInvalidKey when parameter "d" is zero. %s`, err)
	}
}

func TestMarshalEdDSA(t *testing.T) {
	checkJWK := func(marshal JWKMarshal, private bool) {
		if marshal.ALG != AlgEd25519 {
			t.Fatal(`Marshaled key parameter "alg" does not match original key.`)
		}
		if marshal.CRV != CrvEd25519 {
			t.Fatal(`Marshaled key parameter "crv" does not match original key.`)
		}
		if private {
			if marshal.D != eddsaPrivate {
				t.Fatal(`Marshaled key parameter "d" does not match original key.`)
			}
		} else {
			if marshal.D != "" {
				t.Fatal("The public key should not have private members.")
			}
		}
		if marshal.KTY != KtyOKP {
			t.Fatal(`Marshaled key parameter "kty" does not match original key.`)
		}
		if marshal.X != eddsaPublic {
			t.Fatal(`Marshaled key parameter "x" does not match original key.`)
		}
	}
	private := makeEdDSA(t)

	options := JWKOptions{}
	jwk, err := NewJWKFromKey(private, options)
	if err != nil {
		t.Fatalf("Failed to marshal key with correct options. %s", err)
	}
	checkJWK(jwk.MarshalPublic(), false)
	checkJWK(jwk.MarshalPrivate(), true)

	jwk, err = NewJWKFromKey(private.Public(), options)
	if err != nil {
		t.Fatalf("Failed to marshal key with correct options. %s", err)
	}
	checkJWK(jwk.MarshalPublic(), false)
	checkJWK(jwk.MarshalPrivate(), false)
}

func TestMarshalEdDSAInvalid(t *testing.T) {
	for _, l := range []int{0, 3, 31, 40, 63, 65} {
		_, err := NewJWKFromKey(ed25519.PrivateKey(make([]byte, l)), JWKOptions{})
		if !errors.Is(err, ErrInvalidKey) {
			t.Fatalf("Should get ErrInvalidKey for a %d byte Ed25519 private key. %s", l, err)
		}
	}
	for _, l := range []int{0, 3, 31, 33, 64} {
		_, err := NewJWKFromKey(ed25519.PublicKey(make([]byte, l)), JWKOptions{})
		if !errors.Is(err, ErrInvalidKey) {
			t.Fatalf("Should get ErrInvalidKey for a %d byte Ed25519 public key. %s", l, err)
		}
	}
}

func TestUnmarshalEdDSA(t *testing.T) {
	private := makeEdDSA(t)

	marshal := JWKMarshal{
		ALG: AlgEdDSA,
		CRV: CrvEd25519,
		D:   eddsaPrivate,
		KID: myKeyID,
		KTY: KtyOKP,
		X:   eddsaPublic,
	}

	marshalOptions := JWKMarshalOptions{}
	jwk, err := NewJWKFromMarshal(marshal, marshalOptions, JWKValidateOptions{})
	if err != nil {
		t.Fatalf("Failed to unmarshal key with correct options. %s", err)
	}
	if !bytes.Equal(jwk.Key().(ed25519.PublicKey), private.Public().(ed25519.PublicKey)) {
		t.Fatalf("Unmarshaled key does not match original key.")
	}

	marshalOptions.Private = true
	jwk, err = NewJWKFromMarshal(marshal, marshalOptions, JWKValidateOptions{})
	if err != nil {
		t.Fatalf("Failed to unmarshal key with correct options. %s", err)
	}
	if !bytes.Equal(private, jwk.Key().(ed25519.PrivateKey)) {
		t.Fatalf("Unmarshaled key does not match original key.")
	}
	if jwk.MarshalPublic().KID != myKeyID {
		t.Fatalf("Unmarshaled key ID does not match original key ID.")
	}

	marshal.D = invalidB64URL
	_, err = NewJWKFromMarshal(marshal, marshalOptions, JWKValidateOptions{})
	if err == nil {
		t.Fatalf(`Should get error when parameter "d" is invalid raw Base64URL. %s`, err)
	}

	marshal.X = ""
	_, err = NewJWKFromMarshal(marshal, marshalOptions, JWKValidateOptions{})
	if !errors.Is(err, ErrKeyUnmarshalParameter) {
		t.Fatalf(`Should get ErrKeyUnmarshalParameter when parameter "x" is empty. %s`, err)
	}

	marshal.X = invalidB64URL
	_, err = NewJWKFromMarshal(marshal, marshalOptions, JWKValidateOptions{})
	if err == nil {
		t.Fatalf(`Should get error when parameter "x" is invalid raw Base64URL. %s`, err)
	}

	marshal.CRV = ""
	_, err = NewJWKFromMarshal(marshal, marshalOptions, JWKValidateOptions{})
	if !errors.Is(err, ErrKeyUnmarshalParameter) {
		t.Fatalf(`Should get ErrKeyUnmarshalParameter when parameter "crv" is empty. %s`, err)
	}
	marshal.CRV = CrvEd25519

	invalidSize := base64.RawURLEncoding.EncodeToString([]byte("invalidSize"))
	marshal.X = invalidSize
	marshal.D = eddsaPrivate
	_, err = NewJWKFromMarshal(marshal, marshalOptions, JWKValidateOptions{})
	if !errors.Is(err, ErrKeyUnmarshalParameter) {
		t.Fatalf(`Should get ErrKeyUnmarshalParameter when parameter "x" is invalid size. %s`, err)
	}
	marshal.X = eddsaPublic

	marshal.D = invalidSize
	_, err = NewJWKFromMarshal(marshal, marshalOptions, JWKValidateOptions{})
	if !errors.Is(err, ErrKeyUnmarshalParameter) {
		t.Fatalf(`Should get ErrKeyUnmarshalParameter when parameter "d" is invalid size. %s`, err)
	}
}

func TestMarshalOct(t *testing.T) {
	key := []byte(hmacSecret)
	jwk, err := NewJWKFromKey(key, JWKOptions{Metadata: JWKMetadataOptions{ALG: AlgHS256, KID: myKeyID}})
	if err != nil {
		t.Fatalf("Failed to create a JWK from a symmetric key. %s", err)
	}

	public := jwk.MarshalPublic()
	if !reflect.DeepEqual(public, JWKMarshal{KTY: KtyOct, ALG: AlgHS256, KID: myKeyID}) {
		t.Fatalf("The public members of a symmetric key should only describe it. %+v", public)
	}
	if jwk.MarshalPrivate().K != base64.RawURLEncoding.EncodeToString(jwk.Key().([]byte)) {
		t.Fatalf("Unmarshaled key does not match original key.")
	}
	if jwk.MarshalPublic().KTY != KtyOct {
		t.Fatalf("Key type does not match original key.")
	}
}

func TestUnmarshalOct(t *testing.T) {
	marshal := JWKMarshal{
		K:   base64.RawURLEncoding.EncodeToString([]byte(hmacSecret)),
		KID: myKeyID,
		KTY: KtyOct,
	}

	options := JWKMarshalOptions{}
	_, err := NewJWKFromMarshal(marshal, options, JWKValidateOptions{})
	if !errors.Is(err, ErrOptions) {
		t.Fatalf("Symmetric key should be unsupported for given options. %s", err)
	}

	options.Private = true
	jwk, err := NewJWKFromMarshal(marshal, options, JWKValidateOptions{})
	if err != nil {
		t.Fatalf("Failed to unmarshal key with correct options. %s", err)
	}
	if !bytes.Equal([]byte(hmacSecret), jwk.Key().([]byte)) {
		t.Fatalf("Unmarshaled key does not match original key.")
	}
	if jwk.MarshalPublic().KID != myKeyID {
		t.Fatalf("Unmarshaled key ID does not match original key ID.")
	}

	marshal.K = ""
	_, err = NewJWKFromMarshal(marshal, options, JWKValidateOptions{})
	if !errors.Is(err, ErrKeyUnmarshalParameter) {
		t.Fatalf(`Should get ErrKeyUnmarshalParameter when parameter "k" is empty. %s`, err)
	}

	marshal.K = invalidB64URL
	_, err = NewJWKFromMarshal(marshal, options, JWKValidateOptions{})
	if err == nil {
		t.Fatalf(`Should get error when parameter "k" is invalid raw Base64URL. %s`, err)
	}
}

func TestOctEmpty(t *testing.T) {
	for name, key := range map[string][]byte{"Nil": nil, "Empty": {}} {
		t.Run(name, func(t *testing.T) {
			_, err := NewJWKFromKey(key, JWKOptions{})
			if !errors.Is(err, ErrInvalidKey) {
				t.Fatalf("Should get ErrInvalidKey. %v", err)
			}
		})
	}
	private := JWKMarshalOptions{Private: true}
	for name, k := range map[string]string{"Missing": "", "Padding": "="} {
		t.Run(name, func(t *testing.T) {
			_, err := NewJWKFromMarshal(JWKMarshal{KTY: KtyOct, K: k}, private, JWKValidateOptions{})
			if !errors.Is(err, ErrKeyUnmarshalParameter) {
				t.Fatalf("Should get ErrKeyUnmarshalParameter. %v", err)
			}
		})
	}
}

func TestMarshalRSA(t *testing.T) {
	private := makeRSA(t)
	checkMarshal := func(marshal JWKMarshal, private bool) {
		if marshal.E != rsa2048E {
			t.Fatal(`Marshal parameter "e" does not match original key.`)
		}
		if marshal.KTY != KtyRSA {
			t.Fatal(`Marshal parameter "kty" does not match original key.`)
		}
		if marshal.N != rsa2048N {
			t.Fatal(`Marshal parameter "n" does not match original key.`)
		}
		if private {
			if marshal.D != rsa2048D {
				t.Fatal(`Marshal parameter "d" does not match original key.`)
			}
			if marshal.DP != rsa2048DP {
				t.Fatal(`Marshal parameter "dp" does not match original key.`)
			}
			if marshal.DQ != rsa2048DQ {
				t.Fatal(`Marshal parameter "dq" does not match original key.`)
			}
			if marshal.P != rsa2048P {
				t.Fatal(`Marshal parameter "p" does not match original key.`)
			}
			if marshal.Q != rsa2048Q {
				t.Fatal(`Marshal parameter "q" does not match original key.`)
			}
			if marshal.QI != rsa2048QI {
				t.Fatal(`Marshal parameter "qi" does not match original key.`)
			}
			if len(marshal.OTH) != 3 {
				t.Fatal(`Marshal parameter "oth" does not match original key.`)
			}
			if marshal.OTH[0].D != rsa2048OthD1 {
				t.Fatal(`Marshal parameter "d" does not match original key's first multi-prime.`)
			}
			if marshal.OTH[0].R != rsa2048OthR1 {
				t.Fatal(`Marshal parameter "r" does not match original key's first multi-prime.`)
			}
			if marshal.OTH[0].T != rsa2048OthT1 {
				t.Fatal(`Marshal parameter "t" does not match original key's first multi-prime.`)
			}
			if marshal.OTH[1].D != rsa2048OthD2 {
				t.Fatal(`Marshal parameter "d" does not match original key's second multi-prime.`)
			}
			if marshal.OTH[1].R != rsa2048OthR2 {
				t.Fatal(`Marshal parameter "r" does not match original key's second multi-prime.`)
			}
			if marshal.OTH[1].T != rsa2048OthT2 {
				t.Fatal(`Marshal parameter "t" does not match original key's second multi-prime.`)
			}
			if marshal.OTH[2].D != rsa2048OthD3 {
				t.Fatal(`Marshal parameter "d" does not match original key's third multi-prime.`)
			}
			if marshal.OTH[2].R != rsa2048OthR3 {
				t.Fatal(`Marshal parameter "r" does not match original key's third multi-prime.`)
			}
			if marshal.OTH[2].T != rsa2048OthT3 {
				t.Fatal(`Marshal parameter "t" does not match original key's third multi-prime.`)
			}
		} else {
			if marshal.D != "" {
				t.Fatal(`Marshal parameter "d" should be empty.`)
			}
			if marshal.DP != "" {
				t.Fatal(`Marshal parameter "dp" should be empty.`)
			}
			if marshal.DQ != "" {
				t.Fatal(`Marshal parameter "dq" should be empty.`)
			}
			if marshal.P != "" {
				t.Fatal(`Marshal parameter "p" should be empty.`)
			}
			if marshal.Q != "" {
				t.Fatal(`Marshal parameter "q" should be empty.`)
			}
			if marshal.QI != "" {
				t.Fatal(`Marshal parameter "qi" should be empty.`)
			}
			if len(marshal.OTH) != 0 {
				t.Fatal(`Marshal parameter "oth" should be empty.`)
			}
		}
	}

	options := JWKOptions{}
	jwk, err := NewJWKFromKey(private, options)
	if err != nil {
		t.Fatalf("Failed to marshal key with correct options. %s", err)
	}
	checkMarshal(jwk.MarshalPublic(), false)
	checkMarshal(jwk.MarshalPrivate(), true)

	jwk, err = NewJWKFromKey(&jwk.Key().(*rsa.PrivateKey).PublicKey, options)
	if err != nil {
		t.Fatalf("Failed to marshal key with correct options. %s", err)
	}
	checkMarshal(jwk.MarshalPublic(), false)
	checkMarshal(jwk.MarshalPrivate(), false)
}

func TestMarshalRSAInvalid(t *testing.T) {
	options := JWKOptions{}

	private := makeRSA(t)
	precomputedMarshal := newJWK(t, private, options).MarshalPrivate()

	noPre := &rsa.PrivateKey{PublicKey: private.PublicKey, D: private.D, Primes: private.Primes}
	jwk := newJWK(t, noPre, options)
	if !reflect.DeepEqual(jwk.MarshalPrivate(), precomputedMarshal) {
		t.Fatal("Marshal of a key without precomputed values should match the precomputed key's marshal.")
	}
	if noPre.Precomputed.Dp != nil {
		t.Fatal("Marshalling should not mutate the given key by precomputing it.")
	}

	noD := &rsa.PrivateKey{PublicKey: private.PublicKey, Primes: private.Primes}
	_, err := NewJWKFromKey(noD, options)
	if !errors.Is(err, ErrInvalidKey) {
		t.Fatalf(`Should get ErrInvalidKey when parameter "d" is nil. %s`, err)
	}

	onePrime := &rsa.PrivateKey{PublicKey: private.PublicKey, D: private.D, Primes: private.Primes[:1]}
	_, err = NewJWKFromKey(onePrime, options)
	if !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("Should get ErrInvalidKey when the key has fewer than 2 primes. %s", err)
	}

	badPrimes := &rsa.PrivateKey{PublicKey: private.PublicKey, D: private.D, Primes: []*big.Int{big.NewInt(3), big.NewInt(5)}}
	_, err = NewJWKFromKey(badPrimes, options)
	if !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("Should get ErrInvalidKey when the primes do not multiply to the modulus. %s", err)
	}

	_, err = NewJWKFromKey(&rsa.PublicKey{E: 65537}, JWKOptions{})
	if !errors.Is(err, ErrInvalidKey) {
		t.Fatalf(`Should get ErrInvalidKey when parameter "n" is nil. %s`, err)
	}

	_, err = NewJWKFromKey(&rsa.PublicKey{N: private.N, E: 0}, JWKOptions{})
	if !errors.Is(err, ErrInvalidKey) {
		t.Fatalf(`Should get ErrInvalidKey when parameter "e" is out of range. %s`, err)
	}
}

func TestUnmarshalRSA(t *testing.T) {
	checkJWK := func(jwk JWK, options JWKMarshalOptions, original *rsa.PrivateKey) {
		var public *rsa.PublicKey
		var ok bool
		if options.Private {
			private, ok := jwk.Key().(*rsa.PrivateKey)
			if !ok {
				t.Fatal("Unmarshaled key should be a private key.")
			}
			if private.D.Cmp(original.D) != 0 {
				t.Fatal(`Unmarshaled key parameter "d" does not match original key.`)
			}
			if private.Primes[0].Cmp(original.Primes[0]) != 0 {
				t.Fatal(`Unmarshaled key parameter "p" does not match original key.`)
			}
			if private.Primes[1].Cmp(original.Primes[1]) != 0 {
				t.Fatal(`Unmarshaled key parameter "q" does not match original key.`)
			}
			if !private.Equal(original) {
				t.Fatal("Unmarshaled private key does not match original key.")
			}
			if !reflect.DeepEqual(newJWK(t, private, JWKOptions{}).MarshalPrivate().OTH, newJWK(t, original, JWKOptions{}).MarshalPrivate().OTH) {
				t.Fatal(`Unmarshaled key parameter "oth" does not match original key.`)
			}
			public = private.Public().(*rsa.PublicKey)
		} else {
			public, ok = jwk.Key().(*rsa.PublicKey)
			if !ok {
				t.Fatal("Unmarshaled key should be a public key.")
			}
		}
		if public.N.Cmp(original.N) != 0 {
			t.Fatal(`Unmarshaled key parameter "n" does not match original key.`)
		}
		if public.E != original.E {
			t.Fatal(`Unmarshaled key parameter "e" does not match original key.`)
		}
	}
	private := makeRSA(t)

	marshal := JWKMarshal{
		E:   rsa2048E,
		D:   rsa2048D,
		DP:  rsa2048DP,
		DQ:  rsa2048DQ,
		KTY: KtyRSA,
		N:   rsa2048N,
		P:   rsa2048P,
		Q:   rsa2048Q,
		QI:  rsa2048QI,
		OTH: []OtherPrime{
			{
				D: rsa2048OthD1,
				R: rsa2048OthR1,
				T: rsa2048OthT1,
			},
			{
				D: rsa2048OthD2,
				R: rsa2048OthR2,
				T: rsa2048OthT2,
			},
			{
				D: rsa2048OthD3,
				R: rsa2048OthR3,
				T: rsa2048OthT3,
			},
		},
	}

	marshalOptions := JWKMarshalOptions{}
	jwk, err := NewJWKFromMarshal(marshal, marshalOptions, JWKValidateOptions{})
	if err != nil {
		t.Fatalf("Failed to unmarshal key with correct options. %s", err)
	}
	checkJWK(jwk, marshalOptions, private)

	marshalOptions.Private = true
	jwk, err = NewJWKFromMarshal(marshal, marshalOptions, JWKValidateOptions{})
	if err != nil {
		t.Fatalf("Failed to unmarshal key with correct options. %s", err)
	}
	checkJWK(jwk, marshalOptions, private)

	marshal.N = ""
	_, err = NewJWKFromMarshal(marshal, marshalOptions, JWKValidateOptions{})
	if err == nil {
		t.Fatal(`Should get error when parameter "n" is empty.`)
	}

	marshal.N = invalidB64URL
	_, err = NewJWKFromMarshal(marshal, marshalOptions, JWKValidateOptions{})
	if err == nil {
		t.Fatalf(`Should get error when parameter "n" is invalid raw Base64 URL. %s`, err)
	}
	marshal.N = rsa2048N

	marshal.E = invalidB64URL
	_, err = NewJWKFromMarshal(marshal, marshalOptions, JWKValidateOptions{})
	if err == nil {
		t.Fatalf(`Should get error when parameter "e" is invalid raw Base64 URL. %s`, err)
	}
	marshal.E = rsa2048E

	marshal.D = invalidB64URL
	_, err = NewJWKFromMarshal(marshal, marshalOptions, JWKValidateOptions{})
	if err == nil {
		t.Fatalf(`Should get error when parameter "d" is invalid raw Base64 URL. %s`, err)
	}
	marshal.D = rsa2048D

	marshal.DP = invalidB64URL
	_, err = NewJWKFromMarshal(marshal, marshalOptions, JWKValidateOptions{})
	if err == nil {
		t.Fatalf(`Should get error when parameter "dp" is invalid raw Base64 URL. %s`, err)
	}
	marshal.DP = rsa2048DP

	marshal.DQ = invalidB64URL
	_, err = NewJWKFromMarshal(marshal, marshalOptions, JWKValidateOptions{})
	if err == nil {
		t.Fatalf(`Should get error when parameter "dq" is invalid raw Base64 URL. %s`, err)
	}
	marshal.DQ = rsa2048DQ

	marshal.P = invalidB64URL
	_, err = NewJWKFromMarshal(marshal, marshalOptions, JWKValidateOptions{})
	if err == nil {
		t.Fatalf(`Should get error when parameter "p" is invalid raw Base64 URL. %s`, err)
	}
	marshal.P = rsa2048P

	marshal.Q = invalidB64URL
	_, err = NewJWKFromMarshal(marshal, marshalOptions, JWKValidateOptions{})
	if err == nil {
		t.Fatalf(`Should get error when parameter "q" is invalid raw Base64 URL. %s`, err)
	}
	marshal.Q = rsa2048Q

	marshal.QI = invalidB64URL
	_, err = NewJWKFromMarshal(marshal, marshalOptions, JWKValidateOptions{})
	if err == nil {
		t.Fatalf(`Should get error when parameter "qi" is invalid raw Base64 URL. %s`, err)
	}
	marshal.QI = rsa2048QI

	marshal.OTH[0].D = ""
	_, err = NewJWKFromMarshal(marshal, marshalOptions, JWKValidateOptions{})
	if !errors.Is(err, ErrKeyUnmarshalParameter) {
		t.Fatalf(`Should get error when parameter "oth" "d" is empty. %s`, err)
	}

	marshal.OTH[0].D = invalidB64URL
	_, err = NewJWKFromMarshal(marshal, marshalOptions, JWKValidateOptions{})
	if err == nil {
		t.Fatalf(`Should get error when parameter "oth" "d"" is invalid raw Base64 URL. %s`, err)
	}
	marshal.OTH[0].D = rsa2048OthD1

	marshal.OTH[0].R = invalidB64URL
	_, err = NewJWKFromMarshal(marshal, marshalOptions, JWKValidateOptions{})
	if err == nil {
		t.Fatalf(`Should get error when parameter "oth" "r"" is invalid raw Base64 URL. %s`, err)
	}
	marshal.OTH[0].R = rsa2048OthR1

	marshal.OTH[0].T = invalidB64URL
	_, err = NewJWKFromMarshal(marshal, marshalOptions, JWKValidateOptions{})
	if err == nil {
		t.Fatalf(`Should get error when parameter "oth" "t"" is invalid raw Base64 URL. %s`, err)
	}
	marshal.OTH[0].T = rsa2048OthT1
}

func TestMarshalUnsupported(t *testing.T) {
	_, err := NewJWKFromMarshal(JWKMarshal{}, JWKMarshalOptions{}, JWKValidateOptions{})
	if !errors.Is(err, ErrUnsupportedKey) {
		t.Fatalf("Unsupported key type should be unsupported for given options. %s", err)
	}
}

func TestUnmarshalUnsupported(t *testing.T) {
	marshal := JWKMarshal{
		KTY: "unsupported",
	}

	marshalOptions := JWKMarshalOptions{}
	_, err := NewJWKFromMarshal(marshal, marshalOptions, JWKValidateOptions{})
	if !errors.Is(err, ErrUnsupportedKey) {
		t.Fatalf("Unsupported key type should return ErrUnsupportedKey. %s", err)
	}
}

func TestJWKSMarshalJWKSlice(t *testing.T) {
	set := JWKSMarshal{
		Keys: []JWKMarshal{
			{KTY: "urn:example:future-kty", KID: "unknown-kty"},
			{KTY: KtyOKP, CRV: CrvEd448, KID: "unsupported-curve", X: eddsaPublic},
			{KTY: KtyOKP, CRV: CrvEd25519, KID: "supported", X: eddsaPublic},
			{KTY: KtyOKP, CRV: CrvEd25519, X: "not base64url!"},
			{KTY: KtyOKP, CRV: CrvEd25519, KID: "missing-x"},
		},
	}

	keys, err := set.JWKSlice(JWKMarshalOptions{}, JWKValidateOptions{})
	if len(keys) != 1 || keys[0].MarshalPublic().KID != "supported" {
		t.Fatalf("Expected only the supported key, got %d keys.", len(keys))
	}
	if !errors.Is(err, ErrSkippedKey) {
		t.Fatalf("Expected ErrSkippedKey. %v", err)
	}
	skipped, ok := errors.AsType[*SkippedKeysError](err)
	if !ok {
		t.Fatalf("Expected a *SkippedKeysError. %T", err)
	}
	expected := map[int]struct {
		kid         string
		unsupported bool
	}{
		0: {kid: "unknown-kty", unsupported: true},
		1: {kid: "unsupported-curve", unsupported: true},
		3: {kid: "", unsupported: false},
		4: {kid: "missing-x", unsupported: false},
	}
	if len(skipped.Keys) != len(expected) {
		t.Fatalf("Expected %d skipped keys, got %d.", len(expected), len(skipped.Keys))
	}
	for _, k := range skipped.Keys {
		want, ok := expected[k.Index]
		if !ok {
			t.Fatalf("Unexpected skipped index %d.", k.Index)
		}
		if k.KID != want.kid {
			t.Fatalf("Index %d: expected kid %q, got %q.", k.Index, want.kid, k.KID)
		}
		if errors.Is(k.Err, ErrUnsupportedKey) != want.unsupported {
			t.Fatalf("Index %d: ErrUnsupportedKey should be %t. %s", k.Index, want.unsupported, k.Err)
		}
	}

	store, err := set.ToSet(JWKMarshalOptions{}, JWKValidateOptions{})
	if !errors.Is(err, ErrSkippedKey) {
		t.Fatalf("Expected ErrSkippedKey from ToSet. %v", err)
	}
	all, _ := store.KeyReadAll(context.Background())
	if len(all) != 1 || all[0].MarshalPublic().KID != "supported" {
		t.Fatalf("Expected only the supported key in the set, got %d keys.", len(all))
	}

	keys, err = JWKSMarshal{Keys: set.Keys[2:3]}.JWKSlice(JWKMarshalOptions{}, JWKValidateOptions{})
	if err != nil || len(keys) != 1 {
		t.Fatalf("A set with no skipped keys should return no error. %v", err)
	}
}

func TestJWKSMarshalJSONEmpty(t *testing.T) {
	for name, jwks := range map[string]JWKSMarshal{
		"Nil":   {},
		"Empty": {Keys: []JWKMarshal{}},
	} {
		t.Run(name, func(t *testing.T) {
			raw, err := json.Marshal(jwks)
			if err != nil {
				t.Fatalf("Failed to marshal. %s", err)
			}
			if string(raw) != `{"keys":[]}` {
				t.Fatalf("Expected an empty keys array, got %s.", raw)
			}
		})
	}
}

func makeECDHX25519Private(t *testing.T) *ecdh.PrivateKey {
	d, err := base64.RawURLEncoding.DecodeString(ecdhX25519D)
	if err != nil {
		t.Fatalf("Failed to decode private key. %s", err)
	}
	private, err := ecdh.X25519().NewPrivateKey(d)
	if err != nil {
		t.Fatalf("Failed to create private key. %s", err)
	}
	return private
}

func makeECDSAP256(t *testing.T) *ecdsa.PrivateKey {
	return makeECDSA(t, elliptic.P256(), ecdsaP256D, ecdsaP256X, ecdsaP256Y)
}

func makeECDSAP384(t *testing.T) *ecdsa.PrivateKey {
	return makeECDSA(t, elliptic.P384(), ecdsaP384D, ecdsaP384X, ecdsaP384Y)
}

func makeECDSAP521(t *testing.T) *ecdsa.PrivateKey {
	return makeECDSA(t, elliptic.P521(), ecdsaP521D, ecdsaP521X, ecdsaP521Y)
}

func makeECDSA(t *testing.T, curve elliptic.Curve, d, x, y string) *ecdsa.PrivateKey {
	private, err := ecdsa.ParseRawPrivateKey(curve, b64Bytes(t, d))
	if err != nil {
		t.Fatalf("Failed to parse private key. %s", err)
	}
	point, err := private.PublicKey.Bytes()
	if err != nil {
		t.Fatalf("Failed to encode public key. %s", err)
	}
	want := append(append([]byte{4}, b64Bytes(t, x)...), b64Bytes(t, y)...)
	if !bytes.Equal(point, want) {
		t.Fatal("The fixture's public key does not match its private key.")
	}
	return private
}

func makeEdDSA(t *testing.T) ed25519.PrivateKey {
	privateBytes, err := base64.RawURLEncoding.DecodeString(eddsaPrivate)
	if err != nil {
		t.Fatalf("Failed to decode private key. %s", err)
	}
	publicBytes, err := base64.RawURLEncoding.DecodeString(eddsaPublic)
	if err != nil {
		t.Fatalf("Failed to decode public key. %s", err)
	}
	private := ed25519.PrivateKey(append(privateBytes, publicBytes...))
	return private
}

func makeRSA(t *testing.T) *rsa.PrivateKey {
	b := func(s string) *big.Int {
		return new(big.Int).SetBytes(b64Bytes(t, s))
	}
	private := &rsa.PrivateKey{
		PublicKey: rsa.PublicKey{
			N: b(rsa2048N),
			E: int(b(rsa2048E).Int64()),
		},
		D:      b(rsa2048D),
		Primes: []*big.Int{b(rsa2048P), b(rsa2048Q), b(rsa2048OthR1), b(rsa2048OthR2), b(rsa2048OthR3)},
	}
	private.Precompute()
	err := private.Validate()
	if err != nil {
		t.Fatalf("Failed to validate RSA key. %s", err)
	}
	return private
}

func newJWK(t *testing.T, key any, options JWKOptions) JWK {
	jwk, err := NewJWKFromKey(key, options)
	if err != nil {
		t.Fatalf("Failed to marshal key with correct options. %s", err)
	}
	return jwk
}
func newJWKFromMarshal(t *testing.T, marshal JWKMarshal, marshalOptions JWKMarshalOptions) JWK {
	jwk, err := NewJWKFromMarshal(marshal, marshalOptions, JWKValidateOptions{})
	if err != nil {
		t.Fatalf("Failed to marshal key with correct options. %s", err)
	}
	return jwk
}

func b64Bytes(t *testing.T, s string) []byte {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		t.Fatalf("Failed to decode Base64URL. %s", err)
	}
	return b
}

func b64Strip(t *testing.T, s string) string {
	return base64.RawURLEncoding.EncodeToString(bytes.TrimLeft(b64Bytes(t, s), "\x00"))
}

func b64Prepend(t *testing.T, s string, prefix ...byte) string {
	return base64.RawURLEncoding.EncodeToString(append(prefix, b64Bytes(t, s)...))
}

// ecdsaWithLeadingZeros returns a P-521 key whose "x", "y", and "d" all start with a zero byte, the bytes some
// producers drop. About one P-521 key in eight qualifies.
func ecdsaWithLeadingZeros(t *testing.T) (*ecdsa.PrivateKey, JWKMarshal) {
	for range 1000 {
		key, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
		if err != nil {
			t.Fatalf("Failed to generate a P-521 key. %s", err)
		}
		m := newJWK(t, key, JWKOptions{}).MarshalPrivate()
		if b64Bytes(t, m.X)[0] == 0 && b64Bytes(t, m.Y)[0] == 0 && b64Bytes(t, m.D)[0] == 0 {
			return key, m
		}
	}
	t.Fatal("Failed to generate a P-521 key with leading zero bytes.")
	return nil, JWKMarshal{}
}

func TestUnmarshalECDSALenient(t *testing.T) {
	key, fixed := ecdsaWithLeadingZeros(t)
	if len(b64Bytes(t, fixed.X)) != 66 || len(b64Bytes(t, fixed.D)) != 66 {
		t.Fatal(`Marshaled P-521 "x" and "d" should be 66 bytes.`)
	}

	testCases := map[string]struct {
		mutate func(m *JWKMarshal)
	}{
		"Fixed":    {mutate: func(m *JWKMarshal) {}},
		"ShortX":   {mutate: func(m *JWKMarshal) { m.X = b64Strip(t, m.X) }},
		"ShortY":   {mutate: func(m *JWKMarshal) { m.Y = b64Strip(t, m.Y) }},
		"ShortD":   {mutate: func(m *JWKMarshal) { m.D = b64Strip(t, m.D) }},
		"ShortAll": {mutate: func(m *JWKMarshal) { m.X, m.Y, m.D = b64Strip(t, m.X), b64Strip(t, m.Y), b64Strip(t, m.D) }},
		"LongX":    {mutate: func(m *JWKMarshal) { m.X = b64Prepend(t, m.X, 0) }},
		"LongY":    {mutate: func(m *JWKMarshal) { m.Y = b64Prepend(t, m.Y, 0, 0) }},
		"LongD":    {mutate: func(m *JWKMarshal) { m.D = b64Prepend(t, m.D, 0) }},
		"LongAll": {mutate: func(m *JWKMarshal) {
			m.X, m.Y, m.D = b64Prepend(t, m.X, 0), b64Prepend(t, m.Y, 0), b64Prepend(t, m.D, 0, 0, 0)
		}},
		"Padded": {mutate: func(m *JWKMarshal) { m.X += "==" }},
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			m := fixed
			tc.mutate(&m)

			jwk, err := NewJWKFromMarshal(m, JWKMarshalOptions{Private: true}, JWKValidateOptions{})
			if err != nil {
				t.Fatalf("Failed to read the private key. %s", err)
			}
			private, ok := jwk.Key().(*ecdsa.PrivateKey)
			if !ok || !private.Equal(key) {
				t.Fatal("The private key read does not match the original.")
			}

			jwk, err = NewJWKFromMarshal(m, JWKMarshalOptions{}, JWKValidateOptions{})
			if err != nil {
				t.Fatalf("Failed to read the public key. %s", err)
			}
			public, ok := jwk.Key().(*ecdsa.PublicKey)
			if !ok || !public.Equal(&key.PublicKey) {
				t.Fatal("The public key read does not match the original.")
			}

			// MarshalPublic gives the key as it was read, and writing it again gives the fixed size of RFC 7518 Section 6.2.1.2.
			if jwk.MarshalPublic().X != m.X {
				t.Fatal("MarshalPublic should give the key as it was read.")
			}
			written, err := NewSet(jwk).MarshalWithOptions(JWKMarshalOptions{})
			if err != nil {
				t.Fatalf("Failed to write the JWK Set. %s", err)
			}
			if written.Keys[0].X != fixed.X || written.Keys[0].Y != fixed.Y {
				t.Fatal("The public key written does not have the fixed size.")
			}

			if name == "Fixed" {
				return
			}
			_, err = NewJWKFromMarshal(m, JWKMarshalOptions{Private: true}, JWKValidateOptions{StrictPadding: true})
			if err == nil {
				t.Fatal("StrictPadding should refuse a value that is not the fixed size.")
			}
		})
	}
}

func TestUnmarshalECDSAInvalidSize(t *testing.T) {
	_, fixed := ecdsaWithLeadingZeros(t)
	testCases := map[string]struct {
		mutate func(m *JWKMarshal)
	}{
		"LongXNonzero": {mutate: func(m *JWKMarshal) { m.X = b64Prepend(t, m.X, 1) }},
		"LongYNonzero": {mutate: func(m *JWKMarshal) { m.Y = b64Prepend(t, m.Y, 0, 1) }},
		"LongDNonzero": {mutate: func(m *JWKMarshal) { m.D = b64Prepend(t, m.D, 0x80) }},
		"ZeroD":        {mutate: func(m *JWKMarshal) { m.D = base64.RawURLEncoding.EncodeToString(make([]byte, 66)) }},
		"OrderD":       {mutate: func(m *JWKMarshal) { m.D = base64.RawURLEncoding.EncodeToString(elliptic.P521().Params().N.Bytes()) }},
		"ZeroX":        {mutate: func(m *JWKMarshal) { m.X = base64.RawURLEncoding.EncodeToString(make([]byte, 66)) }},
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			m := fixed
			tc.mutate(&m)
			_, err := NewJWKFromMarshal(m, JWKMarshalOptions{Private: true}, JWKValidateOptions{})
			if !errors.Is(err, ErrKeyUnmarshalParameter) || !errors.Is(err, ErrInvalidKey) {
				t.Fatalf("Should get ErrKeyUnmarshalParameter and ErrInvalidKey. %v", err)
			}
			if errors.Is(err, ErrUnsupportedKey) {
				t.Fatal("An invalid key should not be reported as unsupported.")
			}
		})
	}
}

func TestUnmarshalKeyMismatch(t *testing.T) {
	ecB, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("Failed to generate a P-256 key. %s", err)
	}
	_, edB, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("Failed to generate an Ed25519 key. %s", err)
	}
	xB, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("Failed to generate an X25519 key. %s", err)
	}
	marshal := func(key any) JWKMarshal {
		return newJWK(t, key, JWKOptions{}).MarshalPrivate()
	}

	testCases := map[string]struct {
		public  any
		private any
	}{
		"EC":      {public: makeECDSAP256(t), private: ecB},
		"Ed25519": {public: makeEdDSA(t), private: edB},
		"X25519":  {public: makeECDHX25519Private(t), private: xB},
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			m := marshal(tc.public)
			m.D = marshal(tc.private).D
			_, err := NewJWKFromMarshal(m, JWKMarshalOptions{Private: true}, JWKValidateOptions{})
			if !errors.Is(err, ErrKeyUnmarshalParameter) || !errors.Is(err, ErrInvalidKey) {
				t.Fatalf("Should get ErrKeyUnmarshalParameter and ErrInvalidKey. %v", err)
			}
			_, err = NewJWKFromMarshal(m, JWKMarshalOptions{Private: true}, JWKValidateOptions{SkipAll: true})
			if !errors.Is(err, ErrInvalidKey) {
				t.Fatalf("SkipAll should not skip the check, which is part of reading the key. %v", err)
			}

			// Reading only the public key ignores "d".
			jwk, err := NewJWKFromMarshal(m, JWKMarshalOptions{}, JWKValidateOptions{})
			if err != nil {
				t.Fatalf("Failed to read the public key. %s", err)
			}
			if jwk.MarshalPrivate().D != "" {
				t.Fatal(`Reading only the public key should drop "d".`)
			}
		})
	}
}

func TestUnmarshalEd25519PrivateSize(t *testing.T) {
	m := newJWK(t, makeEdDSA(t), JWKOptions{}).MarshalPrivate()
	for _, size := range []int{0, 1, 31, 33, 64} {
		m.D = base64.RawURLEncoding.EncodeToString(make([]byte, size))
		_, err := NewJWKFromMarshal(m, JWKMarshalOptions{Private: true}, JWKValidateOptions{})
		if size == 0 {
			if err != nil {
				t.Fatalf(`An empty "d" should read as a public key. %s`, err)
			}
			continue
		}
		if !errors.Is(err, ErrKeyUnmarshalParameter) {
			t.Fatalf(`Should get ErrKeyUnmarshalParameter for a %d byte "d". %v`, size, err)
		}
	}
}

func TestMarshalKeyMismatch(t *testing.T) {
	ecA := makeECDSAP256(t)
	ecB, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("Failed to generate a P-256 key. %s", err)
	}
	edA := makeEdDSA(t)
	_, edB, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("Failed to generate an Ed25519 key. %s", err)
	}
	edMismatch := slices.Clone(edA)
	copy(edMismatch[ed25519.SeedSize:], edB.Public().(ed25519.PublicKey))

	testCases := map[string]struct {
		key any
	}{
		"EC":      {key: &ecdsa.PrivateKey{PublicKey: ecA.PublicKey, D: ecB.D}}, //nolint:staticcheck // The deprecated field is the only way to build a mismatched key.
		"Ed25519": {key: edMismatch},
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			_, err := NewJWKFromKey(tc.key, JWKOptions{})
			if !errors.Is(err, ErrInvalidKey) {
				t.Fatalf("Should get ErrInvalidKey. %v", err)
			}
		})
	}
}

func makeRSA2Prime(t *testing.T) *rsa.PrivateKey {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("Failed to generate an RSA key. %s", err)
	}
	return key
}

func TestUnmarshalRSAPrivateMembers(t *testing.T) {
	twoPrime := makeRSA2Prime(t)
	multiPrime := makeRSA(t)
	keys := map[string]*rsa.PrivateKey{"TwoPrime": twoPrime, "MultiPrime": multiPrime}
	one := base64.RawURLEncoding.EncodeToString([]byte{1})

	testCases := map[string]struct {
		multiPrimeOnly bool
		mutate         func(m *JWKMarshal)
		publicOptions  bool
		want           []error
		notWant        []error
	}{
		"Complete":       {mutate: func(m *JWKMarshal) {}},
		"LeadingZeroDP":  {mutate: func(m *JWKMarshal) { m.DP = b64Prepend(t, m.DP, 0, 0) }},
		"LeadingZeroQI":  {mutate: func(m *JWKMarshal) { m.QI = b64Prepend(t, m.QI, 0) }},
		"PaddedD":        {mutate: func(m *JWKMarshal) { m.D += "=" }},
		"DAlone":         {mutate: func(m *JWKMarshal) { *m = JWKMarshal{KTY: m.KTY, N: m.N, E: m.E, D: m.D} }, want: []error{ErrKeyUnmarshalParameter, ErrUnsupportedKey}},
		"DAlonePublic":   {mutate: func(m *JWKMarshal) { *m = JWKMarshal{KTY: m.KTY, N: m.N, E: m.E, D: m.D} }, publicOptions: true},
		"MissingD":       {mutate: func(m *JWKMarshal) { m.D = "" }, want: []error{ErrKeyUnmarshalParameter}, notWant: []error{ErrUnsupportedKey}},
		"MissingP":       {mutate: func(m *JWKMarshal) { m.P = "" }, want: []error{ErrKeyUnmarshalParameter}, notWant: []error{ErrUnsupportedKey}},
		"MissingQ":       {mutate: func(m *JWKMarshal) { m.Q = "" }, want: []error{ErrKeyUnmarshalParameter}, notWant: []error{ErrUnsupportedKey}},
		"MissingDP":      {mutate: func(m *JWKMarshal) { m.DP = "" }, want: []error{ErrKeyUnmarshalParameter}, notWant: []error{ErrUnsupportedKey}},
		"MissingDQ":      {mutate: func(m *JWKMarshal) { m.DQ = "" }, want: []error{ErrKeyUnmarshalParameter}, notWant: []error{ErrUnsupportedKey}},
		"MissingQI":      {mutate: func(m *JWKMarshal) { m.QI = "" }, want: []error{ErrKeyUnmarshalParameter}, notWant: []error{ErrUnsupportedKey}},
		"MissingPublic":  {mutate: func(m *JWKMarshal) { m.QI = "" }, publicOptions: true},
		"OnlyDAndP":      {mutate: func(m *JWKMarshal) { m.Q, m.DP, m.DQ, m.QI, m.OTH = "", "", "", "", nil }, want: []error{ErrKeyUnmarshalParameter}, notWant: []error{ErrUnsupportedKey}},
		"OthAlone":       {multiPrimeOnly: true, mutate: func(m *JWKMarshal) { m.P, m.Q, m.DP, m.DQ, m.QI = "", "", "", "", "" }, want: []error{ErrKeyUnmarshalParameter}, notWant: []error{ErrUnsupportedKey}},
		"WrongD":         {mutate: func(m *JWKMarshal) { m.D = one }, want: []error{ErrKeyUnmarshalParameter, ErrInvalidKey}},
		"WrongDP":        {mutate: func(m *JWKMarshal) { m.DP = m.DQ }, want: []error{ErrKeyUnmarshalParameter, ErrInvalidKey}},
		"WrongDQ":        {mutate: func(m *JWKMarshal) { m.DQ = m.DP }, want: []error{ErrKeyUnmarshalParameter, ErrInvalidKey}},
		"WrongQI":        {mutate: func(m *JWKMarshal) { m.QI = one }, want: []error{ErrKeyUnmarshalParameter, ErrInvalidKey}},
		"WrongP":         {mutate: func(m *JWKMarshal) { m.P = m.Q }, want: []error{ErrKeyUnmarshalParameter, ErrInvalidKey}},
		"WrongOthD":      {multiPrimeOnly: true, mutate: func(m *JWKMarshal) { m.OTH[1].D = one }, want: []error{ErrKeyUnmarshalParameter, ErrInvalidKey}},
		"WrongOthT":      {multiPrimeOnly: true, mutate: func(m *JWKMarshal) { m.OTH[2].T = one }, want: []error{ErrKeyUnmarshalParameter, ErrInvalidKey}},
		"WrongOthR":      {multiPrimeOnly: true, mutate: func(m *JWKMarshal) { m.OTH[0].R = m.P }, want: []error{ErrKeyUnmarshalParameter, ErrInvalidKey}},
		"OthDropped":     {multiPrimeOnly: true, mutate: func(m *JWKMarshal) { m.OTH = m.OTH[:2] }, want: []error{ErrKeyUnmarshalParameter, ErrInvalidKey}},
		"OthMissingR":    {multiPrimeOnly: true, mutate: func(m *JWKMarshal) { m.OTH[0].R = "" }, want: []error{ErrKeyUnmarshalParameter}},
		"OthMissingD":    {multiPrimeOnly: true, mutate: func(m *JWKMarshal) { m.OTH[1].D = "" }, want: []error{ErrKeyUnmarshalParameter}},
		"OthMissingT":    {multiPrimeOnly: true, mutate: func(m *JWKMarshal) { m.OTH[2].T = "" }, want: []error{ErrKeyUnmarshalParameter}},
		"OthAdded":       {mutate: func(m *JWKMarshal) { m.OTH = append(m.OTH, OtherPrime{R: m.P, D: m.DP, T: one}) }, want: []error{ErrKeyUnmarshalParameter, ErrInvalidKey}},
		"BadBase64D":     {mutate: func(m *JWKMarshal) { m.D = invalidB64URL }, want: []error{ErrKeyUnmarshalParameter}},
		"BadBase64P":     {mutate: func(m *JWKMarshal) { m.P = invalidB64URL }, want: []error{ErrKeyUnmarshalParameter}},
		"BadBase64DP":    {mutate: func(m *JWKMarshal) { m.DP = invalidB64URL }, want: []error{ErrKeyUnmarshalParameter}},
		"BadBase64QI":    {mutate: func(m *JWKMarshal) { m.QI = invalidB64URL }, want: []error{ErrKeyUnmarshalParameter}},
		"BadBase64OthR":  {multiPrimeOnly: true, mutate: func(m *JWKMarshal) { m.OTH[0].R = invalidB64URL }, want: []error{ErrKeyUnmarshalParameter}},
		"BadBase64OthD":  {multiPrimeOnly: true, mutate: func(m *JWKMarshal) { m.OTH[0].D = invalidB64URL }, want: []error{ErrKeyUnmarshalParameter}},
		"BadBase64OthT":  {multiPrimeOnly: true, mutate: func(m *JWKMarshal) { m.OTH[0].T = invalidB64URL }, want: []error{ErrKeyUnmarshalParameter}},
		"WrongDIgnored":  {mutate: func(m *JWKMarshal) { m.D = one }, publicOptions: true},
		"BadBase64Ignor": {mutate: func(m *JWKMarshal) { m.DP = invalidB64URL }, publicOptions: true},
	}
	for keyName, key := range keys {
		for name, tc := range testCases {
			if tc.multiPrimeOnly && len(key.Primes) == 2 {
				continue
			}
			t.Run(keyName+name, func(t *testing.T) {
				m := newJWK(t, key, JWKOptions{}).MarshalPrivate()
				tc.mutate(&m)
				options := JWKMarshalOptions{Private: !tc.publicOptions}
				jwk, err := NewJWKFromMarshal(m, options, JWKValidateOptions{})
				for _, want := range tc.want {
					if !errors.Is(err, want) {
						t.Fatalf("Should get %v. %v", want, err)
					}
				}
				for _, notWant := range tc.notWant {
					if errors.Is(err, notWant) {
						t.Fatalf("Should not get %v. %v", notWant, err)
					}
				}
				if len(tc.want) > 0 {
					return
				}
				if err != nil {
					t.Fatalf("Failed to read the key. %s", err)
				}
				if tc.publicOptions {
					public, ok := jwk.Key().(*rsa.PublicKey)
					if !ok || !public.Equal(&key.PublicKey) {
						t.Fatal("The public key read does not match the original.")
					}
					return
				}
				got, ok := jwk.Key().(*rsa.PrivateKey)
				if !ok || !got.Equal(key) {
					t.Fatal("The private key read does not match the original.")
				}
				if err = got.Validate(); err != nil {
					t.Fatalf("The private key read is not valid. %s", err)
				}
			})
		}
	}
}

func TestUnmarshalRSAPublic(t *testing.T) {
	n := newJWK(t, makeRSA2Prime(t), JWKOptions{}).MarshalPublic().N
	bigE := func(e *big.Int) string {
		return base64.RawURLEncoding.EncodeToString(e.Bytes())
	}
	testCases := map[string]struct {
		n    string
		e    string
		want int
		err  bool
	}{
		"65537":       {e: "AQAB", want: 65537},
		"LeadingZero": {e: "AAEAAQ", want: 65537},
		"Three":       {e: "Aw", want: 3},
		"MaxInt32":    {e: bigE(big.NewInt(1<<31 - 1)), want: 1<<31 - 1},
		"Zero":        {e: "AA", err: true},
		"One":         {e: "AQ", err: true},
		"TwoTo31":     {e: bigE(big.NewInt(1 << 31)), err: true},
		"TwoTo32":     {e: bigE(new(big.Int).Lsh(big.NewInt(1), 32)), err: true},
		// 2^64 + 65537 truncated to a uint64 is 65537, so a reader that truncates would accept a different key.
		"Overflow64":   {e: bigE(new(big.Int).Add(new(big.Int).Lsh(big.NewInt(1), 64), big.NewInt(65537))), err: true},
		"ZeroModulus":  {n: "AA", e: "AQAB", err: true},
		"EmptyModulus": {n: "", e: "AQAB", err: true},
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			m := JWKMarshal{KTY: KtyRSA, N: n, E: tc.e}
			if tc.n != "" || name == "EmptyModulus" {
				m.N = tc.n
			}
			jwk, err := NewJWKFromMarshal(m, JWKMarshalOptions{}, JWKValidateOptions{})
			if tc.err {
				if !errors.Is(err, ErrKeyUnmarshalParameter) {
					t.Fatalf("Should get ErrKeyUnmarshalParameter. %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("Failed to read the key. %s", err)
			}
			if got := jwk.Key().(*rsa.PublicKey).E; got != tc.want {
				t.Fatalf("Expected e %d, got %d.", tc.want, got)
			}
		})
	}
}

func TestMarshalRSAPrecomputed(t *testing.T) {
	options := JWKOptions{}
	for name, key := range map[string]*rsa.PrivateKey{"TwoPrime": makeRSA2Prime(t), "MultiPrime": makeRSA(t)} {
		t.Run(name, func(t *testing.T) {
			want := newJWK(t, key, options).MarshalPrivate()

			noPre := &rsa.PrivateKey{PublicKey: key.PublicKey, D: key.D, Primes: key.Primes}
			got := newJWK(t, noPre, options).MarshalPrivate()
			if !reflect.DeepEqual(got, want) {
				t.Fatal("A key without precomputed values should marshal the same.")
			}
			if noPre.Precomputed.Dp != nil {
				t.Fatal("Marshaling should not precompute the given key.")
			}

			// crypto/rsa refuses wrong precomputed values for two primes and ignores them for more, so the CRT values
			// written always come from "d" and the primes.
			bogus := &rsa.PrivateKey{PublicKey: key.PublicKey, D: key.D, Primes: key.Primes}
			bogus.Precomputed.Dp, bogus.Precomputed.Dq, bogus.Precomputed.Qinv = big.NewInt(1), big.NewInt(1), big.NewInt(1)
			jwk, err := NewJWKFromKey(bogus, options)
			if len(key.Primes) == 2 {
				if !errors.Is(err, ErrInvalidKey) {
					t.Fatalf("A key with wrong precomputed values should be invalid. %v", err)
				}
			} else if err != nil || !reflect.DeepEqual(jwk.MarshalPrivate(), want) {
				t.Fatalf("A key with ignored precomputed values should marshal the same. %v", err)
			}

			read := newJWKFromMarshal(t, want, JWKMarshalOptions{Private: true})
			if !reflect.DeepEqual(read.MarshalPrivate(), want) {
				t.Fatal("A key read and written again should not change.")
			}
		})
	}
}

func TestMarshalNilKeys(t *testing.T) {
	testCases := map[string]struct {
		key any
	}{
		"ECDSAPrivate": {key: (*ecdsa.PrivateKey)(nil)},
		"ECDSAPublic":  {key: (*ecdsa.PublicKey)(nil)},
		"ECDHPrivate":  {key: (*ecdh.PrivateKey)(nil)},
		"ECDHPublic":   {key: (*ecdh.PublicKey)(nil)},
		"RSAPrivate":   {key: (*rsa.PrivateKey)(nil)},
		"RSAPublic":    {key: (*rsa.PublicKey)(nil)},
		"ECDSANoPoint": {key: &ecdsa.PublicKey{Curve: elliptic.P256()}},
		"ECDSANoD":     {key: &ecdsa.PrivateKey{PublicKey: makeECDSAP256(t).PublicKey}},
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			_, err := NewJWKFromKey(tc.key, JWKOptions{})
			if !errors.Is(err, ErrInvalidKey) {
				t.Fatalf("Should get ErrInvalidKey. %v", err)
			}
		})
	}
}

// TestMarshalRSAMultiPrimeInvalid checks keys of more than two primes, which crypto/rsa's Validate does not check.
func TestMarshalRSAMultiPrimeInvalid(t *testing.T) {
	key := makeRSA(t)
	other := makeRSA2Prime(t)
	testCases := map[string]struct {
		key *rsa.PrivateKey
	}{
		"PrimeDropped":  {key: &rsa.PrivateKey{PublicKey: key.PublicKey, D: key.D, Primes: key.Primes[:4]}},
		"PrimeAdded":    {key: &rsa.PrivateKey{PublicKey: key.PublicKey, D: key.D, Primes: append(slices.Clone(key.Primes), big.NewInt(7))}},
		"PrimeReplaced": {key: &rsa.PrivateKey{PublicKey: key.PublicKey, D: key.D, Primes: append(slices.Clone(key.Primes[:4]), other.Primes[0])}},
		"PrimeOne":      {key: &rsa.PrivateKey{PublicKey: key.PublicKey, D: key.D, Primes: append(slices.Clone(key.Primes), big.NewInt(1))}},
		"PrimeZero":     {key: &rsa.PrivateKey{PublicKey: key.PublicKey, D: key.D, Primes: append(slices.Clone(key.Primes[:4]), big.NewInt(0))}},
		"WrongD":        {key: &rsa.PrivateKey{PublicKey: key.PublicKey, D: big.NewInt(12345), Primes: key.Primes}},
		"DOne":          {key: &rsa.PrivateKey{PublicKey: key.PublicKey, D: big.NewInt(1), Primes: key.Primes}},
		"DNegative":     {key: &rsa.PrivateKey{PublicKey: key.PublicKey, D: big.NewInt(-5), Primes: key.Primes}},
		"OtherE":        {key: &rsa.PrivateKey{PublicKey: rsa.PublicKey{N: key.N, E: 3}, D: key.D, Primes: key.Primes}},
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			_, err := NewJWKFromKey(tc.key, JWKOptions{})
			if !errors.Is(err, ErrInvalidKey) {
				t.Fatalf("Should get ErrInvalidKey. %v", err)
			}
		})
	}
}

func TestJWKMarshalUnmarshalJSON(t *testing.T) {
	testCases := map[string]struct {
		raw  string
		want JWKMarshal
		err  bool
	}{
		// RFC 8259 Section 8.3 compares names exactly, and RFC 7517 Section 4 says to ignore names not understood.
		"ExactNames": {
			raw: `
{
  "kty": "OKP",
  "kid": "real",
  "x": "public",
  "KID": "other",
  "X": "other",
  "Kty": "RSA"
}`,
			want: JWKMarshal{KTY: KtyOKP, KID: "real", X: "public"},
		},
		"EscapedName": {
			raw:  `{"\u006bid": "real"}`,
			want: JWKMarshal{KID: "real"},
		},
		// RFC 7517 Section 4 says to reject duplicate names or use only the last.
		"LastDuplicate": {
			raw: `
{
  "kid": "first",
  "key_ops": ["sign", "verify"],
  "oth": [{"r": "1", "d": "2", "t": "3"}],
  "kid": "last",
  "key_ops": ["encrypt"],
  "oth": [{"r": "9"}]
}`,
			want: JWKMarshal{KID: "last", KEYOPS: []KeyOp{KeyOpEncrypt}, OTH: []OtherPrime{{R: "9"}}},
		},
		"Null":      {raw: `null`},
		"WrongType": {raw: `{"kid": 7}`, err: true},
		"NotObject": {raw: `[]`, err: true},
		"Malformed": {raw: `{"kid": "a"`, err: true},
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			var got JWKMarshal
			err := json.Unmarshal([]byte(tc.raw), &got)
			if tc.err {
				if err == nil {
					t.Fatal("Expected an error.")
				}
				return
			}
			if err != nil {
				t.Fatalf("Failed to unmarshal. %s", err)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("Expected %+v, got %+v.", tc.want, got)
			}
		})
	}
}

// TestJWKSMarshalUnmarshalJSON checks that a JWK that cannot be decoded is skipped by itself, as RFC 7517 Section 5 says
// to do with a key type that is not understood, whose members Section 4 lets hold any type of value.
func TestJWKSMarshalUnmarshalJSON(t *testing.T) {
	const good = `{"kty": "OKP", "crv": "Ed25519", "kid": "good", "x": "` + eddsaPublic + `"}`
	for name, tc := range map[string]struct {
		bad string
		kty Kty
		kid string
		err error
	}{
		"UnknownKtyObjectMember": {bad: `{"kty": "new", "kid": "bad", "x": {"a": 1}}`, kty: "new", kid: "bad", err: ErrKeyUnmarshalParameter},
		"KidNumber":              {bad: `{"kty": "OKP", "crv": "Ed25519", "kid": 7, "x": "` + eddsaPublic + `"}`, kty: KtyOKP, err: ErrKeyUnmarshalParameter},
		"ExponentNumber":         {bad: `{"kty": "RSA", "kid": "bad", "n": "AQ", "e": 65537}`, kty: KtyRSA, kid: "bad", err: ErrKeyUnmarshalParameter},
		"X5CString":              {bad: `{"kty": "RSA", "kid": "bad", "x5c": "AQ"}`, kty: KtyRSA, kid: "bad", err: ErrKeyUnmarshalParameter},
		"NotObject":              {bad: `7`, err: ErrKeyUnmarshalParameter},
		"Null":                   {bad: `null`, err: ErrUnsupportedKey},
	} {
		t.Run(name, func(t *testing.T) {
			var jwks JWKSMarshal
			err := json.Unmarshal([]byte(`{"keys": [`+good+`, `+tc.bad+`, `+good+`]}`), &jwks)
			if err != nil {
				t.Fatalf("One JWK should not fail the JWK Set. %s", err)
			}
			bad := jwks.Keys[1]
			bad.err = nil
			if len(jwks.Keys) != 3 || !reflect.DeepEqual(bad, JWKMarshal{KTY: tc.kty, KID: tc.kid}) {
				t.Fatalf("The JWK should keep its place, with only its kty and kid. %+v", jwks.Keys)
			}
			keys, err := jwks.JWKSlice(JWKMarshalOptions{}, JWKValidateOptions{})
			if len(keys) != 2 {
				t.Fatalf("Expected the 2 good keys, got %d.", len(keys))
			}
			skipped, ok := errors.AsType[*SkippedKeysError](err)
			if !ok || len(skipped.Keys) != 1 || skipped.Keys[0].Index != 1 || skipped.Keys[0].KID != tc.kid {
				t.Fatalf("Expected the JWK at index 1 to be skipped. %v", err)
			}
			if !errors.Is(err, tc.err) {
				t.Fatalf("Expected %v. %v", tc.err, err)
			}

			// The error belongs to the JWK, not to its place in the set.
			jwks.Keys = jwks.Keys[:1]
			_, err = jwks.JWKSlice(JWKMarshalOptions{}, JWKValidateOptions{})
			if err != nil {
				t.Fatalf("The good key should load once the other is removed. %s", err)
			}
		})
	}

	for name, tc := range map[string]struct {
		raw  string
		keys int
		null bool
		err  bool
	}{
		"Empty":         {raw: `{"keys": []}`},
		"LastDuplicate": {raw: `{"keys": [` + good + `, ` + good + `], "keys": [` + good + `]}`, keys: 1},
		"ExactName":     {raw: `{"keys": [` + good + `], "KEYS": []}`, keys: 1},
		"NoKeys":        {raw: `{}`, null: true},
		"NullKeys":      {raw: `{"keys": null}`, null: true},
		"KeysObject":    {raw: `{"keys": {}}`, err: true},
		"Malformed":     {raw: `{"keys": [` + good + `, {]}`, err: true},
		"NotObject":     {raw: `[` + good + `]`, err: true},
	} {
		t.Run(name, func(t *testing.T) {
			jwks := JWKSMarshal{Keys: []JWKMarshal{{KID: "before"}}}
			err := json.Unmarshal([]byte(tc.raw), &jwks)
			if tc.err {
				if err == nil {
					t.Fatal("Expected an error.")
				}
				return
			}
			if err != nil {
				t.Fatalf("Failed to unmarshal. %s", err)
			}
			if len(jwks.Keys) != tc.keys || (jwks.Keys == nil) != tc.null {
				t.Fatalf("Expected %d keys and nil %t, got %+v.", tc.keys, tc.null, jwks.Keys)
			}
		})
	}
}

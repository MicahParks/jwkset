package jwkset

const (
	// HeaderKID is a JWT header for the key ID.
	HeaderKID = "kid"
)

// These are string constants set in https://www.iana.org/assignments/jose/jose.xhtml
// See their respective types for more information.
const (
	AlgHS256            Alg = "HS256"
	AlgHS384            Alg = "HS384"
	AlgHS512            Alg = "HS512"
	AlgRS256            Alg = "RS256"
	AlgRS384            Alg = "RS384"
	AlgRS512            Alg = "RS512"
	AlgES256            Alg = "ES256"
	AlgES384            Alg = "ES384"
	AlgES512            Alg = "ES512"
	AlgPS256            Alg = "PS256"
	AlgPS384            Alg = "PS384"
	AlgPS512            Alg = "PS512"
	AlgNone             Alg = "none"
	AlgRSA1_5           Alg = "RSA1_5"
	AlgRSAOAEP          Alg = "RSA-OAEP"
	AlgRSAOAEP256       Alg = "RSA-OAEP-256"
	AlgA128KW           Alg = "A128KW"
	AlgA192KW           Alg = "A192KW"
	AlgA256KW           Alg = "A256KW"
	AlgDir              Alg = "dir"
	AlgECDHES           Alg = "ECDH-ES"
	AlgECDHESA128KW     Alg = "ECDH-ES+A128KW"
	AlgECDHESA192KW     Alg = "ECDH-ES+A192KW"
	AlgECDHESA256KW     Alg = "ECDH-ES+A256KW"
	AlgA128GCMKW        Alg = "A128GCMKW"
	AlgA192GCMKW        Alg = "A192GCMKW"
	AlgA256GCMKW        Alg = "A256GCMKW"
	AlgPBES2HS256A128KW Alg = "PBES2-HS256+A128KW"
	AlgPBES2HS384A192KW Alg = "PBES2-HS384+A192KW"
	AlgPBES2HS512A256KW Alg = "PBES2-HS512+A256KW"
	AlgA128CBCHS256     Alg = "A128CBC-HS256"
	AlgA192CBCHS384     Alg = "A192CBC-HS384"
	AlgA256CBCHS512     Alg = "A256CBC-HS512"
	AlgA128GCM          Alg = "A128GCM"
	AlgA192GCM          Alg = "A192GCM"
	AlgA256GCM          Alg = "A256GCM"
	AlgEdDSA            Alg = "EdDSA" // Deprecated by RFC 9864 in favor of Ed25519 and Ed448.
	AlgRS1              Alg = "RS1"   // Prohibited.
	AlgRSAOAEP384       Alg = "RSA-OAEP-384"
	AlgRSAOAEP512       Alg = "RSA-OAEP-512"
	AlgA128CBC          Alg = "A128CBC" // Prohibited.
	AlgA192CBC          Alg = "A192CBC" // Prohibited.
	AlgA256CBC          Alg = "A256CBC" // Prohibited.
	AlgA128CTR          Alg = "A128CTR" // Prohibited.
	AlgA192CTR          Alg = "A192CTR" // Prohibited.
	AlgA256CTR          Alg = "A256CTR" // Prohibited.
	AlgHS1              Alg = "HS1"     // Prohibited.
	AlgES256K           Alg = "ES256K"
	AlgEd25519          Alg = "Ed25519"   // https://www.rfc-editor.org/rfc/rfc9864#section-2.2
	AlgEd448            Alg = "Ed448"     // https://www.rfc-editor.org/rfc/rfc9864#section-2.2
	AlgMLDSA44          Alg = "ML-DSA-44" // https://www.rfc-editor.org/rfc/rfc9964#section-5
	AlgMLDSA65          Alg = "ML-DSA-65" // https://www.rfc-editor.org/rfc/rfc9964#section-5
	AlgMLDSA87          Alg = "ML-DSA-87" // https://www.rfc-editor.org/rfc/rfc9964#section-5

	CrvP256      Crv = "P-256"
	CrvP384      Crv = "P-384"
	CrvP521      Crv = "P-521"
	CrvEd25519   Crv = "Ed25519"
	CrvEd448     Crv = "Ed448"
	CrvX25519    Crv = "X25519"
	CrvX448      Crv = "X448"
	CrvSECP256K1 Crv = "secp256k1"

	KeyOpSign       KeyOp = "sign"
	KeyOpVerify     KeyOp = "verify"
	KeyOpEncrypt    KeyOp = "encrypt"
	KeyOpDecrypt    KeyOp = "decrypt"
	KeyOpWrapKey    KeyOp = "wrapKey"
	KeyOpUnwrapKey  KeyOp = "unwrapKey"
	KeyOpDeriveKey  KeyOp = "deriveKey"
	KeyOpDeriveBits KeyOp = "deriveBits"

	KtyAKP Kty = "AKP" // https://www.rfc-editor.org/rfc/rfc9964#section-3
	KtyEC  Kty = "EC"
	KtyOKP Kty = "OKP"
	KtyRSA Kty = "RSA"
	KtyOct Kty = "oct"

	UseEnc Use = "enc"
	UseSig Use = "sig"
)

// Alg is a set of "JSON Web Signature and Encryption Algorithms" types from
// https://www.iana.org/assignments/jose/jose.xhtml as defined in
// https://www.rfc-editor.org/rfc/rfc7518#section-7.1
type Alg string

func (alg Alg) IANARegistered() bool {
	switch alg {
	case AlgHS256, AlgHS384, AlgHS512, AlgRS256, AlgRS384, AlgRS512, AlgES256, AlgES384, AlgES512, AlgPS256, AlgPS384,
		AlgPS512, AlgNone, AlgRSA1_5, AlgRSAOAEP, AlgRSAOAEP256, AlgA128KW, AlgA192KW, AlgA256KW, AlgDir, AlgECDHES,
		AlgECDHESA128KW, AlgECDHESA192KW, AlgECDHESA256KW, AlgA128GCMKW, AlgA192GCMKW, AlgA256GCMKW,
		AlgPBES2HS256A128KW, AlgPBES2HS384A192KW, AlgPBES2HS512A256KW, AlgA128CBCHS256, AlgA192CBCHS384,
		AlgA256CBCHS512, AlgA128GCM, AlgA192GCM, AlgA256GCM, AlgEdDSA, AlgRS1, AlgRSAOAEP384, AlgRSAOAEP512, AlgA128CBC,
		AlgA192CBC, AlgA256CBC, AlgA128CTR, AlgA192CTR, AlgA256CTR, AlgHS1, AlgES256K, AlgEd25519, AlgEd448, AlgMLDSA44, AlgMLDSA65, AlgMLDSA87, "":
		return true
	}
	return false
}
func (alg Alg) IANAProhibited() bool {
	switch alg {
	case AlgRS1, AlgA128CBC, AlgA192CBC, AlgA256CBC, AlgA128CTR, AlgA192CTR, AlgA256CTR, AlgHS1:
		return true
	}
	return false
}
func (alg Alg) String() string {
	return string(alg)
}

// Crv is a set of "JSON Web Key Elliptic Curve" types from https://www.iana.org/assignments/jose/jose.xhtml as
// mentioned in https://www.rfc-editor.org/rfc/rfc7518.html#section-6.2.1.1
type Crv string

func (crv Crv) IANARegistered() bool {
	switch crv {
	case CrvP256, CrvP384, CrvP521, CrvEd25519, CrvEd448, CrvX25519, CrvX448, CrvSECP256K1, "":
		return true
	}
	return false
}
func (crv Crv) String() string {
	return string(crv)
}

// KeyOp is one of the "JSON Web Key Operations" from https://www.iana.org/assignments/jose/jose.xhtml as mentioned in
// https://www.rfc-editor.org/rfc/rfc7517#section-4.3
type KeyOp string

func (keyOp KeyOp) IANARegistered() bool {
	switch keyOp {
	case KeyOpSign, KeyOpVerify, KeyOpEncrypt, KeyOpDecrypt, KeyOpWrapKey, KeyOpUnwrapKey, KeyOpDeriveKey,
		KeyOpDeriveBits:
		return true
	}
	return false
}
func (keyOp KeyOp) String() string {
	return string(keyOp)
}

// Kty is a set of "JSON Web Key Types" from https://www.iana.org/assignments/jose/jose.xhtml as mentioned in
// https://www.rfc-editor.org/rfc/rfc7517#section-4.1
type Kty string

func (kty Kty) IANARegistered() bool {
	switch kty {
	case KtyAKP, KtyEC, KtyOKP, KtyRSA, KtyOct:
		return true
	}
	return false
}
func (kty Kty) String() string {
	return string(kty)
}

// Use is a set of "JSON Web Key Use" types from https://www.iana.org/assignments/jose/jose.xhtml as mentioned in
// https://www.rfc-editor.org/rfc/rfc7517#section-4.2
type Use string

func (use Use) IANARegistered() bool {
	switch use {
	case UseEnc, UseSig, "":
		return true
	}
	return false
}
func (use Use) String() string {
	return string(use)
}

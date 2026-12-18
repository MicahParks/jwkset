package jwkset

import (
	"fmt"
)

// keyShape is a key type and, for EC and OKP keys, a curve.
type keyShape struct {
	kty Kty
	crv Crv
}

var (
	shapesAKP  = []keyShape{{kty: KtyAKP}}
	shapesECDH = []keyShape{{kty: KtyEC, crv: CrvP256}, {kty: KtyEC, crv: CrvP384}, {kty: KtyEC, crv: CrvP521}, {kty: KtyOKP, crv: CrvX25519}, {kty: KtyOKP, crv: CrvX448}}
	shapesOct  = []keyShape{{kty: KtyOct}}
	shapesRSA  = []keyShape{{kty: KtyRSA}}

	shapesP256   = []keyShape{{kty: KtyEC, crv: CrvP256}}
	shapesP384   = []keyShape{{kty: KtyEC, crv: CrvP384}}
	shapesP521   = []keyShape{{kty: KtyEC, crv: CrvP521}}
	shapesX25519 = []keyShape{{kty: KtyOKP, crv: CrvX25519}}
	shapesX448   = []keyShape{{kty: KtyOKP, crv: CrvX448}}
)

// algShapes holds every alg in the IANA "JSON Web Signature and Encryption Algorithms" registry with the keys it is
// used with. "none" uses no key, so no key fits it.
// https://www.iana.org/assignments/jose/jose.xhtml#web-signature-encryption-algorithms
var algShapes = map[Alg][]keyShape{
	AlgHS256:            shapesOct,
	AlgHS384:            shapesOct,
	AlgHS512:            shapesOct,
	AlgRS256:            shapesRSA,
	AlgRS384:            shapesRSA,
	AlgRS512:            shapesRSA,
	AlgES256:            shapesP256,
	AlgES384:            shapesP384,
	AlgES512:            shapesP521,
	AlgPS256:            shapesRSA,
	AlgPS384:            shapesRSA,
	AlgPS512:            shapesRSA,
	AlgNone:             nil,
	AlgRSA1_5:           shapesRSA,
	AlgRSAOAEP:          shapesRSA,
	AlgRSAOAEP256:       shapesRSA,
	AlgA128KW:           shapesOct,
	AlgA192KW:           shapesOct,
	AlgA256KW:           shapesOct,
	AlgDir:              shapesOct,
	AlgECDHES:           shapesECDH,
	AlgECDHESA128KW:     shapesECDH,
	AlgECDHESA192KW:     shapesECDH,
	AlgECDHESA256KW:     shapesECDH,
	AlgA128GCMKW:        shapesOct,
	AlgA192GCMKW:        shapesOct,
	AlgA256GCMKW:        shapesOct,
	AlgPBES2HS256A128KW: shapesOct,
	AlgPBES2HS384A192KW: shapesOct,
	AlgPBES2HS512A256KW: shapesOct,
	AlgA128CBCHS256:     shapesOct,
	AlgA192CBCHS384:     shapesOct,
	AlgA256CBCHS512:     shapesOct,
	AlgA128GCM:          shapesOct,
	AlgA192GCM:          shapesOct,
	AlgA256GCM:          shapesOct,
	AlgEdDSA:            {{kty: KtyOKP, crv: CrvEd25519}, {kty: KtyOKP, crv: CrvEd448}},
	AlgRS1:              shapesRSA,
	AlgRSAOAEP384:       shapesRSA,
	AlgRSAOAEP512:       shapesRSA,
	AlgA128CBC:          shapesOct,
	AlgA192CBC:          shapesOct,
	AlgA256CBC:          shapesOct,
	AlgA128CTR:          shapesOct,
	AlgA192CTR:          shapesOct,
	AlgA256CTR:          shapesOct,
	AlgHS1:              shapesOct,
	AlgES256K:           {{kty: KtyEC, crv: CrvSECP256K1}},
	AlgEd25519:          {{kty: KtyOKP, crv: CrvEd25519}},
	AlgEd448:            {{kty: KtyOKP, crv: CrvEd448}},
	AlgMLDSA44:          shapesAKP,
	AlgMLDSA65:          shapesAKP,
	AlgMLDSA87:          shapesAKP,
	AlgHPKE0:            shapesP256,
	AlgHPKE1:            shapesP384,
	AlgHPKE2:            shapesP521,
	AlgHPKE3:            shapesX25519,
	AlgHPKE4:            shapesX25519,
	AlgHPKE5:            shapesX448,
	AlgHPKE6:            shapesX448,
	AlgHPKE7:            shapesP256,
	AlgHPKE0KE:          shapesP256,
	AlgHPKE1KE:          shapesP384,
	AlgHPKE2KE:          shapesP521,
	AlgHPKE3KE:          shapesX25519,
	AlgHPKE5KE:          shapesX448,
	AlgHPKE7KE:          shapesP256,
}

// algFits returns an error if a registered alg is not used with a key of type kty on curve crv. An empty or
// unregistered alg fits any key, as RFC 7517 Section 4.4 allows values the registry does not hold.
func algFits(alg Alg, kty Kty, crv Crv) error {
	if alg == "" {
		return nil
	}
	shapes, ok := algShapes[alg]
	if !ok {
		return nil
	}
	for _, shape := range shapes {
		if shape.kty == kty && shape.crv == crv {
			return nil
		}
	}
	if crv != "" {
		return fmt.Errorf("alg %q is not used with a %s key on curve %s", alg, kty, crv)
	}
	return fmt.Errorf("alg %q is not used with a %s key", alg, kty)
}

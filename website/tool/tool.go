package tool

import (
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"

	"github.com/MicahParks/jwkset"
)

var ErrRequest = errors.New("invalid request")

type KeyType string

const (
	KeyTypeRSA       KeyType = "RSA"
	KeyTypeECDSA     KeyType = "ECDSA"
	KeyTypeEd25519   KeyType = "Ed25519"
	KeyTypeX25519    KeyType = "X25519"
	KeyTypeMLDSA     KeyType = "ML-DSA"
	KeyTypeSymmetric KeyType = "Symmetric"
)

type GenerateReq struct {
	ALG     jwkset.ALG      `json:"alg"`
	KEYOPS  []jwkset.KEYOPS `json:"keyops"`
	KeyType KeyType         `json:"keyType"`
	KID     string          `json:"kid"`
	USE     jwkset.USE      `json:"use"`

	RSABits int        `json:"rsaBits"`
	ECCurve jwkset.CRV `json:"ecCurve"`
}

type GenerateResp struct {
	JWK   string `json:"jwk"`
	PKCS8 string `json:"pkcs8"`
	PKIX  string `json:"pkix"`
}

type InspectReq struct {
	JWK string `json:"jwk"`
}

type InspectResp struct {
	JWK   string `json:"jwk"`
	PKCS8 string `json:"pkcs8"`
	PKIX  string `json:"pkix"`
}

type PEMReq struct {
	ALG    jwkset.ALG      `json:"alg"`
	KEYOPS []jwkset.KEYOPS `json:"keyops"`
	KID    string          `json:"kid"`
	PEM    string          `json:"pem"`
	USE    jwkset.USE      `json:"use"`
}

type PEMResp struct {
	JWK string `json:"jwk"`
}

func Generate(req GenerateReq) (GenerateResp, error) {
	err := validateMetadata(req.ALG, req.KEYOPS, req.USE)
	if err != nil {
		return GenerateResp{}, err
	}
	var key any
	switch req.KeyType {
	case KeyTypeRSA:
		switch req.RSABits {
		case 1024, 2048, 4096:
		default:
			return GenerateResp{}, fmt.Errorf(`%w: "rsaBits" must be 1024, 2048, or 4096`, ErrRequest)
		}
		key, err = rsa.GenerateKey(rand.Reader, req.RSABits)
	case KeyTypeECDSA:
		var crv elliptic.Curve
		switch req.ECCurve {
		case jwkset.CrvP256:
			crv = elliptic.P256()
		case jwkset.CrvP384:
			crv = elliptic.P384()
		case jwkset.CrvP521:
			crv = elliptic.P521()
		default:
			return GenerateResp{}, fmt.Errorf(`%w: "ecCurve" must be "P-256", "P-384", or "P-521"`, ErrRequest)
		}
		key, err = ecdsa.GenerateKey(crv, rand.Reader)
	case KeyTypeEd25519:
		_, key, err = ed25519.GenerateKey(rand.Reader)
	case KeyTypeX25519:
		key, err = ecdh.X25519().GenerateKey(rand.Reader)
	case KeyTypeMLDSA:
		params, ok := mldsaParameters(req.ALG)
		if !ok {
			return GenerateResp{}, fmt.Errorf(`%w: "alg" must be "ML-DSA-44", "ML-DSA-65", or "ML-DSA-87"`, ErrRequest)
		}
		key, err = mldsa.GenerateKey(params)
	case KeyTypeSymmetric:
		b := make([]byte, 64)
		_, err = rand.Read(b)
		key = b
	default:
		return GenerateResp{}, fmt.Errorf("%w: unknown key type %q", ErrRequest, req.KeyType)
	}
	if err != nil {
		return GenerateResp{}, fmt.Errorf("failed to generate the %s key: %w", req.KeyType, err)
	}

	jwk, err := jwkset.NewJWKFromKey(key, jwkset.JWKOptions{
		Marshal:  jwkset.JWKMarshalOptions{Private: true},
		Metadata: metadata(req.ALG, req.KEYOPS, req.KID, req.USE),
	})
	if err != nil {
		return GenerateResp{}, fmt.Errorf("failed to create the JWK: %w", err)
	}
	j, err := indent(jwk)
	if err != nil {
		return GenerateResp{}, err
	}
	pkcs8, pkix, err := pemEncode(key)
	if err != nil {
		return GenerateResp{}, err
	}
	return GenerateResp{
		JWK:   j,
		PKCS8: pkcs8,
		PKIX:  pkix,
	}, nil
}

func Inspect(req InspectReq) (InspectResp, error) {
	if req.JWK == "" {
		return InspectResp{}, fmt.Errorf(`%w: "jwk" is required`, ErrRequest)
	}
	var marshal jwkset.JWKMarshal
	err := json.Unmarshal([]byte(req.JWK), &marshal)
	if err != nil {
		return InspectResp{}, fmt.Errorf("%w: failed to parse the JWK as JSON: %w", ErrRequest, err)
	}
	jwk, err := jwkset.NewJWKFromMarshal(marshal, jwkset.JWKMarshalOptions{Private: true}, jwkset.JWKValidateOptions{})
	if err != nil {
		return InspectResp{}, fmt.Errorf("%w: failed to validate the JWK: %w", ErrRequest, err)
	}
	j, err := indent(jwk)
	if err != nil {
		return InspectResp{}, err
	}
	pkcs8, pkix, err := pemEncode(jwk.Key())
	if err != nil {
		return InspectResp{}, err
	}
	return InspectResp{
		JWK:   j,
		PKCS8: pkcs8,
		PKIX:  pkix,
	}, nil
}

func PEM(req PEMReq) (PEMResp, error) {
	if req.PEM == "" {
		return PEMResp{}, fmt.Errorf(`%w: "pem" is required`, ErrRequest)
	}
	err := validateMetadata(req.ALG, req.KEYOPS, req.USE)
	if err != nil {
		return PEMResp{}, err
	}
	rawPEM := []byte(req.PEM)
	block, _ := pem.Decode(rawPEM)
	if block == nil {
		return PEMResp{}, fmt.Errorf("%w: failed to decode the PEM block", ErrRequest)
	}
	options := jwkset.JWKOptions{
		Marshal:  jwkset.JWKMarshalOptions{Private: true},
		Metadata: metadata(req.ALG, req.KEYOPS, req.KID, req.USE),
	}
	var jwk jwkset.JWK
	switch block.Type {
	case "CERTIFICATE":
		certs, err := jwkset.LoadCertificates(rawPEM)
		if err != nil {
			return PEMResp{}, fmt.Errorf("%w: failed to load the certificates: %w", ErrRequest, err)
		}
		options.X509 = jwkset.JWKX509Options{X5C: certs}
		jwk, err = jwkset.NewJWKFromX5C(options)
		if err != nil {
			return PEMResp{}, fmt.Errorf("%w: failed to create the JWK from the certificates: %w", ErrRequest, err)
		}
	default:
		key, err := jwkset.LoadX509KeyInfer(block)
		if err != nil {
			return PEMResp{}, fmt.Errorf("%w: failed to load the key: %w", ErrRequest, err)
		}
		jwk, err = jwkset.NewJWKFromKey(key, options)
		if err != nil {
			return PEMResp{}, fmt.Errorf("%w: failed to create the JWK from the key: %w", ErrRequest, err)
		}
	}
	j, err := indent(jwk)
	if err != nil {
		return PEMResp{}, err
	}
	return PEMResp{JWK: j}, nil
}

func validateMetadata(alg jwkset.ALG, keyops []jwkset.KEYOPS, use jwkset.USE) error {
	if !alg.IANARegistered() {
		return fmt.Errorf(`%w: "alg" is not an IANA registered value`, ErrRequest)
	}
	for _, o := range keyops {
		if !o.IANARegistered() {
			return fmt.Errorf(`%w: "keyops" holds a value that is not IANA registered`, ErrRequest)
		}
	}
	if !use.IANARegistered() {
		return fmt.Errorf(`%w: "use" is not an IANA registered value`, ErrRequest)
	}
	return nil
}

func metadata(alg jwkset.ALG, keyops []jwkset.KEYOPS, kid string, use jwkset.USE) jwkset.JWKMetadataOptions {
	return jwkset.JWKMetadataOptions{
		ALG:    alg,
		KEYOPS: keyops,
		KID:    kid,
		USE:    use,
	}
}

func mldsaParameters(alg jwkset.ALG) (mldsa.Parameters, bool) {
	switch alg {
	case jwkset.AlgMLDSA44:
		return mldsa.MLDSA44(), true
	case jwkset.AlgMLDSA65:
		return mldsa.MLDSA65(), true
	case jwkset.AlgMLDSA87:
		return mldsa.MLDSA87(), true
	}
	return mldsa.Parameters{}, false
}

func indent(jwk jwkset.JWK) (string, error) {
	b, err := json.MarshalIndent(jwk.Marshal(), "", "  ")
	if err != nil {
		return "", fmt.Errorf("failed to marshal the JWK: %w", err)
	}
	return string(b), nil
}

func pemEncode(key any) (pkcs8, pkix string, err error) {
	var pub any
	switch k := key.(type) {
	case []byte:
		return "", "", nil
	case *ecdh.PrivateKey, ed25519.PrivateKey, *ecdsa.PrivateKey, *mldsa.PrivateKey, *rsa.PrivateKey:
		der, err := x509.MarshalPKCS8PrivateKey(k)
		if err != nil {
			return "", "", fmt.Errorf("failed to marshal the private key as PKCS #8: %w", err)
		}
		pkcs8 = string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
		pub = k.(interface{ Public() crypto.PublicKey }).Public()
	case *ecdh.PublicKey, ed25519.PublicKey, *ecdsa.PublicKey, *mldsa.PublicKey, *rsa.PublicKey:
		pub = k
	default:
		return "", "", fmt.Errorf("%w: unsupported key type %T", ErrRequest, k)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", "", fmt.Errorf("failed to marshal the public key as PKIX: %w", err)
	}
	pkix = string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	return pkcs8, pkix, nil
}

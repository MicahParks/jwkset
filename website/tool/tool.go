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
	_ "crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"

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

type Material string

const (
	MaterialPrivate Material = "private"
	MaterialSecret  Material = "secret"
	MaterialPublic  Material = "public"
)

type Key struct {
	JWK        string   `json:"jwk"`
	PublicJWK  string   `json:"publicJWK"`
	Material   Material `json:"material"`
	Thumbprint string   `json:"thumbprint"`
	PKCS8      string   `json:"pkcs8,omitempty"`
	PKIX       string   `json:"pkix,omitempty"`
}

type GenerateReq struct {
	ALG           jwkset.ALG      `json:"alg"`
	KEYOPS        []jwkset.KEYOPS `json:"keyops"`
	KeyType       KeyType         `json:"keyType"`
	KID           string          `json:"kid"`
	ThumbprintKID bool            `json:"thumbprintKID"`
	USE           jwkset.USE      `json:"use"`

	RSABits int        `json:"rsaBits"`
	ECCurve jwkset.CRV `json:"ecCurve"`
}

type GenerateResp = Key

type InspectReq struct {
	JWK string `json:"jwk"`
}

type InspectKey struct {
	Key
	Error string `json:"error,omitempty"`
}

type InspectResp struct {
	Set       bool         `json:"set"`
	Keys      []InspectKey `json:"keys"`
	PublicSet string       `json:"publicSet,omitempty"`
}

type PEMReq struct {
	ALG           jwkset.ALG      `json:"alg"`
	KEYOPS        []jwkset.KEYOPS `json:"keyops"`
	KID           string          `json:"kid"`
	PEM           string          `json:"pem"`
	ThumbprintKID bool            `json:"thumbprintKID"`
	USE           jwkset.USE      `json:"use"`
}

type PEMResp = Key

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
		b := make([]byte, symmetricSize(req.ALG))
		_, err = rand.Read(b)
		key = b
	default:
		return GenerateResp{}, fmt.Errorf("%w: unknown key type %q", ErrRequest, req.KeyType)
	}
	if err != nil {
		return GenerateResp{}, fmt.Errorf("failed to generate the %s key: %w", req.KeyType, err)
	}

	jwk, err := newJWK(fromKey(key), jwkset.JWKOptions{
		Marshal:  jwkset.JWKMarshalOptions{Private: true},
		Metadata: metadata(req.ALG, req.KEYOPS, req.KID, req.USE),
	}, req.ThumbprintKID)
	if err != nil {
		return GenerateResp{}, fmt.Errorf("failed to create the JWK: %w", err)
	}
	return result(jwk, true)
}

func Inspect(req InspectReq) (InspectResp, error) {
	if req.JWK == "" {
		return InspectResp{}, fmt.Errorf(`%w: "jwk" is required`, ErrRequest)
	}
	var set struct {
		Keys []json.RawMessage `json:"keys"`
	}
	err := json.Unmarshal([]byte(req.JWK), &set)
	if err != nil {
		return InspectResp{}, fmt.Errorf("%w: failed to parse the input as JSON: %w", ErrRequest, err)
	}
	if set.Keys == nil {
		key, err := inspectOne([]byte(req.JWK))
		if err != nil {
			return InspectResp{}, fmt.Errorf("%w: %w", ErrRequest, err)
		}
		return InspectResp{Keys: []InspectKey{{Key: key}}}, nil
	}

	resp := InspectResp{
		Set:  true,
		Keys: make([]InspectKey, 0, len(set.Keys)),
	}
	public := jwkset.JWKSMarshal{Keys: []jwkset.JWKMarshal{}}
	for _, raw := range set.Keys {
		key, err := inspectOne(raw)
		if err != nil {
			resp.Keys = append(resp.Keys, InspectKey{Error: Message(err)})
			continue
		}
		resp.Keys = append(resp.Keys, InspectKey{Key: key})
		if key.PublicJWK != "" {
			var m jwkset.JWKMarshal
			err = json.Unmarshal([]byte(key.PublicJWK), &m)
			if err != nil {
				return InspectResp{}, fmt.Errorf("failed to parse a public JWK: %w", err)
			}
			public.Keys = append(public.Keys, m)
		}
	}
	if len(public.Keys) > 0 {
		b, err := json.MarshalIndent(public, "", "  ")
		if err != nil {
			return InspectResp{}, fmt.Errorf("failed to marshal the public JWK Set: %w", err)
		}
		resp.PublicSet = string(b)
	}
	return resp, nil
}

func inspectOne(raw []byte) (Key, error) {
	var marshal jwkset.JWKMarshal
	err := json.Unmarshal(raw, &marshal)
	if err != nil {
		return Key{}, fmt.Errorf("failed to parse the JWK as JSON: %w", err)
	}
	jwk, err := jwkset.NewJWKFromMarshal(marshal, jwkset.JWKMarshalOptions{Private: true}, jwkset.JWKValidateOptions{})
	if err != nil {
		return Key{}, fmt.Errorf("failed to validate the JWK: %w", err)
	}
	return result(jwk, true)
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
		jwk, err = newJWK(jwkset.NewJWKFromX5C, options, req.ThumbprintKID)
		if err != nil {
			return PEMResp{}, fmt.Errorf("%w: failed to create the JWK from the certificates: %w", ErrRequest, err)
		}
	default:
		key, err := jwkset.LoadX509KeyInfer(block)
		if err != nil {
			return PEMResp{}, fmt.Errorf("%w: failed to load the key: %w", ErrRequest, err)
		}
		jwk, err = newJWK(fromKey(key), options, req.ThumbprintKID)
		if err != nil {
			return PEMResp{}, fmt.Errorf("%w: failed to create the JWK from the key: %w", ErrRequest, err)
		}
	}
	return result(jwk, false)
}

func fromKey(key any) func(jwkset.JWKOptions) (jwkset.JWK, error) {
	return func(options jwkset.JWKOptions) (jwkset.JWK, error) {
		return jwkset.NewJWKFromKey(key, options)
	}
}

func newJWK(create func(jwkset.JWKOptions) (jwkset.JWK, error), options jwkset.JWKOptions, thumbprintKID bool) (jwkset.JWK, error) {
	jwk, err := create(options)
	if err != nil || !thumbprintKID {
		return jwk, err
	}
	options.Metadata.KID, err = jwk.Thumbprint(crypto.SHA256)
	if err != nil {
		return jwkset.JWK{}, fmt.Errorf("failed to compute the thumbprint: %w", err)
	}
	return create(options)
}

func result(jwk jwkset.JWK, withPEM bool) (Key, error) {
	var key Key
	var err error
	key.JWK, err = indent(jwk)
	if err != nil {
		return Key{}, err
	}
	key.Thumbprint, err = jwk.Thumbprint(crypto.SHA256)
	if err != nil {
		return Key{}, fmt.Errorf("failed to compute the thumbprint: %w", err)
	}

	switch jwk.Key().(type) {
	case []byte:
		key.Material = MaterialSecret
	case *ecdh.PrivateKey, ed25519.PrivateKey, *ecdsa.PrivateKey, *mldsa.PrivateKey, *rsa.PrivateKey:
		key.Material = MaterialPrivate
		public, err := jwkset.NewJWKFromMarshal(jwk.Marshal(), jwkset.JWKMarshalOptions{}, jwkset.JWKValidateOptions{})
		if err != nil {
			return Key{}, fmt.Errorf("failed to create the public JWK: %w", err)
		}
		key.PublicJWK, err = indent(public)
		if err != nil {
			return Key{}, err
		}
	default:
		key.Material = MaterialPublic
		key.PublicJWK = key.JWK
	}

	if withPEM {
		key.PKCS8, key.PKIX, err = pemEncode(jwk.Key())
		if err != nil {
			return Key{}, err
		}
	}
	return key, nil
}

func symmetricSize(alg jwkset.ALG) int {
	switch alg {
	case jwkset.AlgA128KW, jwkset.AlgA128GCMKW, jwkset.AlgA128GCM:
		return 16
	case jwkset.AlgA192KW, jwkset.AlgA192GCMKW, jwkset.AlgA192GCM:
		return 24
	case jwkset.AlgHS256, jwkset.AlgA256KW, jwkset.AlgA256GCMKW, jwkset.AlgA256GCM, jwkset.AlgA128CBCHS256:
		return 32
	case jwkset.AlgHS384, jwkset.AlgA192CBCHS384:
		return 48
	}
	return 64
}

func Message(err error) string {
	m := strings.TrimPrefix(err.Error(), ErrRequest.Error()+": ")
	if m == "" {
		return m
	}
	return strings.ToUpper(m[:1]) + m[1:] + "."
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

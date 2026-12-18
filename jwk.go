package jwkset

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"slices"
	"time"
)

// JWK represents a JSON Web Key. Marshaling one with encoding/json gives its public key.
type JWK struct {
	key     any
	marshal JWKMarshal  // The public members.
	private *JWKMarshal // Every member, or nil when none is private. A pointer, so fmt does not print its values.
	options JWKOptions
}

// newJWKMembers returns a JWK whose members are the given ones, private ones included.
func newJWKMembers(key any, members JWKMarshal, options JWKOptions) JWK {
	j := JWK{
		key:     key,
		marshal: members.public(),
		options: options,
	}
	if members.hasPrivate() {
		j.private = &members
	}
	return j
}

// JWKMarshalOptions are used to specify options for reading and writing the JSON of a JWK or JWK Set.
type JWKMarshalOptions struct {
	// Private is used to indicate that private key material should be read or written. When false, a private key is read
	// or written as its public key, reading a symmetric key is an error, and writing a JWK Set leaves symmetric keys
	// out.
	Private bool
}

// JWKX509Options holds the X.509 certificate information for a JWK. This data structure is not used for JSON marshaling.
type JWKX509Options struct {
	// X5C contains a chain of one or more PKIX certificates. The PKIX certificate containing the key value MUST be the
	// first certificate.
	X5C []*x509.Certificate // The PKIX certificate containing the key value MUST be the first certificate.

	// X5T is calculated automatically.
	// X5TS256 is calculated automatically.

	// X5U Is a URI that refers to a resource for an X.509 public key certificate or certificate chain.
	X5U string // https://www.rfc-editor.org/rfc/rfc7517#section-4.6
}

// JWKValidateOptions are used to specify options for validating a JWK.
type JWKValidateOptions struct {
	/*
		This package intentionally does not confirm if certificate's usage or compare that to the JWK's use parameter.
		Please open a GitHub issue if you think this should be an option.
	*/
	// CheckX509ValidTime is used to indicate that the X.509 certificate's valid time should be checked.
	CheckX509ValidTime bool
	// SkipAll skips all validation, including the check that a registered alg fits the key. Key material is checked
	// regardless: a private key must match its public key.
	SkipAll bool
	// SkipKeyOps skips the key_ops checks of RFC 7517 Section 4.3: no duplicate values, and consistency with use.
	// Values the IANA registry does not hold are always accepted.
	SkipKeyOps bool
	// SkipUse skips checking that use is consistent with key_ops, as RFC 7517 Section 4.3 requires. Values the IANA
	// registry does not hold are always accepted.
	SkipUse bool
	// SkipX5UScheme is used to skip checking if the X5U URI scheme is https.
	SkipX5UScheme bool
	// StrictPadding is used to indicate that the JWK should be validated with strict padding.
	StrictPadding bool
}

// JWKMetadataOptions are direct passthroughs into the JWKMarshal.
type JWKMetadataOptions struct {
	// ALG is the algorithm (alg).
	ALG Alg
	// KID is the key ID (kid).
	KID string
	// KEYOPS is the key operations (key_ops).
	KEYOPS []KeyOp
	// USE is the key use (use).
	USE Use
}

// JWKOptions are used to specify options for creating a JWK.
type JWKOptions struct {
	Metadata JWKMetadataOptions
	Validate JWKValidateOptions
	X509     JWKX509Options
}

// NewJWKFromKey uses the given key and options to create a JWK. It is possible to provide a private key with an X.509
// certificate, which will be validated to contain the correct public key. The JWK holds the whole key, and only
// JWK.MarshalPrivate and a Set told to write private keys give its private members.
func NewJWKFromKey(key any, options JWKOptions) (JWK, error) {
	alg, err := keyALG(key, options.Metadata.ALG)
	if err != nil {
		return JWK{}, err
	}
	options.Metadata.ALG = alg
	options.Metadata.KEYOPS = slices.Clone(options.Metadata.KEYOPS)
	options.X509.X5C = slices.Clone(options.X509.X5C)
	marshal, err := keyMarshal(key, options, true)
	if err != nil {
		return JWK{}, fmt.Errorf("failed to marshal JSON Web Key: %w", err)
	}
	if !options.Validate.SkipAll {
		err = algFits(marshal.ALG, marshal.KTY, marshal.CRV)
		if err != nil {
			return JWK{}, fmt.Errorf("%w: %w", ErrOptions, err)
		}
	}
	j := newJWKMembers(key, marshal, options)
	err = j.Validate()
	if err != nil {
		return JWK{}, fmt.Errorf("failed to validate JSON Web Key: %w", err)
	}
	return j, nil
}

// NewJWKFromRawJSON uses the given raw JSON to create a JWK.
func NewJWKFromRawJSON(j json.RawMessage, marshalOptions JWKMarshalOptions, validateOptions JWKValidateOptions) (JWK, error) {
	marshal := JWKMarshal{}
	err := json.Unmarshal(j, &marshal)
	if err != nil {
		return JWK{}, fmt.Errorf("failed to unmarshal JSON Web Key: %w", err)
	}
	return NewJWKFromMarshal(marshal, marshalOptions, validateOptions)
}

// NewJWKFromMarshal transforms a JWKMarshal into a JWK.
func NewJWKFromMarshal(marshal JWKMarshal, marshalOptions JWKMarshalOptions, validateOptions JWKValidateOptions) (JWK, error) {
	j, err := keyUnmarshal(marshal, marshalOptions, validateOptions)
	if err != nil {
		return JWK{}, fmt.Errorf("failed to unmarshal JSON Web Key: %w", err)
	}
	err = j.Validate()
	if err != nil {
		return JWK{}, fmt.Errorf("failed to validate JSON Web Key: %w", err)
	}
	return j, nil
}

// NewJWKFromX5C uses the X.509 X5C information in the options to create a JWK.
func NewJWKFromX5C(options JWKOptions) (JWK, error) {
	if len(options.X509.X5C) == 0 {
		return JWK{}, fmt.Errorf("%w: no X.509 certificates provided", ErrOptions)
	}
	cert := options.X509.X5C[0]
	key, err := x509PublicKey(cert)
	if err != nil {
		return JWK{}, fmt.Errorf("failed to read X.509 public key: %w", err)
	}
	alg, err := keyALG(key, options.Metadata.ALG)
	if err != nil {
		return JWK{}, fmt.Errorf("%w: ALG in metadata does not match ALG in X.509 certificate: %w", ErrX509Mismatch, err)
	}
	options.Metadata.ALG = alg
	options.Metadata.KEYOPS = slices.Clone(options.Metadata.KEYOPS)
	options.X509.X5C = slices.Clone(options.X509.X5C)
	marshal, err := keyMarshal(key, options, false)
	if err != nil {
		return JWK{}, fmt.Errorf("failed to marshal JSON Web Key: %w", err)
	}
	if !options.Validate.SkipAll {
		err = algFits(marshal.ALG, marshal.KTY, marshal.CRV)
		if err != nil {
			return JWK{}, fmt.Errorf("%w: %w: %w", ErrX509Mismatch, ErrOptions, err)
		}
	}
	j := newJWKMembers(key, marshal, options)
	err = j.Validate()
	if err != nil {
		return JWK{}, fmt.Errorf("failed to validate JSON Web Key: %w", err)
	}
	return j, nil
}

// Key returns the public or private cryptographic key associated with the JWK.
func (j JWK) Key() any {
	return j.key
}

// MarshalJSON returns the JSON of the JWK's public key, as Set.JSONPublic writes it. A symmetric key has no public form,
// so it returns an error wrapping ErrOptions. Marshal the result of MarshalPrivate to write private key material.
func (j JWK) MarshalJSON() ([]byte, error) {
	m, err := j.write(false)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal public JSON Web Key: %w", err)
	}
	return json.Marshal(m)
}

// MarshalPublic returns the JWK's JSON members without private key material. A symmetric key has no public form, so its
// "k" is left out and the members that describe it remain. The result is a copy, so changing it does not change the JWK.
func (j JWK) MarshalPublic() JWKMarshal {
	return j.marshal.clone()
}

// MarshalPrivate returns the JWK's JSON members, with the private key material of a private or symmetric key. The result
// is a copy, so changing it does not change the JWK.
func (j JWK) MarshalPrivate() JWKMarshal {
	return j.members().clone()
}

// members returns every member of the JWK, private ones included.
func (j JWK) members() JWKMarshal {
	if j.private != nil {
		return *j.private
	}
	return j.marshal
}

// write returns the JWK's members written from its key, in the exact forms RFC 7518 Section 6 requires whatever form
// they were read in.
func (j JWK) write(private bool) (JWKMarshal, error) {
	m, err := keyMarshal(j.key, j.options, private)
	if err != nil {
		return JWKMarshal{}, err
	}
	if len(m.X5C) == 0 {
		// Nothing to compute the thumbprints from, so they are written as they were read.
		m.X5T = j.marshal.X5T
		m.X5TS256 = j.marshal.X5TS256
	}
	return m, nil
}

// X509 returns the X.509 certificate information for the JWK. The slice is a copy, though the certificates it points
// to are shared.
func (j JWK) X509() JWKX509Options {
	x := j.options.X509
	x.X5C = slices.Clone(x.X5C)
	return x
}

// Validate validates the JWK. The JWK is automatically validated when created from a function in this package.
func (j JWK) Validate() error {
	if j.options.Validate.SkipAll {
		return nil
	}
	given := j.members()
	if !given.KTY.IANARegistered() {
		return fmt.Errorf("%w: invalid or unsupported key type %q", ErrJWKValidation, given.KTY)
	}

	if !j.options.Validate.SkipKeyOps {
		seen := make(map[KeyOp]bool, len(given.KEYOPS))
		for _, op := range given.KEYOPS {
			if seen[op] {
				return fmt.Errorf("%w: duplicate key_ops value %q", ErrJWKValidation, op)
			}
			seen[op] = true
			use, ok := keyOpUse[op]
			if !j.options.Validate.SkipUse && ok && given.USE.IANARegistered() && use != given.USE {
				return fmt.Errorf("%w: key_ops value %q is inconsistent with use %q", ErrJWKValidation, op, given.USE)
			}
		}
	}

	if len(j.options.X509.X5C) > 0 {
		cert := j.options.X509.X5C[0]
		err := x509KeyMatch(j.key, cert)
		if err != nil {
			return err
		}
		if j.options.Validate.CheckX509ValidTime {
			now := time.Now()
			if now.Before(cert.NotBefore) {
				return fmt.Errorf("%w: X.509 certificate is not yet valid", ErrJWKValidation)
			}
			if now.After(cert.NotAfter) {
				return fmt.Errorf("%w: X.509 certificate is expired", ErrJWKValidation)
			}
		}
	}

	marshalled, err := keyMarshal(j.key, j.options, true)
	if err != nil {
		return fmt.Errorf("failed to marshal JSON Web Key: %w", errors.Join(ErrJWKValidation, err))
	}

	// Remove automatically computed thumbprints if not set in given JWK.
	if given.X5T == "" {
		marshalled.X5T = ""
	}
	if given.X5TS256 == "" {
		marshalled.X5TS256 = ""
	}

	canComputeThumbprint := len(given.X5C) > 0
	if canComputeThumbprint {
		err = cmpBase64Octet(given.X5T, marshalled.X5T, j.options.Validate.StrictPadding)
		if err != nil {
			return fmt.Errorf("%w: X5T in marshal does not match X5T in marshalled", errors.Join(ErrJWKValidation, err))
		}
		err = cmpBase64Octet(given.X5TS256, marshalled.X5TS256, j.options.Validate.StrictPadding)
		if err != nil {
			return fmt.Errorf("%w: X5TS256 in marshal does not match X5TS256 in marshalled", errors.Join(ErrJWKValidation, err))
		}
	}
	if given.KTY != marshalled.KTY {
		return fmt.Errorf("%w: KTY in marshal does not match KTY in marshalled", ErrJWKValidation)
	}
	if given.CRV != marshalled.CRV {
		return fmt.Errorf("%w: CRV in marshal does not match CRV in marshalled", ErrJWKValidation)
	}
	switch given.KTY {
	case KtyEC:
		err = cmpBase64Int(given.X, marshalled.X, j.options.Validate.StrictPadding)
		if err != nil {
			return fmt.Errorf("%w: X in marshal does not match X in marshalled", errors.Join(ErrJWKValidation, err))
		}
		err = cmpBase64Int(given.Y, marshalled.Y, j.options.Validate.StrictPadding)
		if err != nil {
			return fmt.Errorf("%w: Y in marshal does not match Y in marshalled", errors.Join(ErrJWKValidation, err))
		}
		err = cmpBase64Int(given.D, marshalled.D, j.options.Validate.StrictPadding)
		if err != nil {
			return fmt.Errorf("%w: D in marshal does not match D in marshalled", errors.Join(ErrJWKValidation, err))
		}
	case KtyOKP:
		err = cmpBase64Octet(given.X, marshalled.X, j.options.Validate.StrictPadding)
		if err != nil {
			return fmt.Errorf("%w: X in marshal does not match X in marshalled", errors.Join(ErrJWKValidation, err))
		}
		err = cmpBase64Octet(given.D, marshalled.D, j.options.Validate.StrictPadding)
		if err != nil {
			return fmt.Errorf("%w: D in marshal does not match D in marshalled", errors.Join(ErrJWKValidation, err))
		}
	case KtyRSA:
		err = cmpBase64Int(given.D, marshalled.D, j.options.Validate.StrictPadding)
		if err != nil {
			return fmt.Errorf("%w: D in marshal does not match D in marshalled", errors.Join(ErrJWKValidation, err))
		}
		err = cmpBase64Int(given.N, marshalled.N, j.options.Validate.StrictPadding)
		if err != nil {
			return fmt.Errorf("%w: N in marshal does not match N in marshalled", errors.Join(ErrJWKValidation, err))
		}
		err = cmpBase64Int(given.E, marshalled.E, j.options.Validate.StrictPadding)
		if err != nil {
			return fmt.Errorf("%w: E in marshal does not match E in marshalled", errors.Join(ErrJWKValidation, err))
		}
		err = cmpBase64Int(given.P, marshalled.P, j.options.Validate.StrictPadding)
		if err != nil {
			return fmt.Errorf("%w: P in marshal does not match P in marshalled", errors.Join(ErrJWKValidation, err))
		}
		err = cmpBase64Int(given.Q, marshalled.Q, j.options.Validate.StrictPadding)
		if err != nil {
			return fmt.Errorf("%w: Q in marshal does not match Q in marshalled", errors.Join(ErrJWKValidation, err))
		}
		err = cmpBase64Int(given.DP, marshalled.DP, j.options.Validate.StrictPadding)
		if err != nil {
			return fmt.Errorf("%w: DP in marshal does not match DP in marshalled", errors.Join(ErrJWKValidation, err))
		}
		err = cmpBase64Int(given.DQ, marshalled.DQ, j.options.Validate.StrictPadding)
		if err != nil {
			return fmt.Errorf("%w: DQ in marshal does not match DQ in marshalled", errors.Join(ErrJWKValidation, err))
		}
		err = cmpBase64Int(given.QI, marshalled.QI, j.options.Validate.StrictPadding)
		if err != nil {
			return fmt.Errorf("%w: QI in marshal does not match QI in marshalled", errors.Join(ErrJWKValidation, err))
		}
		if len(given.OTH) != len(marshalled.OTH) {
			return fmt.Errorf("%w: OTH in marshal does not match OTH in marshalled", ErrJWKValidation)
		}
		for i, o := range given.OTH {
			err = cmpBase64Int(o.R, marshalled.OTH[i].R, j.options.Validate.StrictPadding)
			if err != nil {
				return fmt.Errorf("%w: OTH index %d in marshal does not match OTH in marshalled", errors.Join(ErrJWKValidation, err), i)
			}
			err = cmpBase64Int(o.D, marshalled.OTH[i].D, j.options.Validate.StrictPadding)
			if err != nil {
				return fmt.Errorf("%w: OTH index %d in marshal does not match OTH in marshalled", errors.Join(ErrJWKValidation, err), i)
			}
			err = cmpBase64Int(o.T, marshalled.OTH[i].T, j.options.Validate.StrictPadding)
			if err != nil {
				return fmt.Errorf("%w: OTH index %d in marshal does not match OTH in marshalled", errors.Join(ErrJWKValidation, err), i)
			}
		}
	case KtyOct:
		err = cmpBase64Octet(given.K, marshalled.K, j.options.Validate.StrictPadding)
		if err != nil {
			return fmt.Errorf("%w: K in marshal does not match K in marshalled", errors.Join(ErrJWKValidation, err))
		}
	case KtyAKP:
		if given.ALG != marshalled.ALG {
			return fmt.Errorf("%w: ALG in marshal does not match ALG in marshalled", ErrJWKValidation)
		}
		err = cmpBase64Octet(given.PUB, marshalled.PUB, j.options.Validate.StrictPadding)
		if err != nil {
			return fmt.Errorf("%w: PUB in marshal does not match PUB in marshalled", errors.Join(ErrJWKValidation, err))
		}
		err = cmpBase64Octet(given.PRIV, marshalled.PRIV, j.options.Validate.StrictPadding)
		if err != nil {
			return fmt.Errorf("%w: PRIV in marshal does not match PRIV in marshalled", errors.Join(ErrJWKValidation, err))
		}
	default:
		return fmt.Errorf("%w: invalid or unsupported key type %q", ErrJWKValidation, given.KTY)
	}

	if given.X5U != "" {
		u, err := url.ParseRequestURI(given.X5U)
		if err != nil {
			return fmt.Errorf("failed to parse X5U URI: %w", errors.Join(ErrJWKValidation, ErrOptions, err))
		}
		if !j.options.Validate.SkipX5UScheme && u.Scheme != "https" {
			return fmt.Errorf("%w: X5U URI scheme must be https", errors.Join(ErrJWKValidation, ErrOptions))
		}
	}

	return nil
}

// Thumbprint returns the RFC 7638 JWK thumbprint, hashed with h, as a base64url-encoded string. The hash function must
// be linked into the binary, otherwise ErrOptions is returned.
// https://www.rfc-editor.org/info/rfc7638
func (j JWK) Thumbprint(h crypto.Hash) (string, error) {
	if !h.Available() {
		return "", fmt.Errorf("%w: hash function %s is unavailable", ErrOptions, h)
	}
	_, oct := j.key.([]byte)
	m, err := keyMarshal(j.key, JWKOptions{}, oct)
	if err != nil {
		return "", fmt.Errorf("failed to marshal JSON Web Key for thumbprint: %w", err)
	}
	data := map[string]string{"kty": string(m.KTY)}
	switch m.KTY {
	case KtyEC:
		data["crv"] = string(m.CRV)
		data["x"] = m.X
		data["y"] = m.Y
	case KtyOKP:
		data["crv"] = string(m.CRV)
		data["x"] = m.X
	case KtyRSA:
		data["e"] = m.E
		data["n"] = m.N
	case KtyOct:
		data["k"] = m.K
	case KtyAKP:
		data["alg"] = string(m.ALG)
		data["pub"] = m.PUB
	default:
		return "", fmt.Errorf("%w: thumbprint for key type %q", ErrUnsupportedKey, m.KTY)
	}

	b, err := json.Marshal(data)
	if err != nil {
		return "", fmt.Errorf("failed to marshal JSON Web Key thumbprint members: %w", err)
	}
	// RFC 7638 Section 3's form, members sorted with no whitespace or escapes beyond JSON's, is RFC 8785's for these
	// members, whose names are ASCII and whose values are strings.
	canonical := jsontext.Value(b)
	err = canonical.Canonicalize()
	if err != nil {
		return "", fmt.Errorf("failed to canonicalize JSON Web Key thumbprint members: %w", err)
	}
	out := h.New()
	_, _ = out.Write(canonical)
	return base64.RawURLEncoding.EncodeToString(out.Sum(nil)), nil
}

func cmpBase64Int(first, second string, strictPadding bool) error {
	if first == second {
		return nil
	}
	var b []byte
	var err error
	if strictPadding {
		b, err = base64.RawURLEncoding.Strict().DecodeString(first)
		if err != nil {
			return fmt.Errorf("failed to decode Base64 raw URL decode first string: %w", err)
		}
	} else {
		b, err = base64urlTrailingPadding(first)
		if err != nil {
			return fmt.Errorf("failed to decode Base64 URL (remove trailing padding) decode first string: %w", err)
		}
	}
	fLen := len(b)
	f := new(big.Int).SetBytes(b)
	if strictPadding {
		b, err = base64.RawURLEncoding.Strict().DecodeString(second)
		if err != nil {
			return fmt.Errorf("failed to decode Base64 raw URL decode second string: %w", err)
		}
	} else {
		b, err = base64urlTrailingPadding(second)
		if err != nil {
			return fmt.Errorf("failed to decode Base64 URL (remove trailing padding) decode second string: %w", err)
		}
	}
	sLen := len(b)
	s := new(big.Int).SetBytes(b)
	if f.Cmp(s) != 0 {
		return fmt.Errorf("%w: the parsed integers do not match", ErrJWKValidation)
	}
	if strictPadding && fLen != sLen {
		return fmt.Errorf("%w: the Base64 raw URL inputs do not have matching padding", errors.Join(ErrJWKValidation, ErrPadding))
	}
	return nil
}

func cmpBase64Octet(first, second string, strictPadding bool) error {
	if first == second {
		return nil
	}
	var f, s []byte
	var err error
	if strictPadding {
		f, err = base64.RawURLEncoding.Strict().DecodeString(first)
		if err != nil {
			return fmt.Errorf("failed to decode Base64 raw URL decode first string: %w", err)
		}
		s, err = base64.RawURLEncoding.Strict().DecodeString(second)
		if err != nil {
			return fmt.Errorf("failed to decode Base64 raw URL decode second string: %w", err)
		}
	} else {
		f, err = base64urlTrailingPadding(first)
		if err != nil {
			return fmt.Errorf("failed to decode Base64 URL (remove trailing padding) decode first string: %w", err)
		}
		s, err = base64urlTrailingPadding(second)
		if err != nil {
			return fmt.Errorf("failed to decode Base64 URL (remove trailing padding) decode second string: %w", err)
		}
	}
	if !bytes.Equal(f, s) {
		return fmt.Errorf("%w: the parsed octets do not match", ErrJWKValidation)
	}
	return nil
}

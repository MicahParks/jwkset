package jwkset

import (
	"errors"
	"fmt"
	"strings"
)

var (
	// ErrInvalidKey indicates that a key's material is cryptographically invalid.
	ErrInvalidKey = errors.New("invalid key")
	// ErrJWKValidation indicates that a JWK failed to validate.
	ErrJWKValidation = errors.New("failed to validate JWK")
	// ErrKeyNotFound is returned by a KeyReader when no key has the given key ID.
	ErrKeyNotFound = errors.New("key not found")
	// ErrKeyUnmarshalParameter indicates that a JWK's attributes are invalid and cannot be unmarshaled.
	ErrKeyUnmarshalParameter = errors.New("unable to unmarshal JWK due to invalid attributes")
	// ErrOptions indicates that the given options caused an error.
	ErrOptions = errors.New("the given options caused an error")
	// ErrPadding indicates that there is invalid padding.
	ErrPadding = errors.New("padding error")
	// ErrSkippedKey is in the tree of every error that JWKSMarshal.JWKSlice and JWKSMarshal.ToSet return for a skipped
	// key.
	ErrSkippedKey = errors.New("JWK skipped")
	// ErrUnsupportedKey indicates a key is not supported.
	ErrUnsupportedKey = errors.New("unsupported key")
	// ErrX509Infer is returned when the key type cannot be inferred from the PEM block type.
	ErrX509Infer = errors.New("failed to infer X509 key type")
	// ErrX509Mismatch indicates that the X.509 certificate does not match the key.
	ErrX509Mismatch = errors.New("the X.509 certificate does not match the key")
)

// SkippedKeysError is the error JWKSMarshal.JWKSlice and JWKSMarshal.ToSet return when they skip any key. The keys they
// return alongside it are the ones that were not skipped.
type SkippedKeysError struct {
	// Keys holds one error for each skipped key, in the order of JWKSMarshal.Keys.
	Keys []*SkippedKeyError
}

func (e *SkippedKeysError) Error() string {
	if len(e.Keys) == 1 {
		return e.Keys[0].Error()
	}
	reasons := make([]string, len(e.Keys))
	for i, k := range e.Keys {
		reasons[i] = k.reason()
	}
	return fmt.Sprintf("%d JWKs skipped: %s", len(e.Keys), strings.Join(reasons, "; "))
}

// Unwrap returns each *SkippedKeyError, so errors.Is and errors.AsType see every skipped key's reason.
func (e *SkippedKeysError) Unwrap() []error {
	errs := make([]error, len(e.Keys))
	for i, k := range e.Keys {
		errs[i] = k
	}
	return errs
}

// SkippedKeyError describes one skipped key. It holds no key material, so it is safe to log.
type SkippedKeyError struct {
	// Index is the key's position in JWKSMarshal.Keys. It identifies the key even when key IDs repeat or are absent.
	Index int
	// KID is the key's ID, or empty if it has none.
	KID string
	// Err is why the key was skipped. It wraps ErrUnsupportedKey for a key type, curve, or algorithm this package does
	// not support. Otherwise it wraps an error such as ErrKeyUnmarshalParameter, ErrInvalidKey, ErrJWKValidation, or
	// ErrOptions.
	Err error
}

func (e *SkippedKeyError) Error() string {
	return ErrSkippedKey.Error() + ": " + e.reason()
}

// Unwrap returns ErrSkippedKey and Err.
func (e *SkippedKeyError) Unwrap() []error {
	return []error{ErrSkippedKey, e.Err}
}

func (e *SkippedKeyError) reason() string {
	if e.KID == "" {
		return fmt.Sprintf("index %d: %s", e.Index, e.Err)
	}
	return fmt.Sprintf("index %d (kid %q): %s", e.Index, e.KID, e.Err)
}

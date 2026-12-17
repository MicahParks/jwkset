package jwkset

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestSkippedKeysError(t *testing.T) {
	cause := errors.New("cause")
	unsupported := &SkippedKeyError{Index: 0, KID: "ed448", Err: ErrUnsupportedKey}
	invalid := &SkippedKeyError{Index: 3, Err: cause}

	testCases := map[string]struct {
		err         *SkippedKeysError
		message     string
		unsupported bool
	}{
		"One": {
			err:         &SkippedKeysError{Keys: []*SkippedKeyError{unsupported}},
			message:     `JWK skipped: index 0 (kid "ed448"): unsupported key`,
			unsupported: true,
		},
		"Two": {
			err:         &SkippedKeysError{Keys: []*SkippedKeyError{unsupported, invalid}},
			message:     `2 JWKs skipped: index 0 (kid "ed448"): unsupported key; index 3: cause`,
			unsupported: true,
		},
		"NoKID": {
			err:     &SkippedKeysError{Keys: []*SkippedKeyError{invalid}},
			message: `JWK skipped: index 3: cause`,
		},
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			var err error = tc.err
			if err.Error() != tc.message {
				t.Fatalf("Unexpected message.\n  Actual: %s\n  Expected: %s", err, tc.message)
			}
			if !errors.Is(err, ErrSkippedKey) {
				t.Fatal("Expected ErrSkippedKey.")
			}
			if errors.Is(err, ErrUnsupportedKey) != tc.unsupported {
				t.Fatalf("errors.Is(err, ErrUnsupportedKey) should be %t.", tc.unsupported)
			}
			skipped, ok := errors.AsType[*SkippedKeyError](err)
			if !ok || skipped != tc.err.Keys[0] {
				t.Fatal("errors.AsType should find the first *SkippedKeyError.")
			}
		})
	}
}

func TestSkippedKeysErrorPatterns(t *testing.T) {
	unsupported := &SkippedKeyError{Index: 1, KID: "ed448", Err: fmt.Errorf("%w: curve Ed448", ErrUnsupportedKey)}
	invalid := &SkippedKeyError{Index: 4, KID: "bad", Err: fmt.Errorf("%w: %w: off the curve", ErrKeyUnmarshalParameter, ErrInvalidKey)}
	err := fmt.Errorf("loading the JWK Set: %w", &SkippedKeysError{Keys: []*SkippedKeyError{unsupported, invalid}})

	// A lenient caller ignores skipped keys.
	if !errors.Is(err, ErrSkippedKey) {
		t.Fatal("A wrapped SkippedKeysError should still be ErrSkippedKey.")
	}

	// Every skipped key's reason is visible through the whole error.
	for _, sentinel := range []error{ErrUnsupportedKey, ErrKeyUnmarshalParameter, ErrInvalidKey} {
		if !errors.Is(err, sentinel) {
			t.Fatalf("The error should wrap %v.", sentinel)
		}
	}
	if errors.Is(err, ErrJWKValidation) {
		t.Fatal("The error should not wrap a reason no key had.")
	}

	// A caller finds which keys were skipped, and sorts them by reason.
	skipped, ok := errors.AsType[*SkippedKeysError](err)
	if !ok || len(skipped.Keys) != 2 {
		t.Fatal("errors.AsType should find the *SkippedKeysError.")
	}
	var strict []*SkippedKeyError
	for _, k := range skipped.Keys {
		if !errors.Is(k.Err, ErrUnsupportedKey) {
			strict = append(strict, k)
		}
	}
	if len(strict) != 1 || strict[0].Index != 4 || strict[0].KID != "bad" {
		t.Fatalf("Only the invalid key should fail a policy that tolerates unsupported keys, got %v.", strict)
	}
	if !errors.Is(strict[0], ErrSkippedKey) || !errors.Is(strict[0], ErrInvalidKey) {
		t.Fatal("A *SkippedKeyError should wrap ErrSkippedKey and its reason.")
	}

	// errors.Is on the other sentinels is not fooled by ErrSkippedKey.
	if errors.Is(err, ErrKeyNotFound) || errors.Is(errors.New("other"), ErrSkippedKey) {
		t.Fatal("Unrelated errors should not match.")
	}
}

func TestSkippedKeyErrorEscapesKID(t *testing.T) {
	err := &SkippedKeyError{Index: 2, KID: "a\"b\nc", Err: ErrUnsupportedKey}
	want := `JWK skipped: index 2 (kid "a\"b\nc"): unsupported key`
	if err.Error() != want {
		t.Fatalf("The key ID should be quoted so a log line cannot be split.\n  Actual: %s\n  Expected: %s", err, want)
	}
	if strings.Contains(err.Error(), "\n") {
		t.Fatal("The message should hold no newline.")
	}
}

package jwkset

import (
	"errors"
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

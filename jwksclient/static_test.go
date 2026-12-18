package jwksclient

import (
	"context"
	"slices"
	"testing"

	"github.com/MicahParks/jwkset"
)

func TestStatic(t *testing.T) {
	testCases := map[string]struct {
		keys []string
	}{
		"None": {},
		"One":  {keys: []string{"a"}},
		"Many": {keys: []string{"a", "b", "a"}},
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			keys := make([]jwkset.JWK, len(tc.keys))
			for i, k := range tc.keys {
				keys[i] = newTestJWK(t, k, k)
			}
			src := Static(keys...)
			if len(keys) > 0 {
				keys[0] = newTestJWK(t, "changed", "changed")
			}
			for range 2 {
				fetched, err := src.Fetch(context.Background())
				if err != nil {
					t.Fatalf("Failed to fetch. %s", err)
				}
				if got := keyStrings(fetched.Keys); !slices.Equal(got, tc.keys) {
					t.Fatalf("Expected %v, got %v.", tc.keys, got)
				}
				if fetched.MaxAge != 0 || fetched.Skipped != nil {
					t.Fatalf("Expected no max age and no skipped keys.")
				}
				if len(fetched.Keys) > 0 {
					fetched.Keys[0] = newTestJWK(t, "changed", "changed")
				}
			}
		})
	}
}

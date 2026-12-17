package jwkset

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"sync"
	"testing"
)

func TestSetKeyRead(t *testing.T) {
	first := newSetTestJWK(t, []byte("first"), "shared")
	second := newSetTestJWK(t, []byte("second"), "shared")
	other := newSetTestJWK(t, []byte("other"), "other")
	noKID := newSetTestJWK(t, []byte("no kid"), "")
	set := NewSet(first, other, second, noKID)

	testCases := map[string]struct {
		kid      string
		expected [][]byte
	}{
		"Repeated": {kid: "shared", expected: [][]byte{[]byte("first"), []byte("second")}},
		"Single":   {kid: "other", expected: [][]byte{[]byte("other")}},
		"Empty":    {kid: "", expected: [][]byte{[]byte("no kid")}},
		"Missing":  {kid: "missing"},
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			keys, err := set.KeyRead(context.Background(), tc.kid)
			if len(tc.expected) == 0 {
				if !errors.Is(err, ErrKeyNotFound) {
					t.Fatalf("Expected ErrKeyNotFound. %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("Failed to read keys. %s", err)
			}
			if len(keys) != len(tc.expected) {
				t.Fatalf("Expected %d keys, got %d.", len(tc.expected), len(keys))
			}
			for i, key := range keys {
				if !bytes.Equal(key.Key().([]byte), tc.expected[i]) {
					t.Fatalf("Key %d does not match.", i)
				}
			}
		})
	}
}

func TestSetKeyDelete(t *testing.T) {
	testCases := map[string]struct {
		kid       string
		removed   int
		remaining int
	}{
		"Repeated": {kid: "shared", removed: 2, remaining: 1},
		"Single":   {kid: "other", removed: 1, remaining: 2},
		"Missing":  {kid: "missing", removed: 0, remaining: 3},
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			set := NewSet(
				newSetTestJWK(t, []byte("first"), "shared"),
				newSetTestJWK(t, []byte("other"), "other"),
				newSetTestJWK(t, []byte("second"), "shared"),
			)
			if removed := set.KeyDelete(tc.kid); removed != tc.removed {
				t.Fatalf("Expected %d removed, got %d.", tc.removed, removed)
			}
			keys, _ := set.KeyReadAll(context.Background())
			if len(keys) != tc.remaining {
				t.Fatalf("Expected %d remaining, got %d.", tc.remaining, len(keys))
			}
		})
	}
}

func TestSetKeyAppendKeyReplaceAll(t *testing.T) {
	var set Set
	set.KeyAppend(newSetTestJWK(t, []byte("first"), "kid"))
	set.KeyAppend(newSetTestJWK(t, []byte("second"), "kid"), newSetTestJWK(t, []byte("third"), "other"))
	keys, err := set.KeyReadAll(context.Background())
	if err != nil {
		t.Fatalf("Failed to read keys. %s", err)
	}
	if len(keys) != 3 {
		t.Fatalf("Appending a repeated key ID should keep both keys. Got %d keys.", len(keys))
	}

	given := []JWK{newSetTestJWK(t, []byte("new"), "new")}
	set.KeyReplaceAll(given)
	given[0] = newSetTestJWK(t, []byte("changed"), "changed")
	keys, _ = set.KeyReadAll(context.Background())
	if len(keys) != 1 || keys[0].Marshal().KID != "new" {
		t.Fatalf("KeyReplaceAll should hold its own copy of the given keys.")
	}
	keys[0] = given[0]
	again, _ := set.KeyReadAll(context.Background())
	if again[0].Marshal().KID != "new" {
		t.Fatalf("KeyReadAll should return a copy.")
	}
}

func TestSetJSON(t *testing.T) {
	set := NewSet(newSetTestJWK(t, []byte("secret"), "hmac"))
	testCases := map[string]struct {
		marshal func() (json.RawMessage, error)
		keys    int
	}{
		"JSON":        {marshal: set.JSON, keys: 1},
		"JSONPublic":  {marshal: set.JSONPublic, keys: 0},
		"JSONPrivate": {marshal: set.JSONPrivate, keys: 1},
		"Empty":       {marshal: NewSet().JSONPublic, keys: 0},
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			raw, err := tc.marshal()
			if err != nil {
				t.Fatalf("Failed to marshal. %s", err)
			}
			var jwks struct {
				Keys []JWKMarshal `json:"keys"`
			}
			err = json.Unmarshal(raw, &jwks)
			if err != nil {
				t.Fatalf("Failed to unmarshal. %s", err)
			}
			if jwks.Keys == nil || len(jwks.Keys) != tc.keys {
				t.Fatalf("Expected a keys array of %d, got %s.", tc.keys, raw)
			}
		})
	}
}

func TestSetConcurrent(t *testing.T) {
	set := NewSet()
	jwk := newSetTestJWK(t, []byte("key"), "kid")
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 100 {
				set.KeyAppend(jwk)
				_, _ = set.KeyRead(context.Background(), "kid")
				_, _ = set.JSONPrivate()
				set.KeyDelete("kid")
			}
		})
	}
	wg.Wait()
}

func newSetTestJWK(t *testing.T, key []byte, kid string) JWK {
	options := JWKOptions{
		Marshal:  JWKMarshalOptions{Private: true},
		Metadata: JWKMetadataOptions{KID: kid},
	}
	jwk, err := NewJWKFromKey(key, options)
	if err != nil {
		t.Fatalf("Failed to create JWK. %s", err)
	}
	return jwk
}

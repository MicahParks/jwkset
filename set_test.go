package jwkset

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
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
	set.KeyReplaceAll(given...)
	given[0] = newSetTestJWK(t, []byte("changed"), "changed")
	keys, _ = set.KeyReadAll(context.Background())
	if len(keys) != 1 || keys[0].MarshalPublic().KID != "new" {
		t.Fatalf("KeyReplaceAll should hold its own copy of the given keys.")
	}
	keys[0] = given[0]
	again, _ := set.KeyReadAll(context.Background())
	if again[0].MarshalPublic().KID != "new" {
		t.Fatalf("KeyReadAll should return a copy.")
	}

	set.KeyReplaceAll()
	keys, _ = set.KeyReadAll(context.Background())
	if len(keys) != 0 {
		t.Fatalf("KeyReplaceAll with no keys should empty the set. Got %d keys.", len(keys))
	}
}

func TestSetJSON(t *testing.T) {
	set := NewSet(newSetTestJWK(t, []byte("secret"), "hmac"))
	testCases := map[string]struct {
		marshal func() (json.RawMessage, error)
		keys    int
	}{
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
		Metadata: JWKMetadataOptions{KID: kid},
	}
	jwk, err := NewJWKFromKey(key, options)
	if err != nil {
		t.Fatalf("Failed to create JWK. %s", err)
	}
	return jwk
}

func TestSetZeroValue(t *testing.T) {
	var set Set
	_, err := set.KeyRead(context.Background(), "")
	if !errors.Is(err, ErrKeyNotFound) {
		t.Fatalf("An empty set should not find a key. %v", err)
	}
	keys, err := set.KeyReadAll(context.Background())
	if err != nil || len(keys) != 0 {
		t.Fatalf("An empty set should have no keys. %v", err)
	}
	if removed := set.KeyDelete(""); removed != 0 {
		t.Fatalf("Deleting from an empty set should remove nothing, removed %d.", removed)
	}
	for name, marshal := range map[string]func() (json.RawMessage, error){"JSONPublic": set.JSONPublic, "JSONPrivate": set.JSONPrivate} {
		raw, err := marshal()
		if err != nil || string(raw) != `{"keys":[]}` {
			t.Fatalf("%s of an empty set should be an empty keys array, got %s. %v", name, raw, err)
		}
	}
}

func TestSetNewSetCopies(t *testing.T) {
	given := []JWK{newSetTestJWK(t, []byte("first"), "first")}
	set := NewSet(given...)
	given[0] = newSetTestJWK(t, []byte("changed"), "changed")
	keys, _ := set.KeyReadAll(context.Background())
	if keys[0].MarshalPublic().KID != "first" {
		t.Fatal("NewSet should hold its own copy of the given keys.")
	}
}

func TestSetKeyReadOrder(t *testing.T) {
	set := NewSet()
	set.KeyAppend(newSetTestJWK(t, []byte("a"), "kid"), newSetTestJWK(t, []byte("b"), "other"))
	set.KeyAppend(newSetTestJWK(t, []byte("c"), "kid"))
	set.KeyDelete("other")
	set.KeyAppend(newSetTestJWK(t, []byte("d"), "kid"))
	keys, err := set.KeyRead(context.Background(), "kid")
	if err != nil {
		t.Fatalf("Failed to read keys. %s", err)
	}
	var got []string
	for _, key := range keys {
		got = append(got, string(key.Key().([]byte)))
	}
	if strings.Join(got, "") != "acd" {
		t.Fatalf("Keys should be in the order added, got %v.", got)
	}

	// The keys returned are the caller's to change.
	keys[0] = JWK{}
	again, _ := set.KeyRead(context.Background(), "kid")
	if again[0].MarshalPublic().KID != "kid" {
		t.Fatal("KeyRead should return a copy.")
	}
}

func TestSetJSONContents(t *testing.T) {
	rsaKey := newJWK(t, makeRSA(t), JWKOptions{Metadata: JWKMetadataOptions{KID: "rsa"}})
	ecKey := newJWK(t, makeECDSAP256(t), JWKOptions{Metadata: JWKMetadataOptions{KID: "ec"}})
	edPublic := newJWK(t, makeEdDSA(t).Public(), JWKOptions{Metadata: JWKMetadataOptions{KID: "ed"}})
	edPrivateKey := newJWK(t, makeEdDSA(t), JWKOptions{Metadata: JWKMetadataOptions{KID: "ed-private"}})
	oct := newSetTestJWK(t, []byte("secret"), "oct")
	set := NewSet(rsaKey, ecKey, edPublic, edPrivateKey, oct)

	testCases := map[string]struct {
		marshal func() (json.RawMessage, error)
		kids    []string
		private map[string]bool
	}{
		"JSONPublic": {
			marshal: set.JSONPublic,
			kids:    []string{"rsa", "ec", "ed", "ed-private"},
		},
		"JSONPrivate": {
			marshal: set.JSONPrivate,
			kids:    []string{"rsa", "ec", "ed", "ed-private", "oct"},
			private: map[string]bool{"rsa": true, "ec": true, "ed-private": true, "oct": true},
		},
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			raw, err := tc.marshal()
			if err != nil {
				t.Fatalf("Failed to marshal. %s", err)
			}
			var jwks struct {
				Keys []map[string]any `json:"keys"`
			}
			err = json.Unmarshal(raw, &jwks)
			if err != nil {
				t.Fatalf("Failed to unmarshal. %s", err)
			}
			if len(jwks.Keys) != len(tc.kids) {
				t.Fatalf("Expected %d keys, got %d: %s", len(tc.kids), len(jwks.Keys), raw)
			}
			for i, key := range jwks.Keys {
				kid := key["kid"].(string)
				if kid != tc.kids[i] {
					t.Fatalf("Key %d should be %q, got %q.", i, tc.kids[i], kid)
				}
				hasPrivate := false
				for _, member := range privateMembers {
					if _, ok := key[member]; ok {
						hasPrivate = true
					}
				}
				if hasPrivate != tc.private[kid] {
					t.Fatalf("Key %q should have private members: %t.", kid, tc.private[kid])
				}
			}

			// What was written reads back.
			var parsed JWKSMarshal
			err = json.Unmarshal(raw, &parsed)
			if err != nil {
				t.Fatalf("Failed to unmarshal. %s", err)
			}
			loaded, err := parsed.ToSet(JWKMarshalOptions{Private: true}, JWKValidateOptions{})
			if err != nil {
				t.Fatalf("Failed to read the JWK Set written. %s", err)
			}
			keys, _ := loaded.KeyReadAll(context.Background())
			if len(keys) != len(tc.kids) {
				t.Fatalf("Expected %d keys read back, got %d.", len(tc.kids), len(keys))
			}
		})
	}
}

func TestSetMarshalInvalidKey(t *testing.T) {
	set := NewSet(newSetTestJWK(t, []byte("secret"), "oct"), JWK{})
	_, err := set.JSONPublic()
	if !errors.Is(err, ErrUnsupportedKey) {
		t.Fatalf("Writing a zero JWK should fail with ErrUnsupportedKey. %v", err)
	}
	_, err = set.MarshalWithOptions(JWKMarshalOptions{Private: true})
	if !errors.Is(err, ErrUnsupportedKey) {
		t.Fatalf("Writing a zero JWK should fail with ErrUnsupportedKey. %v", err)
	}
}

func TestSetKeyReader(t *testing.T) {
	read := func(r KeyReader) int {
		keys, err := r.KeyRead(context.Background(), "kid")
		if err != nil {
			t.Fatalf("Failed to read through KeyReader. %s", err)
		}
		return len(keys)
	}
	if n := read(NewSet(newSetTestJWK(t, []byte("a"), "kid"), newSetTestJWK(t, []byte("b"), "kid"))); n != 2 {
		t.Fatalf("Expected 2 keys, got %d.", n)
	}
}

func TestSetConcurrentAll(t *testing.T) {
	set := NewSet()
	keys := []JWK{newSetTestJWK(t, []byte("a"), "a"), newSetTestJWK(t, []byte("b"), "b")}
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() {
			for range 50 {
				switch i % 4 {
				case 0:
					set.KeyReplaceAll(keys...)
				case 1:
					set.KeyAppend(keys...)
					set.KeyDelete("a")
				case 2:
					_, _ = set.KeyReadAll(context.Background())
					_, _ = set.JSONPublic()
				case 3:
					_, _ = set.MarshalWithOptions(JWKMarshalOptions{Private: true})
				}
			}
		})
	}
	wg.Wait()
}

func TestSetMarshalJSON(t *testing.T) {
	set := NewSet(
		newJWK(t, makeECDSAP256(t), JWKOptions{Metadata: JWKMetadataOptions{KID: "ec"}}),
		newSetTestJWK(t, []byte("secret"), "oct"),
	)
	want, err := set.JSONPublic()
	if err != nil {
		t.Fatalf("Failed to marshal public keys. %s", err)
	}
	got, err := json.Marshal(set)
	if err != nil {
		t.Fatalf("Failed to marshal. %s", err)
	}
	if string(got) != string(want) {
		t.Fatalf("json.Marshal should give the public keys, got %s.", got)
	}
	got, err = json.Marshal(struct {
		JWKS *Set `json:"jwks"`
	}{JWKS: new(Set)})
	if err != nil || string(got) != `{"jwks":{"keys":[]}}` {
		t.Fatalf("An empty set should have an empty keys array, got %s. %v", got, err)
	}
}

// TestSetKeepsThumbprints checks that a certificate thumbprint read without the certificate is written back.
func TestSetKeepsThumbprints(t *testing.T) {
	cert := selfSignedCertificate(t, makeECDSAP256(t))
	marshal := newJWK(t, makeECDSAP256(t), JWKOptions{X509: JWKX509Options{X5C: []*x509.Certificate{cert}}}).MarshalPublic()
	marshal.X5C = nil
	jwk := newJWKFromMarshal(t, marshal, JWKMarshalOptions{})
	written, err := NewSet(jwk).MarshalWithOptions(JWKMarshalOptions{})
	if err != nil {
		t.Fatalf("Failed to write the JWK Set. %s", err)
	}
	if marshal.X5T == "" || !reflect.DeepEqual(written.Keys[0], marshal) {
		t.Fatalf("The JWK written should be the one read, got %+v.", written.Keys[0])
	}
}

func TestSetMarshalWithOptionsCopies(t *testing.T) {
	set := NewSet(newJWK(t, makeECDSAP256(t), JWKOptions{Metadata: JWKMetadataOptions{KEYOPS: []KeyOp{KeyOpVerify}}}))
	for range 2 {
		written, err := set.MarshalWithOptions(JWKMarshalOptions{})
		if err != nil {
			t.Fatalf("Failed to write the JWK Set. %s", err)
		}
		if written.Keys[0].KEYOPS[0] != KeyOpVerify {
			t.Fatal("Changing what MarshalWithOptions returns should not change the set.")
		}
		written.Keys[0].KEYOPS[0] = KeyOpSign
	}
}

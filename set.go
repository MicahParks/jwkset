package jwkset

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"sync"
)

// KeyReader reads JWKs by key ID. Set implements it, and so does the client in
// github.com/MicahParks/jwkset/jwksclient.
type KeyReader interface {
	// KeyRead returns every key with the given key ID, in order. Key IDs may repeat, as RFC 7517 Section 4.5 allows. It
	// returns an error wrapping ErrKeyNotFound when no key has the key ID.
	KeyRead(ctx context.Context, kid string) ([]JWK, error)
	// KeyReadAll returns every key, in order.
	KeyReadAll(ctx context.Context) ([]JWK, error)
}

var _ KeyReader = (*Set)(nil)

// Set is a JWK Set held in memory. It is safe for concurrent use, and its zero value is an empty set. Key IDs may
// repeat, as RFC 7517 Section 4.5 allows. Marshaling one with encoding/json gives its public keys.
type Set struct {
	keys []JWK
	mux  sync.RWMutex
}

// NewSet returns a set holding the given keys.
func NewSet(keys ...JWK) *Set {
	return &Set{keys: slices.Clone(keys)}
}

// KeyRead returns every key with the given key ID, in the order they were added. It returns an error wrapping
// ErrKeyNotFound when no key has the key ID. The context is unused: it is there to implement KeyReader.
func (s *Set) KeyRead(_ context.Context, kid string) ([]JWK, error) {
	s.mux.RLock()
	defer s.mux.RUnlock()
	var keys []JWK
	for _, jwk := range s.keys {
		if jwk.marshal.KID == kid {
			keys = append(keys, jwk)
		}
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("%w: kid %q", ErrKeyNotFound, kid)
	}
	return keys, nil
}

// KeyReadAll returns every key, in the order they were added. It never returns an error. The context is unused: it is
// there to implement KeyReader.
func (s *Set) KeyReadAll(_ context.Context) ([]JWK, error) {
	return s.snapshot(), nil
}

// KeyAppend adds the keys to the end of the set. A key whose key ID is already in the set is added beside it, not in
// its place: use KeyDelete first to replace it.
func (s *Set) KeyAppend(keys ...JWK) {
	s.mux.Lock()
	defer s.mux.Unlock()
	s.keys = append(s.keys, keys...)
}

// KeyDelete removes every key with the given key ID. It returns how many it removed.
func (s *Set) KeyDelete(kid string) int {
	s.mux.Lock()
	defer s.mux.Unlock()
	before := len(s.keys)
	s.keys = slices.DeleteFunc(s.keys, func(jwk JWK) bool {
		return jwk.marshal.KID == kid
	})
	return before - len(s.keys)
}

// KeyReplaceAll replaces every key in the set with the given keys.
func (s *Set) KeyReplaceAll(keys ...JWK) {
	s.mux.Lock()
	defer s.mux.Unlock()
	s.keys = slices.Clone(keys)
}

// MarshalJSON returns the JSON of the set's public keys, the same as JSONPublic.
func (s *Set) MarshalJSON() ([]byte, error) {
	return s.JSONPublic()
}

// JSONPublic returns the JSON representation of the set's public keys. Symmetric keys are left out.
func (s *Set) JSONPublic() (json.RawMessage, error) {
	return s.JSONWithOptions(JWKMarshalOptions{})
}

// JSONPrivate returns the JSON representation of the set with its public and private key material.
func (s *Set) JSONPrivate() (json.RawMessage, error) {
	return s.JSONWithOptions(JWKMarshalOptions{Private: true})
}

// JSONWithOptions returns the JSON representation of the set with the given options.
func (s *Set) JSONWithOptions(marshalOptions JWKMarshalOptions) (json.RawMessage, error) {
	jwks, err := s.MarshalWithOptions(marshalOptions)
	if err != nil {
		return nil, err
	}
	return json.Marshal(jwks)
}

// MarshalWithOptions returns the set as a type that can be marshaled into JSON, with the given options. Symmetric keys are
// left out without JWKMarshalOptions.Private.
func (s *Set) MarshalWithOptions(marshalOptions JWKMarshalOptions) (JWKSMarshal, error) {
	keys := s.snapshot()
	jwks := JWKSMarshal{Keys: make([]JWKMarshal, 0, len(keys))}
	for _, key := range keys {
		if _, oct := key.key.([]byte); oct && !marshalOptions.Private {
			continue
		}
		marshal, err := key.write(marshalOptions.Private)
		if err != nil {
			return JWKSMarshal{}, fmt.Errorf("failed to marshal key with kid %q: %w", key.marshal.KID, err)
		}
		jwks.Keys = append(jwks.Keys, marshal)
	}
	return jwks, nil
}

func (s *Set) snapshot() []JWK {
	s.mux.RLock()
	defer s.mux.RUnlock()
	return slices.Clone(s.keys)
}

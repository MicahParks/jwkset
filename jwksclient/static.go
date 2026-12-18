package jwksclient

import (
	"context"
	"slices"

	"github.com/MicahParks/jwkset"
)

type staticSource struct {
	keys []jwkset.JWK
}

// Static returns a Source that always supplies the given keys and never fails.
func Static(keys ...jwkset.JWK) Source {
	return staticSource{keys: slices.Clone(keys)}
}

func (s staticSource) Fetch(context.Context) (Fetched, error) {
	return Fetched{Keys: slices.Clone(s.keys)}, nil
}

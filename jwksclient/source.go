package jwksclient

import (
	"context"
	"time"

	"github.com/MicahParks/jwkset"
)

// Source supplies keys. HTTP and Static are provided; a source that reads keys from elsewhere, such as a gRPC service or
// a database, implements it. A Client calls Fetch from background goroutines, never concurrently for one source.
type Source interface {
	// Fetch returns the source's current keys. The context carries Options.FetchTimeout and ends when the Client's does.
	Fetch(ctx context.Context) (Fetched, error)
}

// Fetched is the result of a successful Source.Fetch.
type Fetched struct {
	// Keys replaces the source's cached keys.
	Keys []jwkset.JWK
	// MaxAge is how long the source reports the keys stay fresh, such as an HTTP response's Cache-Control max-age. When
	// it is positive, the Client fetches again after MaxAge, held between one minute and Options.RefreshInterval, the
	// floor dropping to Options.RefreshInterval when that is less: a source whose reported freshness has already run
	// out returns time.Nanosecond, the smallest positive duration, to be fetched again at that floor. Zero means the
	// source reports no freshness, and the Client fetches again after Options.RefreshInterval.
	MaxAge time.Duration
	// Skipped names the keys the source skipped, or is nil if it skipped none. The Client passes it to
	// Options.RefreshErrorHandler on every fetch.
	Skipped *jwkset.SkippedKeysError
}

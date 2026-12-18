package jwksclient

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"reflect"
	"sync"
	"time"

	"github.com/MicahParks/jwkset"
)

const (
	defaultRefreshInterval      = time.Hour
	defaultRefreshUnknownKIDMin = 5 * time.Minute
	defaultFetchTimeout         = time.Minute
	minRefreshDelay             = time.Minute
	backoffBase                 = 10 * time.Second
	backoffJitter               = 0.1
)

// Options configures a Client.
type Options struct {
	// Sources supply the keys. At least one is required, and none may be nil. KeyRead and KeyReadAll return keys in
	// this order.
	Sources []Source
	// RefreshInterval is the longest a source goes between successful fetches, and the cap on the backoff after a
	// failed one. Zero means one hour. A value under one minute is honored and lowers the one-minute floor on
	// Fetched.MaxAge to match, so every source is fetched that often.
	RefreshInterval time.Duration
	// RefreshUnknownKIDMin is the shortest time between two refreshes that KeyRead starts for a key ID no source has.
	// Zero means five minutes; a negative value turns that refresh off.
	RefreshUnknownKIDMin time.Duration
	// FetchTimeout bounds each fetch. Zero means one minute.
	FetchTimeout time.Duration
	// RefreshErrorHandler receives each failed fetch and each fetch's Fetched.Skipped, whose errors wrap
	// jwkset.ErrSkippedKey. It is called from background goroutines, possibly several at once, even for one source, and
	// not after the Client's context ends. It runs after the callers waiting on that fetch are released, so it may call
	// the Client's methods; a Refresh from it fetches again at once, without backoff. Nil drops the errors.
	RefreshErrorHandler func(ctx context.Context, err error)
	// RequireFirstFetch makes New fail when the first fetch of any source fails, returning the failed fetches' errors
	// joined, rather than passing them to RefreshErrorHandler and retrying them in the background.
	RequireFirstFetch bool
}

// Client reads keys from the caches of its sources, which it refreshes in the background until the context given to
// New ends. It is safe for concurrent use. Create it with New or NewDefault.
type Client struct {
	ctx                  context.Context
	sources              []*source
	refreshInterval      time.Duration
	refreshUnknownKIDMin time.Duration
	fetchTimeout         time.Duration
	errorHandler         func(ctx context.Context, err error)
	holdFailures         bool
	clock                clock
	jitter               func() float64
	wg                   sync.WaitGroup

	mux            sync.Mutex
	unknown        *refresh
	unknownStarted time.Time
}

var _ jwkset.KeyReader = (*Client)(nil)

// New returns a Client for the given options, or an error wrapping jwkset.ErrOptions if they are invalid. It returns
// after the first fetch of every source, which run at once. A source whose first fetch fails is retried in the
// background; until it succeeds, KeyRead finds none of that source's keys. With Options.RequireFirstFetch, New returns
// the failure instead. The background refreshes end when ctx does.
func New(ctx context.Context, o Options) (*Client, error) {
	return newClient(ctx, o, realClock{}, rand.Float64)
}

// NewDefault returns a Client for HTTP sources at the given URLs, each with the default HTTPOptions. It logs failed
// fetches to slog.Default at the error level and skipped keys at the warn level, each with the error and the source's
// URL.
func NewDefault(ctx context.Context, urls ...string) (*Client, error) {
	sources := make([]Source, len(urls))
	for i, u := range urls {
		s, err := HTTP(u, HTTPOptions{})
		if err != nil {
			return nil, err
		}
		sources[i] = s
	}
	return New(ctx, Options{
		Sources: sources,
		RefreshErrorHandler: func(ctx context.Context, err error) {
			if errors.Is(err, jwkset.ErrSkippedKey) {
				slog.Default().WarnContext(ctx, "Skipped keys in JWK Set.",
					"error", err,
					"url", sourceURL(err),
				)
				return
			}
			slog.Default().ErrorContext(ctx, "Failed to refresh JWK Set.",
				"error", err,
				"url", sourceURL(err),
			)
		},
	})
}

func newClient(ctx context.Context, o Options, clk clock, jitter func() float64) (*Client, error) {
	if len(o.Sources) == 0 {
		return nil, fmt.Errorf("%w: at least one source is required", jwkset.ErrOptions)
	}
	if o.RefreshInterval < 0 {
		return nil, fmt.Errorf("%w: refresh interval %s is negative", jwkset.ErrOptions, o.RefreshInterval)
	}
	if o.FetchTimeout < 0 {
		return nil, fmt.Errorf("%w: fetch timeout %s is negative", jwkset.ErrOptions, o.FetchTimeout)
	}
	c := &Client{
		ctx:                  ctx,
		sources:              make([]*source, len(o.Sources)),
		refreshInterval:      cmp.Or(o.RefreshInterval, defaultRefreshInterval),
		refreshUnknownKIDMin: cmp.Or(o.RefreshUnknownKIDMin, defaultRefreshUnknownKIDMin),
		fetchTimeout:         cmp.Or(o.FetchTimeout, defaultFetchTimeout),
		errorHandler:         o.RefreshErrorHandler,
		clock:                clk,
		jitter:               jitter,
	}
	for i, src := range o.Sources {
		if src == nil {
			return nil, fmt.Errorf("%w: source %d is nil", jwkset.ErrOptions, i)
		}
		s := &source{
			c:     c,
			index: i,
			src:   src,
			cache: jwkset.NewSet(),
			wake:  make(chan struct{}, 1),
		}
		if h, ok := src.(*httpSource); ok {
			s.url = h.url
		}
		c.sources[i] = s
	}
	// The first fetches' failures go to New's caller instead of the handler when they fail New.
	c.holdFailures = o.RequireFirstFetch
	err := c.refreshAll().wait(context.Background(), nil)
	if err != nil && o.RequireFirstFetch {
		return nil, fmt.Errorf("first fetch failed: %w", err)
	}
	c.holdFailures = false
	for _, s := range c.sources {
		// Each first fetch left a wake-up that the scheduler, which starts after them, must not see.
		<-s.wake
		c.wg.Go(s.schedule)
	}
	return c, nil
}

// KeyRead returns every key with the given key ID from the sources' caches, in the order of Options.Sources. When none
// has it, KeyRead refreshes every source, unless that refresh is turned off or the last one started less than
// Options.RefreshUnknownKIDMin ago. It looks again as each source's fetch ends, so a slow source does not delay a key
// another one has, and waits for the fetches until ctx ends. When no key is found, the error wraps
// jwkset.ErrKeyNotFound, along with ctx's error if ctx ended first and the errors of any failed fetches.
func (c *Client) KeyRead(ctx context.Context, kid string) ([]jwkset.JWK, error) {
	var keys []jwkset.JWK
	found := func() bool {
		keys = c.read(ctx, kid)
		return len(keys) > 0
	}
	if found() {
		return keys, nil
	}
	if c.refreshUnknownKIDMin < 0 {
		return nil, fmt.Errorf("%w: kid %q", jwkset.ErrKeyNotFound, kid)
	}
	r, started := c.unknownKIDRefresh()
	var err error
	if started {
		err = r.wait(ctx, found)
	}
	// Without a refresh, read again anyway: the last one may have finished since the first read.
	if found() {
		return keys, nil
	}
	if !started {
		return nil, fmt.Errorf("%w: kid %q, and the last refresh for an unknown key ID started less than %s ago",
			jwkset.ErrKeyNotFound, kid, c.refreshUnknownKIDMin)
	}
	if err != nil {
		return nil, fmt.Errorf("%w: kid %q: %w", jwkset.ErrKeyNotFound, kid, err)
	}
	return nil, fmt.Errorf("%w: kid %q", jwkset.ErrKeyNotFound, kid)
}

// KeyReadAll returns every cached key, the sources' keys in the order of Options.Sources. It never fetches and never
// returns an error.
func (c *Client) KeyReadAll(ctx context.Context) ([]jwkset.JWK, error) {
	var keys []jwkset.JWK
	for _, s := range c.sources {
		k, _ := s.cache.KeyReadAll(ctx)
		keys = append(keys, k...)
	}
	return keys, nil
}

// Refresh fetches every source now and waits for the fetches until ctx ends. A source already being fetched is not
// fetched again: Refresh waits for that fetch. The error joins the errors of the failed fetches, or is ctx's error if
// ctx ended first. Each fetch replaces the source's cache on success and reschedules its next fetch either way.
func (c *Client) Refresh(ctx context.Context) error {
	return c.refreshAll().wait(ctx, nil)
}

func (c *Client) read(ctx context.Context, kid string) []jwkset.JWK {
	var keys []jwkset.JWK
	for _, s := range c.sources {
		k, _ := s.cache.KeyRead(ctx, kid)
		keys = append(keys, k...)
	}
	return keys
}

// unknownKIDRefresh returns the refresh in flight for an unknown key ID, else starts one, unless the last one started
// less than refreshUnknownKIDMin ago.
func (c *Client) unknownKIDRefresh() (*refresh, bool) {
	c.mux.Lock()
	defer c.mux.Unlock()
	now := c.clock.now()
	if c.unknown != nil {
		if !c.unknown.done() {
			return c.unknown, true
		}
		if now.Sub(c.unknownStarted) < c.refreshUnknownKIDMin {
			return nil, false
		}
	}
	c.unknown = c.refreshAll()
	c.unknownStarted = now
	return c.unknown, true
}

func (c *Client) refreshAll() *refresh {
	r := &refresh{calls: make([]*call, len(c.sources))}
	for i, s := range c.sources {
		r.calls[i] = s.fetch()
	}
	return r
}

func (c *Client) report(err error) {
	if c.errorHandler == nil || c.ctx.Err() != nil {
		return
	}
	c.errorHandler(c.ctx, err)
}

func (c *Client) successDelay(maxAge time.Duration) time.Duration {
	if maxAge <= 0 {
		return c.refreshInterval
	}
	return min(max(maxAge, minRefreshDelay), c.refreshInterval)
}

func (c *Client) backoff(failures int) time.Duration {
	d := backoffBase
	for range failures - 1 {
		if d > c.refreshInterval/2 {
			d = c.refreshInterval
			break
		}
		d *= 2
	}
	jittered := time.Duration(float64(d) * (1 - backoffJitter + 2*backoffJitter*c.jitter()))
	return min(jittered, c.refreshInterval)
}

type source struct {
	c     *Client
	index int
	src   Source
	url   string
	cache *jwkset.Set
	wake  chan struct{}

	mux      sync.Mutex
	inflight *call
	due      time.Time
	failures int
}

type call struct {
	done chan struct{}
	err  error
}

// fetch returns the source's fetch in flight, else starts one.
func (s *source) fetch() *call {
	s.mux.Lock()
	defer s.mux.Unlock()
	return s.fetchLocked()
}

func (s *source) fetchLocked() *call {
	if s.inflight != nil {
		return s.inflight
	}
	cl := &call{done: make(chan struct{})}
	s.inflight = cl
	s.c.wg.Go(func() {
		s.run(cl)
	})
	return cl
}

func (s *source) run(cl *call) {
	ctx, cancel := context.WithTimeout(s.c.ctx, s.c.fetchTimeout)
	fetched, err := s.src.Fetch(ctx)
	cancel()
	now := s.c.clock.now()
	s.mux.Lock()
	if err == nil {
		s.cache.KeyReplaceAll(fetched.Keys...)
		s.failures = 0
		s.due = now.Add(s.c.successDelay(fetched.MaxAge))
	} else {
		s.failures++
		s.due = now.Add(s.c.backoff(s.failures))
	}
	s.inflight = nil
	s.mux.Unlock()
	select {
	case s.wake <- struct{}{}:
	default:
	}
	if err != nil {
		cl.err = &sourceError{index: s.index, url: s.url, err: err}
	}
	hold := s.c.holdFailures
	close(cl.done)
	// Reported once the waiters are released, so a handler that calls KeyRead doesn't wait on the fetch it reports.
	if err != nil {
		if !hold {
			s.c.report(cl.err)
		}
	} else if fetched.Skipped != nil {
		s.c.report(&sourceError{index: s.index, url: s.url, err: fetched.Skipped})
	}
}

func (s *source) schedule() {
	for {
		s.mux.Lock()
		due := s.due
		s.mux.Unlock()
		t := s.c.clock.newTimer(due.Sub(s.c.clock.now()))
		select {
		case <-s.c.ctx.Done():
			t.stop()
			return
		case <-s.wake:
			t.stop()
		case <-t.c():
			if cl := s.fetchIfDue(); cl != nil {
				<-cl.done
				// The fetch left a wake-up, and only this goroutine takes them.
				<-s.wake
			}
		}
	}
}

// fetchIfDue returns nil when a fetch since the timer was set moved the next one later.
func (s *source) fetchIfDue() *call {
	s.mux.Lock()
	defer s.mux.Unlock()
	if s.c.clock.now().Before(s.due) {
		return nil
	}
	return s.fetchLocked()
}

type refresh struct {
	calls []*call
}

// wait waits for every call, or until ctx ends or enough returns true. It asks enough, unless nil, each time a call ends,
// in whatever order they do.
func (r *refresh) wait(ctx context.Context, enough func() bool) error {
	cases := make([]reflect.SelectCase, len(r.calls), len(r.calls)+1)
	for i, cl := range r.calls {
		cases[i] = reflect.SelectCase{Dir: reflect.SelectRecv, Chan: reflect.ValueOf(cl.done)}
	}
	cases = append(cases, reflect.SelectCase{Dir: reflect.SelectRecv, Chan: reflect.ValueOf(ctx.Done())})
	errs := make([]error, len(r.calls))
	for range r.calls {
		i, _, _ := reflect.Select(cases)
		if i == len(r.calls) {
			return ctx.Err()
		}
		if enough != nil && enough() {
			return nil
		}
		errs[i] = r.calls[i].err
		cases[i].Chan = reflect.Value{} // Select ignores a case with a zero Chan.
	}
	return errors.Join(errs...)
}

func (r *refresh) done() bool {
	for _, cl := range r.calls {
		select {
		case <-cl.done:
		default:
			return false
		}
	}
	return true
}

type sourceError struct {
	index int
	url   string
	err   error
}

func (e *sourceError) Error() string {
	return fmt.Sprintf("source %d: %s", e.index, e.err)
}

func (e *sourceError) Unwrap() error {
	return e.err
}

func sourceURL(err error) string {
	if e, ok := errors.AsType[*sourceError](err); ok {
		return e.url
	}
	return ""
}

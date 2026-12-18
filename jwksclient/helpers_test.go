package jwksclient

import (
	"context"
	"errors"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/MicahParks/jwkset"
)

var errBoom = errors.New("boom")

// fakeClock fires timers only when advanced. Every timer created is reported on armed with its duration, so a test can
// wait for a scheduler to settle and check the delay it chose.
type fakeClock struct {
	mux     sync.Mutex
	current time.Time
	timers  map[*fakeTimer]struct{}
	armed   chan time.Duration
}

type fakeTimer struct {
	clk *fakeClock
	at  time.Time
	ch  chan time.Time
}

func newFakeClock() *fakeClock {
	return &fakeClock{
		current: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		timers:  make(map[*fakeTimer]struct{}),
		armed:   make(chan time.Duration, 1000),
	}
}

func (f *fakeClock) now() time.Time {
	f.mux.Lock()
	defer f.mux.Unlock()
	return f.current
}

func (f *fakeClock) newTimer(d time.Duration) timer {
	f.mux.Lock()
	t := &fakeTimer{clk: f, at: f.current.Add(d), ch: make(chan time.Time, 1)}
	if d <= 0 {
		t.ch <- f.current
	} else {
		f.timers[t] = struct{}{}
	}
	f.mux.Unlock()
	f.armed <- d
	return t
}

func (f *fakeClock) advance(d time.Duration) {
	f.mux.Lock()
	defer f.mux.Unlock()
	f.current = f.current.Add(d)
	for t := range f.timers {
		if !t.at.After(f.current) {
			t.ch <- f.current
			delete(f.timers, t)
		}
	}
}

func (t *fakeTimer) c() <-chan time.Time {
	return t.ch
}

func (t *fakeTimer) stop() bool {
	t.clk.mux.Lock()
	defer t.clk.mux.Unlock()
	_, ok := t.clk.timers[t]
	delete(t.clk.timers, t)
	return ok
}

func expectArmed(t *testing.T, clk *fakeClock, want time.Duration) {
	t.Helper()
	if got := <-clk.armed; got != want {
		t.Fatalf("Expected the next fetch in %s, got %s.", want, got)
	}
}

type sourceFunc func(ctx context.Context) (Fetched, error)

func (f sourceFunc) Fetch(ctx context.Context) (Fetched, error) {
	return f(ctx)
}

type result struct {
	fetched Fetched
	err     error
}

// scriptSource returns the results a test sends, one per fetch, and blocks until the next arrives or the fetch's
// context ends.
type scriptSource struct {
	calls   atomic.Int64
	started chan struct{}
	results chan result
}

func newScriptSource() *scriptSource {
	return &scriptSource{
		started: make(chan struct{}, 1000),
		results: make(chan result, 1000),
	}
}

func (s *scriptSource) Fetch(ctx context.Context) (Fetched, error) {
	s.calls.Add(1)
	s.started <- struct{}{}
	select {
	case r := <-s.results:
		return r.fetched, r.err
	case <-ctx.Done():
		return Fetched{}, ctx.Err()
	}
}

// gatedSource returns first on its first fetch. Every later fetch waits for gate to close, or for its context to end,
// and returns later.
type gatedSource struct {
	calls   atomic.Int64
	started chan struct{}
	gate    chan struct{}
	first   []jwkset.JWK
	later   []jwkset.JWK
}

func newGatedSource(first, later []jwkset.JWK) *gatedSource {
	return &gatedSource{
		started: make(chan struct{}, 1000),
		gate:    make(chan struct{}),
		first:   first,
		later:   later,
	}
}

func (g *gatedSource) Fetch(ctx context.Context) (Fetched, error) {
	if g.calls.Add(1) == 1 {
		return Fetched{Keys: g.first}, nil
	}
	g.started <- struct{}{}
	select {
	case <-g.gate:
		return Fetched{Keys: g.later}, nil
	case <-ctx.Done():
		return Fetched{}, ctx.Err()
	}
}

type errorRecorder struct {
	mux  sync.Mutex
	cond *sync.Cond
	errs []error
}

func newErrorRecorder() *errorRecorder {
	r := &errorRecorder{}
	r.cond = sync.NewCond(&r.mux)
	return r
}

func (r *errorRecorder) handle(_ context.Context, err error) {
	r.mux.Lock()
	defer r.mux.Unlock()
	r.errs = append(r.errs, err)
	r.cond.Broadcast()
}

// wait returns the reported errors once there are at least n. The Client reports a fetch's error after releasing the
// callers waiting on that fetch, so a test that has seen the fetch end waits for its report.
func (r *errorRecorder) wait(n int) []error {
	r.mux.Lock()
	defer r.mux.Unlock()
	for len(r.errs) < n {
		r.cond.Wait()
	}
	return slices.Clone(r.errs)
}

func (r *errorRecorder) get() []error {
	r.mux.Lock()
	defer r.mux.Unlock()
	return slices.Clone(r.errs)
}

// newTestClient returns a client on a fake clock whose jitter is zero. Its context ends, and its goroutines must exit,
// when the test does.
func newTestClient(t *testing.T, o Options) (*Client, *fakeClock, context.CancelFunc) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	clk := newFakeClock()
	c, err := newClient(ctx, o, clk, func() float64 { return 0.5 })
	if err != nil {
		cancel()
		t.Fatalf("Failed to create client. %s", err)
	}
	t.Cleanup(func() {
		cancel()
		c.wg.Wait()
	})
	return c, clk, cancel
}

func newTestJWK(t *testing.T, key, kid string) jwkset.JWK {
	t.Helper()
	jwk, err := jwkset.NewJWKFromKey([]byte(key), jwkset.JWKOptions{
		Marshal:  jwkset.JWKMarshalOptions{Private: true},
		Metadata: jwkset.JWKMetadataOptions{KID: kid},
	})
	if err != nil {
		t.Fatalf("Failed to create JWK. %s", err)
	}
	return jwk
}

func keyStrings(keys []jwkset.JWK) []string {
	s := make([]string, len(keys))
	for i, k := range keys {
		s[i] = string(k.Key().([]byte))
	}
	return s
}

func kids(keys []jwkset.JWK) []string {
	s := make([]string, len(keys))
	for i, k := range keys {
		s[i] = k.Marshal().KID
	}
	return s
}

func readAllKIDs(t *testing.T, c *Client) []string {
	t.Helper()
	keys, err := c.KeyReadAll(context.Background())
	if err != nil {
		t.Fatalf("Failed to read all keys. %s", err)
	}
	return kids(keys)
}

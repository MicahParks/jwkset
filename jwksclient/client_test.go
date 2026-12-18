package jwksclient

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/MicahParks/jwkset"
)

func TestNewInvalidOptions(t *testing.T) {
	testCases := map[string]struct {
		options   Options
		errSubstr string
	}{
		"NoSources":       {options: Options{}, errSubstr: "at least one source"},
		"EmptySources":    {options: Options{Sources: []Source{}}, errSubstr: "at least one source"},
		"NilSource":       {options: Options{Sources: []Source{Static(), nil}}, errSubstr: "source 1 is nil"},
		"NegativeRefresh": {options: Options{Sources: []Source{Static()}, RefreshInterval: -time.Second}, errSubstr: "refresh interval"},
		"NegativeTimeout": {options: Options{Sources: []Source{Static()}, FetchTimeout: -time.Second}, errSubstr: "fetch timeout"},
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			c, err := New(context.Background(), tc.options)
			if !errors.Is(err, jwkset.ErrOptions) {
				t.Fatalf("Expected ErrOptions. %v", err)
			}
			if !strings.Contains(err.Error(), tc.errSubstr) {
				t.Fatalf("Expected an error containing %q. %s", tc.errSubstr, err)
			}
			if c != nil {
				t.Fatalf("Expected no client.")
			}
		})
	}
}

func TestNewDefaults(t *testing.T) {
	testCases := map[string]struct {
		options              Options
		refreshInterval      time.Duration
		refreshUnknownKIDMin time.Duration
		fetchTimeout         time.Duration
	}{
		"Zero": {
			refreshInterval:      time.Hour,
			refreshUnknownKIDMin: 5 * time.Minute,
			fetchTimeout:         time.Minute,
		},
		"Custom": {
			options: Options{
				RefreshInterval:      2 * time.Hour,
				RefreshUnknownKIDMin: time.Minute,
				FetchTimeout:         30 * time.Second,
			},
			refreshInterval:      2 * time.Hour,
			refreshUnknownKIDMin: time.Minute,
			fetchTimeout:         30 * time.Second,
		},
		"UnknownKIDRefreshOff": {
			options:              Options{RefreshUnknownKIDMin: -1},
			refreshInterval:      time.Hour,
			refreshUnknownKIDMin: -1,
			fetchTimeout:         time.Minute,
		},
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			deadlines := make(chan time.Duration, 1)
			tc.options.Sources = []Source{sourceFunc(func(ctx context.Context) (Fetched, error) {
				deadline, ok := ctx.Deadline()
				if !ok {
					deadlines <- 0
				} else {
					deadlines <- time.Until(deadline)
				}
				return Fetched{}, nil
			})}
			c, clk, _ := newTestClient(t, tc.options)
			if c.refreshInterval != tc.refreshInterval {
				t.Fatalf("Expected refresh interval %s, got %s.", tc.refreshInterval, c.refreshInterval)
			}
			if c.refreshUnknownKIDMin != tc.refreshUnknownKIDMin {
				t.Fatalf("Expected unknown kid minimum %s, got %s.", tc.refreshUnknownKIDMin, c.refreshUnknownKIDMin)
			}
			if c.fetchTimeout != tc.fetchTimeout {
				t.Fatalf("Expected fetch timeout %s, got %s.", tc.fetchTimeout, c.fetchTimeout)
			}
			remaining := <-deadlines
			if remaining <= 0 || remaining > tc.fetchTimeout {
				t.Fatalf("Expected the fetch to have a deadline within %s, got %s.", tc.fetchTimeout, remaining)
			}
			expectArmed(t, clk, tc.refreshInterval)
		})
	}
}

func TestNewCopiesSources(t *testing.T) {
	sources := []Source{Static(newTestJWK(t, "a", "a"))}
	c, _, _ := newTestClient(t, Options{Sources: sources})
	sources[0] = Static(newTestJWK(t, "b", "b"))
	if err := c.Refresh(context.Background()); err != nil {
		t.Fatalf("Failed to refresh. %s", err)
	}
	if got := readAllKIDs(t, c); !slices.Equal(got, []string{"a"}) {
		t.Fatalf("Expected the sources given to New, got %v.", got)
	}
}

func TestKeyReadSourceOrder(t *testing.T) {
	first := Static(newTestJWK(t, "first-shared", "shared"), newTestJWK(t, "first-only", "first"))
	second := Static(newTestJWK(t, "second-shared", "shared"), newTestJWK(t, "second-shared-again", "shared"))
	third := Static(newTestJWK(t, "third-only", "third"))
	c, _, _ := newTestClient(t, Options{Sources: []Source{third, second, first}, RefreshUnknownKIDMin: -1})

	testCases := map[string]struct {
		kid  string
		keys []string
	}{
		"AcrossSources": {kid: "shared", keys: []string{"second-shared", "second-shared-again", "first-shared"}},
		"FirstSource":   {kid: "third", keys: []string{"third-only"}},
		"LastSource":    {kid: "first", keys: []string{"first-only"}},
		"Missing":       {kid: "missing"},
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			keys, err := c.KeyRead(context.Background(), tc.kid)
			if len(tc.keys) == 0 {
				if !errors.Is(err, jwkset.ErrKeyNotFound) || !strings.Contains(err.Error(), tc.kid) {
					t.Fatalf("Expected ErrKeyNotFound naming the kid. %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("Failed to read keys. %s", err)
			}
			if got := keyStrings(keys); !slices.Equal(got, tc.keys) {
				t.Fatalf("Expected %v, got %v.", tc.keys, got)
			}
		})
	}

	all, err := c.KeyReadAll(context.Background())
	if err != nil {
		t.Fatalf("Failed to read all keys. %s", err)
	}
	want := []string{"third-only", "second-shared", "second-shared-again", "first-shared", "first-only"}
	if got := keyStrings(all); !slices.Equal(got, want) {
		t.Fatalf("Expected %v, got %v.", want, got)
	}
}

func TestKeyReadUnknownKID(t *testing.T) {
	src := newGatedSource(
		[]jwkset.JWK{newTestJWK(t, "a", "a")},
		[]jwkset.JWK{newTestJWK(t, "a", "a"), newTestJWK(t, "b", "b")},
	)
	c, clk, _ := newTestClient(t, Options{Sources: []Source{src}})

	const callers = 16
	results := make(chan error, callers)
	for range callers {
		go func() {
			keys, err := c.KeyRead(context.Background(), "b")
			if err == nil && !slices.Equal(keyStrings(keys), []string{"b"}) {
				err = fmt.Errorf("unexpected keys %v", keyStrings(keys))
			}
			results <- err
		}()
	}
	<-src.started
	close(src.gate)
	for range callers {
		if err := <-results; err != nil {
			t.Fatalf("Failed to read the new key. %s", err)
		}
	}
	if calls := src.calls.Load(); calls != 2 {
		t.Fatalf("Expected the callers to share one refresh, got %d fetches.", calls)
	}

	_, err := c.KeyRead(context.Background(), "c")
	if !errors.Is(err, jwkset.ErrKeyNotFound) || !strings.Contains(err.Error(), "less than 5m0s ago") {
		t.Fatalf("Expected ErrKeyNotFound without a refresh. %v", err)
	}
	clk.advance(5*time.Minute - time.Nanosecond)
	_, err = c.KeyRead(context.Background(), "c")
	if !errors.Is(err, jwkset.ErrKeyNotFound) || src.calls.Load() != 2 {
		t.Fatalf("Expected ErrKeyNotFound without a refresh. %v", err)
	}

	clk.advance(time.Nanosecond)
	_, err = c.KeyRead(context.Background(), "c")
	if !errors.Is(err, jwkset.ErrKeyNotFound) || !strings.Contains(err.Error(), `kid "c"`) {
		t.Fatalf("Expected ErrKeyNotFound naming the kid. %v", err)
	}
	if strings.Contains(err.Error(), "less than") {
		t.Fatalf("Expected a refresh. %s", err)
	}
	if calls := src.calls.Load(); calls != 3 {
		t.Fatalf("Expected a refresh once the interval passed, got %d fetches.", calls)
	}

	if _, err = c.KeyRead(context.Background(), "b"); err != nil {
		t.Fatalf("Failed to read a cached key. %s", err)
	}
	if calls := src.calls.Load(); calls != 3 {
		t.Fatalf("Expected a cached key to need no fetch, got %d fetches.", calls)
	}
}

func TestKeyReadUnknownKIDOff(t *testing.T) {
	src := newGatedSource([]jwkset.JWK{newTestJWK(t, "a", "a")}, nil)
	c, _, _ := newTestClient(t, Options{Sources: []Source{src}, RefreshUnknownKIDMin: -1})
	for range 3 {
		_, err := c.KeyRead(context.Background(), "b")
		if !errors.Is(err, jwkset.ErrKeyNotFound) || !strings.Contains(err.Error(), `kid "b"`) {
			t.Fatalf("Expected ErrKeyNotFound naming the kid. %v", err)
		}
	}
	if calls := src.calls.Load(); calls != 1 {
		t.Fatalf("Expected no refresh, got %d fetches.", calls)
	}
}

func TestUnknownKIDRefreshJoinsInFlight(t *testing.T) {
	src := newGatedSource(nil, nil)
	c, clk, _ := newTestClient(t, Options{Sources: []Source{src}})

	first, ok := c.unknownKIDRefresh()
	if !ok {
		t.Fatalf("Expected a refresh.")
	}
	<-src.started
	clk.advance(10 * time.Minute)
	joined, ok := c.unknownKIDRefresh()
	if !ok || joined != first {
		t.Fatalf("Expected the refresh in flight, even after the minimum interval.")
	}
	close(src.gate)
	if err := first.wait(context.Background(), nil); err != nil {
		t.Fatalf("Failed to refresh. %s", err)
	}

	next, ok := c.unknownKIDRefresh()
	if !ok || next == first {
		t.Fatalf("Expected a new refresh, since the last started 10 minutes ago.")
	}
	if err := next.wait(context.Background(), nil); err != nil {
		t.Fatalf("Failed to refresh. %s", err)
	}
	if _, ok = c.unknownKIDRefresh(); ok {
		t.Fatalf("Expected no refresh within the minimum interval.")
	}
	if calls := src.calls.Load(); calls != 3 {
		t.Fatalf("Expected 3 fetches, got %d.", calls)
	}
}

func TestKeyReadUnknownKIDPartialFailure(t *testing.T) {
	testCases := map[string]struct {
		kid  string
		keys []string
		err  []error
	}{
		"KeyInHealthySource":  {kid: "b", keys: []string{"b"}},
		"LastGoodKeyInFailed": {kid: "a", keys: []string{"a"}},
		"KeyNowhere":          {kid: "z", err: []error{jwkset.ErrKeyNotFound, errBoom}},
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			keyA := newTestJWK(t, "a", "a")
			var failingCalls atomic.Int64
			failing := sourceFunc(func(context.Context) (Fetched, error) {
				if failingCalls.Add(1) == 1 {
					return Fetched{Keys: []jwkset.JWK{keyA}}, nil
				}
				return Fetched{}, errBoom
			})
			healthy := newGatedSource(
				[]jwkset.JWK{newTestJWK(t, "x", "x")},
				[]jwkset.JWK{newTestJWK(t, "x", "x"), newTestJWK(t, "b", "b")},
			)
			close(healthy.gate)
			recorder := newErrorRecorder()
			c, _, _ := newTestClient(t, Options{
				Sources:             []Source{failing, healthy},
				RefreshErrorHandler: recorder.handle,
			})
			if _, err := c.KeyRead(context.Background(), "x"); err != nil {
				t.Fatalf("Failed to read a cached key. %s", err)
			}

			keys, err := c.KeyRead(context.Background(), tc.kid)
			for _, target := range tc.err {
				if !errors.Is(err, target) {
					t.Fatalf("Expected %v. %v", target, err)
				}
			}
			if len(tc.err) > 0 {
				if !strings.Contains(err.Error(), "source 0: boom") {
					t.Fatalf("Expected the error to name the failed source. %s", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("Failed to read keys. %s", err)
			}
			if got := keyStrings(keys); !slices.Equal(got, tc.keys) {
				t.Fatalf("Expected %v, got %v.", tc.keys, got)
			}
			if tc.kid == "a" {
				return
			}
			errs := recorder.wait(1)
			if len(errs) != 1 || !errors.Is(errs[0], errBoom) || errs[0].Error() != "source 0: boom" {
				t.Fatalf("Expected the handler to get the failed fetch. %v", errs)
			}
		})
	}
}

// TestKeyReadUnknownKIDSlowSource checks that a key one source has is returned while another source's fetch hangs.
func TestKeyReadUnknownKIDSlowSource(t *testing.T) {
	for name, slowFirst := range map[string]bool{"SlowFirst": true, "SlowLast": false} {
		t.Run(name, func(t *testing.T) {
			rotated := newGatedSource(nil, []jwkset.JWK{newTestJWK(t, "b", "b")})
			slow := newGatedSource(nil, []jwkset.JWK{newTestJWK(t, "c", "c")})
			sources := []Source{rotated, slow}
			if slowFirst {
				slices.Reverse(sources)
			}
			c, _, _ := newTestClient(t, Options{Sources: sources})

			results := make(chan error, 2)
			read := func(kid string) {
				keys, err := c.KeyRead(context.Background(), kid)
				if err == nil && !slices.Equal(keyStrings(keys), []string{kid}) {
					err = fmt.Errorf("unexpected keys %v", keyStrings(keys))
				}
				results <- err
			}
			go read("b")
			<-rotated.started
			<-slow.started
			close(rotated.gate)
			if err := <-results; err != nil {
				t.Fatalf("Failed to read the key while the other source hangs. %s", err)
			}

			// A caller whose key only the slow source has still waits for it.
			go read("c")
			close(slow.gate)
			if err := <-results; err != nil {
				t.Fatalf("Failed to read the slow source's key. %s", err)
			}
			if rotated.calls.Load() != 2 || slow.calls.Load() != 2 {
				t.Fatalf("Expected one refresh, got %d and %d fetches.", rotated.calls.Load(), slow.calls.Load())
			}
		})
	}
}

func TestKeyReadContextEnds(t *testing.T) {
	src := newGatedSource(nil, []jwkset.JWK{newTestJWK(t, "b", "b")})
	c, _, _ := newTestClient(t, Options{Sources: []Source{src}})

	ctx, cancel := context.WithCancel(context.Background())
	errs := make(chan error, 1)
	go func() {
		_, err := c.KeyRead(ctx, "b")
		errs <- err
	}()
	<-src.started
	cancel()
	err := <-errs
	if !errors.Is(err, jwkset.ErrKeyNotFound) || !errors.Is(err, context.Canceled) {
		t.Fatalf("Expected ErrKeyNotFound and context.Canceled. %v", err)
	}

	close(src.gate)
	c.mux.Lock()
	shared := c.unknown
	c.mux.Unlock()
	if err = shared.wait(context.Background(), nil); err != nil {
		t.Fatalf("Expected the shared refresh to go on without the caller. %s", err)
	}
	keys, err := c.KeyRead(context.Background(), "b")
	if err != nil || !slices.Equal(keyStrings(keys), []string{"b"}) {
		t.Fatalf("Expected the shared refresh to fill the cache. %v", err)
	}
	if calls := src.calls.Load(); calls != 2 {
		t.Fatalf("Expected 2 fetches, got %d.", calls)
	}
}

func TestRefreshJoinsInFlight(t *testing.T) {
	src := newGatedSource(nil, []jwkset.JWK{newTestJWK(t, "a", "a")})
	other := newGatedSource(nil, []jwkset.JWK{newTestJWK(t, "b", "b")})
	c, _, _ := newTestClient(t, Options{Sources: []Source{src, other}})

	first := c.refreshAll()
	<-src.started
	<-other.started
	second := c.refreshAll()
	for i := range first.calls {
		if first.calls[i] != second.calls[i] {
			t.Fatalf("Expected source %d's fetch in flight to be joined.", i)
		}
	}
	if first.done() || second.done() {
		t.Fatalf("Expected the refresh to be in flight.")
	}
	close(src.gate)
	if err := first.calls[0].wait(); err != nil {
		t.Fatalf("Failed to fetch. %s", err)
	}
	if first.done() {
		t.Fatalf("Expected the refresh to wait for every source.")
	}
	close(other.gate)
	for _, r := range []*refresh{first, second} {
		if err := r.wait(context.Background(), nil); err != nil {
			t.Fatalf("Failed to refresh. %s", err)
		}
		if !r.done() {
			t.Fatalf("Expected the refresh to be done.")
		}
	}
	if calls := src.calls.Load() + other.calls.Load(); calls != 4 {
		t.Fatalf("Expected one fetch per source after the first, got %d fetches in all.", calls)
	}
	if got := readAllKIDs(t, c); !slices.Equal(got, []string{"a", "b"}) {
		t.Fatalf("Expected keys a and b, got %v.", got)
	}

	if err := c.Refresh(context.Background()); err != nil {
		t.Fatalf("Failed to refresh. %s", err)
	}
	if calls := src.calls.Load() + other.calls.Load(); calls != 6 {
		t.Fatalf("Expected a new fetch per source, got %d fetches in all.", calls)
	}
}

func (cl *call) wait() error {
	<-cl.done
	return cl.err
}

func TestRefreshErrors(t *testing.T) {
	errOther := errors.New("other failure")
	failWith := func(err error) Source {
		return sourceFunc(func(context.Context) (Fetched, error) {
			return Fetched{}, err
		})
	}
	testCases := map[string]struct {
		sources []Source
		errs    []error
		substrs []string
	}{
		"AllSucceed": {
			sources: []Source{Static(), Static()},
		},
		"OneFails": {
			sources: []Source{Static(), failWith(errBoom)},
			errs:    []error{errBoom},
			substrs: []string{"source 1: boom"},
		},
		"TwoFail": {
			sources: []Source{failWith(errBoom), Static(), failWith(errOther)},
			errs:    []error{errBoom, errOther},
			substrs: []string{"source 0: boom", "source 2: other failure"},
		},
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			c, _, _ := newTestClient(t, Options{Sources: tc.sources})
			err := c.Refresh(context.Background())
			if len(tc.errs) == 0 {
				if err != nil {
					t.Fatalf("Failed to refresh. %s", err)
				}
				return
			}
			for _, target := range tc.errs {
				if !errors.Is(err, target) {
					t.Fatalf("Expected %v. %v", target, err)
				}
			}
			for _, substr := range tc.substrs {
				if !strings.Contains(err.Error(), substr) {
					t.Fatalf("Expected an error containing %q. %s", substr, err)
				}
			}
		})
	}
}

func TestRefreshContextEnds(t *testing.T) {
	src := newGatedSource(nil, []jwkset.JWK{newTestJWK(t, "a", "a")})
	c, _, _ := newTestClient(t, Options{Sources: []Source{src}})

	ctx, cancel := context.WithCancel(context.Background())
	errs := make(chan error, 1)
	go func() {
		errs <- c.Refresh(ctx)
	}()
	<-src.started
	cancel()
	if err := <-errs; !errors.Is(err, context.Canceled) {
		t.Fatalf("Expected context.Canceled. %v", err)
	}
	c.sources[0].mux.Lock()
	inflight := c.sources[0].inflight
	c.sources[0].mux.Unlock()
	close(src.gate)
	if err := inflight.wait(); err != nil {
		t.Fatalf("Expected the fetch to go on without the caller. %s", err)
	}
	if got := readAllKIDs(t, c); !slices.Equal(got, []string{"a"}) {
		t.Fatalf("Expected key a, got %v.", got)
	}
}

func TestLastGoodKeysKept(t *testing.T) {
	keyA := newTestJWK(t, "a", "a")
	keyB := newTestJWK(t, "b", "b")
	testCases := map[string]struct {
		results []result
		kids    []string
	}{
		"FailureKeepsKeys": {
			results: []result{{fetched: Fetched{Keys: []jwkset.JWK{keyA}}}, {err: errBoom}, {err: errBoom}},
			kids:    []string{"a"},
		},
		"FirstFailureEmpty": {
			results: []result{{err: errBoom}, {err: errBoom}},
			kids:    []string{},
		},
		"SuccessReplaces": {
			results: []result{{fetched: Fetched{Keys: []jwkset.JWK{keyA}}}, {err: errBoom}, {fetched: Fetched{Keys: []jwkset.JWK{keyB}}}},
			kids:    []string{"b"},
		},
		"EmptySuccessEmpties": {
			results: []result{{fetched: Fetched{Keys: []jwkset.JWK{keyA}}}, {fetched: Fetched{}}},
			kids:    []string{},
		},
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			src := newScriptSource()
			src.results <- tc.results[0]
			c, _, _ := newTestClient(t, Options{Sources: []Source{src}})
			for _, r := range tc.results[1:] {
				src.results <- r
				err := c.Refresh(context.Background())
				if !errors.Is(err, r.err) {
					t.Fatalf("Expected %v. %v", r.err, err)
				}
			}
			if got := readAllKIDs(t, c); !slices.Equal(got, tc.kids) {
				t.Fatalf("Expected %v, got %v.", tc.kids, got)
			}
		})
	}
}

func TestFirstFetchFailureRecovers(t *testing.T) {
	src := newScriptSource()
	src.results <- result{err: errBoom}
	recorder := newErrorRecorder()
	c, clk, _ := newTestClient(t, Options{
		Sources:              []Source{src},
		RefreshErrorHandler:  recorder.handle,
		RefreshUnknownKIDMin: -1,
	})
	if errs := recorder.wait(1); len(errs) != 1 || !errors.Is(errs[0], errBoom) {
		t.Fatalf("Expected New to report the failed first fetch. %v", errs)
	}
	if _, err := c.KeyRead(context.Background(), "a"); !errors.Is(err, jwkset.ErrKeyNotFound) {
		t.Fatalf("Expected ErrKeyNotFound. %v", err)
	}
	expectArmed(t, clk, 10*time.Second)

	src.results <- result{err: errBoom}
	clk.advance(10 * time.Second)
	expectArmed(t, clk, 20*time.Second)

	src.results <- result{fetched: Fetched{Keys: []jwkset.JWK{newTestJWK(t, "a", "a")}}}
	clk.advance(20 * time.Second)
	expectArmed(t, clk, time.Hour)
	if _, err := c.KeyRead(context.Background(), "a"); err != nil {
		t.Fatalf("Expected the background retry to recover. %s", err)
	}
	if errs := recorder.wait(2); len(errs) != 2 {
		t.Fatalf("Expected 2 reported failures, got %d.", len(errs))
	}
	if calls := src.calls.Load(); calls != 3 {
		t.Fatalf("Expected 3 fetches, got %d.", calls)
	}
}

func TestRequireFirstFetch(t *testing.T) {
	testCases := map[string]struct {
		results []result
		failed  []int
	}{
		"AllSucceed": {
			results: []result{{fetched: Fetched{Keys: []jwkset.JWK{newTestJWK(t, "a", "a")}}}, {}},
		},
		"OneFails": {
			results: []result{{fetched: Fetched{Keys: []jwkset.JWK{newTestJWK(t, "a", "a")}}}, {err: errBoom}},
			failed:  []int{1},
		},
		"AllFail": {
			results: []result{{err: errBoom}, {err: errBoom}},
			failed:  []int{0, 1},
		},
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			sources := make([]Source, len(tc.results))
			for i, r := range tc.results {
				src := newScriptSource()
				src.results <- r
				sources[i] = src
			}
			recorder := newErrorRecorder()
			o := Options{
				Sources:             sources,
				RefreshErrorHandler: recorder.handle,
				RequireFirstFetch:   true,
			}
			if len(tc.failed) == 0 {
				c, _, _ := newTestClient(t, o)
				if got := readAllKIDs(t, c); !slices.Equal(got, []string{"a"}) {
					t.Fatalf("Expected [a], got %v.", got)
				}
				return
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			c, err := newClient(ctx, o, newFakeClock(), func() float64 { return 0.5 })
			if c != nil || !errors.Is(err, errBoom) {
				t.Fatalf("Expected New to fail with the first fetch's error. %v", err)
			}
			for _, i := range tc.failed {
				if !strings.Contains(err.Error(), fmt.Sprintf("source %d: boom", i)) {
					t.Fatalf("Expected the error to name source %d. %s", i, err)
				}
			}
			if errs := recorder.get(); len(errs) != 0 {
				t.Fatalf("Expected the failures to go to New's caller only. %v", errs)
			}
		})
	}
}

func TestBackoffSchedule(t *testing.T) {
	ok := result{fetched: Fetched{Keys: []jwkset.JWK{newTestJWK(t, "a", "a")}}}
	fail := result{err: errBoom}
	testCases := map[string]struct {
		refreshInterval time.Duration
		results         []result
		delays          []time.Duration
	}{
		"DoublesToCap": {
			refreshInterval: time.Minute,
			results:         []result{fail, fail, fail, fail, fail},
			delays:          []time.Duration{10 * time.Second, 20 * time.Second, 40 * time.Second, time.Minute, time.Minute},
		},
		"DefaultCap": {
			results: []result{fail, fail, fail, fail, fail, fail, fail, fail, fail, fail, fail},
			delays: []time.Duration{
				10 * time.Second, 20 * time.Second, 40 * time.Second, 80 * time.Second, 160 * time.Second,
				320 * time.Second, 640 * time.Second, 1280 * time.Second, 2560 * time.Second, time.Hour, time.Hour,
			},
		},
		"ResetOnSuccess": {
			refreshInterval: time.Minute,
			results:         []result{fail, fail, ok, fail, fail},
			delays:          []time.Duration{10 * time.Second, 20 * time.Second, time.Minute, 10 * time.Second, 20 * time.Second},
		},
		"IntervalBelowBase": {
			refreshInterval: 5 * time.Second,
			results:         []result{fail, fail, ok},
			delays:          []time.Duration{5 * time.Second, 5 * time.Second, 5 * time.Second},
		},
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			src := newScriptSource()
			src.results <- tc.results[0]
			_, clk, _ := newTestClient(t, Options{Sources: []Source{src}, RefreshInterval: tc.refreshInterval})
			expectArmed(t, clk, tc.delays[0])
			for i, r := range tc.results[1:] {
				src.results <- r
				clk.advance(tc.delays[i])
				expectArmed(t, clk, tc.delays[i+1])
			}
			if calls := src.calls.Load(); calls != int64(len(tc.results)) {
				t.Fatalf("Expected %d fetches, got %d.", len(tc.results), calls)
			}
		})
	}
}

func TestBackoff(t *testing.T) {
	testCases := map[string]struct {
		failures        int
		refreshInterval time.Duration
		jitter          float64
		delay           time.Duration
	}{
		"NoJitter":          {failures: 1, refreshInterval: time.Hour, jitter: 0.5, delay: 10 * time.Second},
		"LowestJitter":      {failures: 1, refreshInterval: time.Hour, jitter: 0, delay: 9 * time.Second},
		"HighJitter":        {failures: 1, refreshInterval: time.Hour, jitter: 0.75, delay: 10500 * time.Millisecond},
		"HighestJitter":     {failures: 1, refreshInterval: time.Hour, jitter: 1, delay: 11 * time.Second},
		"Second":            {failures: 2, refreshInterval: time.Hour, jitter: 0.5, delay: 20 * time.Second},
		"SecondLowest":      {failures: 2, refreshInterval: time.Hour, jitter: 0, delay: 18 * time.Second},
		"Third":             {failures: 3, refreshInterval: time.Hour, jitter: 0.5, delay: 40 * time.Second},
		"BelowCap":          {failures: 6, refreshInterval: 10 * time.Minute, jitter: 0.5, delay: 320 * time.Second},
		"BelowCapHighest":   {failures: 6, refreshInterval: 10 * time.Minute, jitter: 1, delay: 352 * time.Second},
		"CapLowest":         {failures: 7, refreshInterval: 10 * time.Minute, jitter: 0, delay: 9 * time.Minute},
		"CapHighest":        {failures: 7, refreshInterval: 10 * time.Minute, jitter: 1, delay: 10 * time.Minute},
		"JitterOverCap":     {failures: 6, refreshInterval: 330 * time.Second, jitter: 1, delay: 330 * time.Second},
		"ManyFailures":      {failures: 1_000_000, refreshInterval: time.Hour, jitter: 0.5, delay: time.Hour},
		"IntervalBelowBase": {failures: 1, refreshInterval: 5 * time.Second, jitter: 0, delay: 5 * time.Second},
		"LongInterval":      {failures: 40, refreshInterval: 100 * 365 * 24 * time.Hour, jitter: 0.5, delay: 100 * 365 * 24 * time.Hour},
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			c := &Client{refreshInterval: tc.refreshInterval, jitter: func() float64 { return tc.jitter }}
			if got := c.backoff(tc.failures); got != tc.delay {
				t.Fatalf("Expected %s, got %s.", tc.delay, got)
			}
		})
	}
}

func TestScheduleAfterSuccess(t *testing.T) {
	testCases := map[string]struct {
		refreshInterval time.Duration
		header          http.Header
		delay           time.Duration
	}{
		"NoCacheControl":     {delay: time.Hour},
		"MaxAge":             {header: http.Header{"Cache-Control": {"max-age=120"}}, delay: 2 * time.Minute},
		"MaxAgeLessAge":      {header: http.Header{"Cache-Control": {"max-age=600"}, "Age": {"120"}}, delay: 8 * time.Minute},
		"MaxAgeZero":         {header: http.Header{"Cache-Control": {"max-age=0"}}, delay: time.Minute},
		"AgeEqualsMaxAge":    {header: http.Header{"Cache-Control": {"max-age=600"}, "Age": {"600"}}, delay: time.Minute},
		"AgeAboveMaxAge":     {header: http.Header{"Cache-Control": {"max-age=60"}, "Age": {"90"}}, delay: time.Minute},
		"NoCacheWithMaxAge":  {header: http.Header{"Cache-Control": {"max-age=600, no-cache"}}, delay: time.Minute},
		"UsedUpBelowFloor":   {refreshInterval: 30 * time.Second, header: http.Header{"Cache-Control": {"max-age=0"}}, delay: 30 * time.Second},
		"BelowMinimum":       {header: http.Header{"Cache-Control": {"max-age=5"}}, delay: time.Minute},
		"AtMinimum":          {header: http.Header{"Cache-Control": {"max-age=60"}}, delay: time.Minute},
		"AboveInterval":      {header: http.Header{"Cache-Control": {"max-age=86400"}}, delay: time.Hour},
		"AtInterval":         {header: http.Header{"Cache-Control": {"max-age=3600"}}, delay: time.Hour},
		"CustomInterval":     {refreshInterval: 2 * time.Hour, header: http.Header{"Cache-Control": {"max-age=5400"}}, delay: 90 * time.Minute},
		"IntervalBelowFloor": {refreshInterval: 30 * time.Second, header: http.Header{"Cache-Control": {"max-age=10"}}, delay: 30 * time.Second},
		"NoStore":            {header: http.Header{"Cache-Control": {"no-store, max-age=600"}}, delay: time.Hour},
		"NoCacheAlone":       {header: http.Header{"Cache-Control": {"no-cache"}}, delay: time.Hour},
		"InvalidMaxAge":      {header: http.Header{"Cache-Control": {"max-age=soon"}}, delay: time.Hour},
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			server, _ := newJWKSServer(t, http.StatusOK, tc.header, jwksEd25519)
			src, err := HTTP(server.URL, HTTPOptions{})
			if err != nil {
				t.Fatalf("Failed to create source. %s", err)
			}
			c, clk, _ := newTestClient(t, Options{Sources: []Source{src}, RefreshInterval: tc.refreshInterval})
			expectArmed(t, clk, tc.delay)
			if got := readAllKIDs(t, c); !slices.Equal(got, []string{"ed-1", "ed-2"}) {
				t.Fatalf("Expected the served keys, got %v.", got)
			}
		})
	}
}

func TestRefreshReschedules(t *testing.T) {
	src := newScriptSource()
	src.results <- result{}
	c, clk, _ := newTestClient(t, Options{Sources: []Source{src}})
	expectArmed(t, clk, time.Hour)

	src.results <- result{err: errBoom}
	if err := c.Refresh(context.Background()); !errors.Is(err, errBoom) {
		t.Fatalf("Expected the refresh to fail. %v", err)
	}
	expectArmed(t, clk, 10*time.Second)

	src.results <- result{fetched: Fetched{MaxAge: 2 * time.Minute}}
	if err := c.Refresh(context.Background()); err != nil {
		t.Fatalf("Failed to refresh. %s", err)
	}
	expectArmed(t, clk, 2*time.Minute)

	src.results <- result{}
	clk.advance(2 * time.Minute)
	expectArmed(t, clk, time.Hour)
	if calls := src.calls.Load(); calls != 4 {
		t.Fatalf("Expected 4 fetches, got %d.", calls)
	}
}

func TestFetchIfDue(t *testing.T) {
	src := newScriptSource()
	src.results <- result{}
	c, clk, _ := newTestClient(t, Options{Sources: []Source{src}})
	expectArmed(t, clk, time.Hour)
	s := c.sources[0]

	if cl := s.fetchIfDue(); cl != nil {
		t.Fatalf("Expected no fetch before the source is due.")
	}
	s.mux.Lock()
	s.due = clk.now()
	s.mux.Unlock()
	src.results <- result{}
	cl := s.fetchIfDue()
	if cl == nil {
		t.Fatalf("Expected a fetch once the source is due.")
	}
	if err := cl.wait(); err != nil {
		t.Fatalf("Failed to fetch. %s", err)
	}
	expectArmed(t, clk, time.Hour)
	if calls := src.calls.Load(); calls != 2 {
		t.Fatalf("Expected 2 fetches, got %d.", calls)
	}
}

func TestSkippedReported(t *testing.T) {
	skipped := &jwkset.SkippedKeysError{Keys: []*jwkset.SkippedKeyError{{Index: 1, KID: "bad", Err: jwkset.ErrUnsupportedKey}}}
	keyA := newTestJWK(t, "a", "a")
	src := sourceFunc(func(context.Context) (Fetched, error) {
		return Fetched{Keys: []jwkset.JWK{keyA}, Skipped: skipped}, nil
	})
	recorder := newErrorRecorder()
	c, clk, _ := newTestClient(t, Options{Sources: []Source{Static(), src}, RefreshErrorHandler: recorder.handle})
	expectArmed(t, clk, time.Hour)
	expectArmed(t, clk, time.Hour)
	for range 2 {
		if err := c.Refresh(context.Background()); err != nil {
			t.Fatalf("Expected skipped keys not to fail the refresh. %s", err)
		}
		expectArmed(t, clk, time.Hour)
		expectArmed(t, clk, time.Hour)
	}
	clk.advance(time.Hour)
	expectArmed(t, clk, time.Hour)
	expectArmed(t, clk, time.Hour)

	errs := recorder.wait(4)
	if len(errs) != 4 {
		t.Fatalf("Expected Skipped reported on each of 4 fetches, got %d.", len(errs))
	}
	for _, err := range errs {
		if !errors.Is(err, jwkset.ErrSkippedKey) || !errors.Is(err, jwkset.ErrUnsupportedKey) {
			t.Fatalf("Expected ErrSkippedKey and its reason. %v", err)
		}
		if got, ok := errors.AsType[*jwkset.SkippedKeysError](err); !ok || got != skipped {
			t.Fatalf("Expected the source's SkippedKeysError.")
		}
		if !strings.HasPrefix(err.Error(), "source 1: ") {
			t.Fatalf("Expected the error to name the source. %s", err)
		}
	}
	if _, err := c.KeyRead(context.Background(), "a"); err != nil {
		t.Fatalf("Expected the keys that were not skipped. %s", err)
	}
}

func TestNoErrorHandler(t *testing.T) {
	skipped := &jwkset.SkippedKeysError{Keys: []*jwkset.SkippedKeyError{{Index: 0, Err: jwkset.ErrUnsupportedKey}}}
	failing := sourceFunc(func(context.Context) (Fetched, error) {
		return Fetched{}, errBoom
	})
	skipping := sourceFunc(func(context.Context) (Fetched, error) {
		return Fetched{Skipped: skipped}, nil
	})
	c, _, _ := newTestClient(t, Options{Sources: []Source{failing, skipping}})
	if err := c.Refresh(context.Background()); !errors.Is(err, errBoom) {
		t.Fatalf("Expected the refresh to fail. %v", err)
	}
}

// TestErrorHandlerKeyRead checks that a handler can read keys: it runs after the failed fetch's callers are released,
// so its KeyRead of an unknown key ID finds the unknown-kid refresh done rather than waiting on it.
func TestErrorHandlerKeyRead(t *testing.T) {
	src := newScriptSource()
	src.results <- result{fetched: Fetched{Keys: []jwkset.JWK{newTestJWK(t, "a", "a")}}}
	handled := make(chan error, 1)
	var c *Client
	c, _, _ = newTestClient(t, Options{
		Sources: []Source{src},
		RefreshErrorHandler: func(ctx context.Context, _ error) {
			_, err := c.KeyRead(ctx, "unknown")
			handled <- err
		},
	})
	src.results <- result{err: errBoom}
	if _, err := c.KeyRead(context.Background(), "b"); !errors.Is(err, jwkset.ErrKeyNotFound) || !errors.Is(err, errBoom) {
		t.Fatalf("Expected ErrKeyNotFound and the failed fetch. %v", err)
	}
	if err := <-handled; !errors.Is(err, jwkset.ErrKeyNotFound) || errors.Is(err, context.Canceled) {
		t.Fatalf("Expected the handler's KeyRead to return ErrKeyNotFound at once. %v", err)
	}
}

func TestContextEndStopsGoroutines(t *testing.T) {
	t.Run("Idle", func(t *testing.T) {
		recorder := newErrorRecorder()
		c, _, cancel := newTestClient(t, Options{
			Sources:             []Source{Static(newTestJWK(t, "a", "a")), Static()},
			RefreshErrorHandler: recorder.handle,
		})
		cancel()
		c.wg.Wait()
		if got := readAllKIDs(t, c); !slices.Equal(got, []string{"a"}) {
			t.Fatalf("Expected the cache to outlive the context, got %v.", got)
		}
		for range 2 {
			if err := c.Refresh(context.Background()); err != nil {
				t.Fatalf("Expected a static source to refresh after the context ends. %s", err)
			}
		}
		c.wg.Wait()
		if errs := recorder.get(); len(errs) != 0 {
			t.Fatalf("Expected no reported errors. %v", errs)
		}
	})
	t.Run("RefreshInFlight", func(t *testing.T) {
		src := newScriptSource()
		src.results <- result{}
		recorder := newErrorRecorder()
		c, _, cancel := newTestClient(t, Options{Sources: []Source{src}, RefreshErrorHandler: recorder.handle})
		errs := make(chan error, 1)
		go func() {
			errs <- c.Refresh(context.Background())
		}()
		<-src.started
		<-src.started
		cancel()
		if err := <-errs; !errors.Is(err, context.Canceled) {
			t.Fatalf("Expected the fetch to end with the context. %v", err)
		}
		c.wg.Wait()
		if errs := recorder.get(); len(errs) != 0 {
			t.Fatalf("Expected no error reported once the context ended. %v", errs)
		}
		if _, err := c.KeyRead(context.Background(), "a"); !errors.Is(err, jwkset.ErrKeyNotFound) || !errors.Is(err, context.Canceled) {
			t.Fatalf("Expected ErrKeyNotFound from a refresh after the context ended. %v", err)
		}
		c.wg.Wait()
	})
	t.Run("ScheduledFetchInFlight", func(t *testing.T) {
		src := newScriptSource()
		src.results <- result{}
		c, clk, cancel := newTestClient(t, Options{Sources: []Source{src}})
		expectArmed(t, clk, time.Hour)
		<-src.started
		clk.advance(time.Hour)
		<-src.started
		cancel()
		c.wg.Wait()
		if calls := src.calls.Load(); calls != 2 {
			t.Fatalf("Expected 2 fetches, got %d.", calls)
		}
	})
	t.Run("CancelledBeforeNew", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		recorder := newErrorRecorder()
		src := newScriptSource()
		c, err := newClient(ctx, Options{Sources: []Source{src}, RefreshErrorHandler: recorder.handle}, newFakeClock(), func() float64 { return 0.5 })
		if err != nil {
			t.Fatalf("Expected a client. %s", err)
		}
		c.wg.Wait()
		if errs := recorder.get(); len(errs) != 0 {
			t.Fatalf("Expected no reported errors. %v", errs)
		}
	})
}

func TestSourceURL(t *testing.T) {
	testCases := map[string]struct {
		err error
		url string
	}{
		"SourceError": {err: fmt.Errorf("wrapped: %w", &sourceError{url: "https://example.com", err: errBoom}), url: "https://example.com"},
		"NonHTTP":     {err: &sourceError{err: errBoom}},
		"Other":       {err: errBoom},
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			if got := sourceURL(tc.err); got != tc.url {
				t.Fatalf("Expected %q, got %q.", tc.url, got)
			}
		})
	}
}

type recordHandler struct {
	records chan slog.Record
}

func (h recordHandler) Enabled(context.Context, slog.Level) bool {
	return true
}

func (h recordHandler) Handle(_ context.Context, r slog.Record) error {
	h.records <- r.Clone()
	return nil
}

func (h recordHandler) WithAttrs([]slog.Attr) slog.Handler {
	return h
}

func (h recordHandler) WithGroup(string) slog.Handler {
	return h
}

func TestNewDefault(t *testing.T) {
	testCases := map[string]struct {
		status  int
		body    string
		kids    []string
		level   slog.Level
		message string
		logged  []error
		substr  string
	}{
		"OK": {
			status:  http.StatusOK,
			body:    jwksMixed,
			kids:    []string{"ed-1"},
			level:   slog.LevelWarn,
			message: "Skipped keys in JWK Set.",
			logged:  []error{jwkset.ErrSkippedKey},
			substr:  "source 0: 2 JWKs skipped",
		},
		"ServerError": {
			status:  http.StatusServiceUnavailable,
			body:    jwksEd25519,
			kids:    []string{},
			level:   slog.LevelError,
			message: "Failed to refresh JWK Set.",
			logged:  []error{ErrHTTPStatus},
			substr:  "got 503, want 200",
		},
		"NothingSkipped": {
			status: http.StatusOK,
			body:   jwksEd25519,
			kids:   []string{"ed-1", "ed-2"},
		},
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			handler := recordHandler{records: make(chan slog.Record, 100)}
			previous := slog.Default()
			slog.SetDefault(slog.New(handler))
			t.Cleanup(func() {
				slog.SetDefault(previous)
			})
			server, _ := newJWKSServer(t, tc.status, nil, tc.body)
			ctx, cancel := context.WithCancel(context.Background())
			c, err := NewDefault(ctx, server.URL)
			if err != nil {
				cancel()
				t.Fatalf("Failed to create client. %s", err)
			}
			t.Cleanup(func() {
				cancel()
				c.wg.Wait()
			})
			if got := readAllKIDs(t, c); !slices.Equal(got, tc.kids) {
				t.Fatalf("Expected %v, got %v.", tc.kids, got)
			}
			if len(tc.logged) == 0 {
				select {
				case r := <-handler.records:
					t.Fatalf("Expected nothing logged, got %q.", r.Message)
				default:
				}
				return
			}
			r := <-handler.records
			if r.Level != tc.level || r.Message != tc.message {
				t.Fatalf("Unexpected record %s %q.", r.Level, r.Message)
			}
			attrs := make(map[string]slog.Value)
			r.Attrs(func(a slog.Attr) bool {
				attrs[a.Key] = a.Value
				return true
			})
			if len(attrs) != 2 || attrs["url"].String() != server.URL {
				t.Fatalf("Expected the error and the URL as attributes. %v", attrs)
			}
			logged, ok := attrs["error"].Any().(error)
			if !ok {
				t.Fatalf("Expected an error attribute. %v", attrs["error"])
			}
			for _, target := range tc.logged {
				if !errors.Is(logged, target) {
					t.Fatalf("Expected %v. %v", target, logged)
				}
			}
			if !strings.Contains(logged.Error(), tc.substr) {
				t.Fatalf("Expected an error containing %q. %s", tc.substr, logged)
			}
		})
	}
}

func TestNewDefaultInvalid(t *testing.T) {
	testCases := map[string]struct {
		urls []string
	}{
		"NoURLs":       {},
		"InvalidURL":   {urls: []string{"not a url"}},
		"OneOfInvalid": {urls: []string{"https://example.com/jwks.json", "/relative"}},
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			c, err := NewDefault(context.Background(), tc.urls...)
			if !errors.Is(err, jwkset.ErrOptions) {
				t.Fatalf("Expected ErrOptions. %v", err)
			}
			if c != nil {
				t.Fatalf("Expected no client.")
			}
		})
	}
}

func TestConcurrentUse(t *testing.T) {
	src := newGatedSource(
		[]jwkset.JWK{newTestJWK(t, "a", "a")},
		[]jwkset.JWK{newTestJWK(t, "a", "a"), newTestJWK(t, "b", "b")},
	)
	close(src.gate)
	c, _, _ := newTestClient(t, Options{Sources: []Source{src, Static(newTestJWK(t, "s", "s"))}})
	var wg sync.WaitGroup
	for i := range 32 {
		wg.Go(func() {
			ctx := context.Background()
			switch i % 4 {
			case 0:
				_, _ = c.KeyRead(ctx, "b")
			case 1:
				_, _ = c.KeyRead(ctx, "missing")
			case 2:
				_, _ = c.KeyReadAll(ctx)
			case 3:
				_ = c.Refresh(ctx)
			}
		})
	}
	wg.Wait()
	if keys, err := c.KeyRead(context.Background(), "b"); err != nil || len(keys) != 1 {
		t.Fatalf("Expected key b. %v", err)
	}
}

package jwksclient

import (
	"cmp"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/MicahParks/jwkset"
)

const jwksEd25519 = `{
  "keys": [
    {
      "kty": "OKP",
      "crv": "Ed25519",
      "kid": "ed-1",
      "x": "iojj3XQJ8ZX9UtstPLpdcspnCb8dlBIb83SIAbQPb1w"
    },
    {
      "kty": "OKP",
      "crv": "Ed25519",
      "kid": "ed-2",
      "x": "gTl3Dqh9F19Wo1Rmw0x-zMuNipG07jeiXfYPW4_Js5Q"
    }
  ]
}`

const jwksMixed = `{
  "keys": [
    {
      "kty": "OKP",
      "crv": "Ed25519",
      "kid": "ed-1",
      "x": "iojj3XQJ8ZX9UtstPLpdcspnCb8dlBIb83SIAbQPb1w"
    },
    {
      "kty": "oct",
      "kid": "hmac",
      "k": "c2VjcmV0"
    },
    {
      "kty": "OKP",
      "crv": "Ed448",
      "kid": "ed448",
      "x": "7UkoxijRwsbq6QM4kFmVYSlZJzpcY_k2NsFGFKyHN9E"
    }
  ]
}`

const jwksEmpty = `{
  "keys": []
}`

const jwksNullKeys = `{
  "keys": null
}`

const jwksNoKeys = `{
  "issuer": "https://example.com"
}`

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

type errReader struct {
	err error
}

func (e errReader) Read([]byte) (int, error) {
	return 0, e.err
}

// newJWKSServer serves body with the given status and headers, and sends each request's method and Accept header on
// the returned channel.
func newJWKSServer(t *testing.T, status int, header http.Header, body string) (*httptest.Server, chan *http.Request) {
	t.Helper()
	requests := make(chan *http.Request, 100)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests <- r.Clone(context.Background())
		for name, values := range header {
			w.Header()[name] = values
		}
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(server.Close)
	return server, requests
}

func TestHTTPInvalidOptions(t *testing.T) {
	testCases := map[string]struct {
		url     string
		options HTTPOptions
		hidden  string
	}{
		"EmptyURL":           {url: ""},
		"RelativeURL":        {url: "/jwks.json"},
		"NoScheme":           {url: "example.com/jwks.json"},
		"UnsupportedScheme":  {url: "ftp://user:secret@example.com/jwks.json", hidden: "secret"},
		"NoHost":             {url: "https:///jwks.json"},
		"StatusBelowRange":   {url: "https://example.com", options: HTTPOptions{ExpectedStatus: 99}},
		"StatusAboveRange":   {url: "https://example.com", options: HTTPOptions{ExpectedStatus: 600}},
		"StatusNegative":     {url: "https://example.com", options: HTTPOptions{ExpectedStatus: -200}},
		"MethodWithSpace":    {url: "https://example.com", options: HTTPOptions{Method: "GET KEYS"}},
		"MethodWithNewline":  {url: "https://example.com", options: HTTPOptions{Method: "GET\n"}},
		"URLWithControlChar": {url: "https://example.com/\x7f"},
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			src, err := HTTP(tc.url, tc.options)
			if !errors.Is(err, jwkset.ErrOptions) {
				t.Fatalf("Expected ErrOptions. %v", err)
			}
			if src != nil {
				t.Fatalf("Expected no source.")
			}
			if tc.hidden != "" && strings.Contains(err.Error(), tc.hidden) {
				t.Fatalf("Error shows %q: %s", tc.hidden, err)
			}
		})
	}
}

func TestHTTPOptionsDefaults(t *testing.T) {
	custom := &http.Client{}
	testCases := map[string]struct {
		options        HTTPOptions
		client         *http.Client
		method         string
		expectedStatus int
		maxBytes       int64
		requireAllKeys bool
		private        bool
		skipAll        bool
	}{
		"Zero": {
			client:         http.DefaultClient,
			method:         http.MethodGet,
			expectedStatus: http.StatusOK,
			maxBytes:       1 << 20,
			private:        true,
		},
		"Custom": {
			options: HTTPOptions{
				Client:          custom,
				Method:          http.MethodPost,
				ExpectedStatus:  http.StatusNonAuthoritativeInfo,
				MaxBytes:        10,
				RequireAllKeys:  true,
				MarshalOptions:  &jwkset.JWKMarshalOptions{Private: false},
				ValidateOptions: jwkset.JWKValidateOptions{SkipAll: true},
			},
			client:         custom,
			method:         http.MethodPost,
			expectedStatus: http.StatusNonAuthoritativeInfo,
			maxBytes:       10,
			requireAllKeys: true,
			skipAll:        true,
		},
		"NoLimit": {
			options:        HTTPOptions{MaxBytes: -1},
			client:         http.DefaultClient,
			method:         http.MethodGet,
			expectedStatus: http.StatusOK,
			maxBytes:       -1,
			private:        true,
		},
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			src, err := HTTP("https://user:secret@example.com/jwks.json", tc.options)
			if err != nil {
				t.Fatalf("Failed to create source. %s", err)
			}
			h := src.(*httpSource)
			if h.client != tc.client {
				t.Fatalf("Unexpected HTTP client.")
			}
			if h.request.Method != tc.method {
				t.Fatalf("Expected method %q, got %q.", tc.method, h.request.Method)
			}
			if h.expectedStatus != tc.expectedStatus {
				t.Fatalf("Expected status %d, got %d.", tc.expectedStatus, h.expectedStatus)
			}
			if h.maxBytes != tc.maxBytes {
				t.Fatalf("Expected max bytes %d, got %d.", tc.maxBytes, h.maxBytes)
			}
			if h.requireAllKeys != tc.requireAllKeys {
				t.Fatalf("Expected RequireAllKeys %t.", tc.requireAllKeys)
			}
			if h.marshalOptions.Private != tc.private {
				t.Fatalf("Expected Private %t.", tc.private)
			}
			if h.validateOptions.SkipAll != tc.skipAll {
				t.Fatalf("Expected SkipAll %t.", tc.skipAll)
			}
			if h.url != "https://user:xxxxx@example.com/jwks.json" {
				t.Fatalf("Expected the redacted URL, got %q.", h.url)
			}
			if got := h.request.Header.Get("Accept"); got != "application/jwk-set+json, application/json" {
				t.Fatalf("Unexpected Accept header %q.", got)
			}
		})
	}
}

func TestHTTPMarshalOptionsCopied(t *testing.T) {
	server, _ := newJWKSServer(t, http.StatusOK, nil, jwksMixed)
	options := &jwkset.JWKMarshalOptions{Private: false}
	src, err := HTTP(server.URL, HTTPOptions{MarshalOptions: options})
	if err != nil {
		t.Fatalf("Failed to create source. %s", err)
	}
	options.Private = true
	fetched, err := src.Fetch(context.Background())
	if err != nil {
		t.Fatalf("Failed to fetch. %s", err)
	}
	if got := kids(fetched.Keys); !slices.Equal(got, []string{"ed-1"}) {
		t.Fatalf("Expected only the public key, got %v.", got)
	}
}

func TestHTTPFetch(t *testing.T) {
	large := jwksEd25519 + strings.Repeat(" ", 2<<20)
	testCases := map[string]struct {
		status    int
		header    http.Header
		body      string
		options   HTTPOptions
		method    string
		kids      []string
		skipped   []string
		maxAge    time.Duration
		err       error
		errSubstr string
	}{
		"OK": {
			status: http.StatusOK,
			body:   jwksEd25519,
			kids:   []string{"ed-1", "ed-2"},
		},
		"CacheControl": {
			status: http.StatusOK,
			header: http.Header{"Cache-Control": {"public, max-age=300"}, "Age": {"60"}},
			body:   jwksEd25519,
			kids:   []string{"ed-1", "ed-2"},
			maxAge: 4 * time.Minute,
		},
		"Empty": {
			status: http.StatusOK,
			body:   jwksEmpty,
			kids:   []string{},
		},
		"CustomMethodAndStatus": {
			status:  http.StatusNonAuthoritativeInfo,
			body:    jwksEd25519,
			options: HTTPOptions{Method: http.MethodPost, ExpectedStatus: http.StatusNonAuthoritativeInfo},
			method:  http.MethodPost,
			kids:    []string{"ed-1", "ed-2"},
		},
		"WrongStatus": {
			status:    http.StatusInternalServerError,
			body:      jwksEd25519,
			err:       ErrHTTPStatus,
			errSubstr: "got 500, want 200",
		},
		"OKWhenOtherStatusExpected": {
			status:    http.StatusOK,
			body:      jwksEd25519,
			options:   HTTPOptions{ExpectedStatus: http.StatusNonAuthoritativeInfo},
			err:       ErrHTTPStatus,
			errSubstr: "got 200, want 203",
		},
		"BodyAtMaxBytes": {
			status:  http.StatusOK,
			body:    jwksEd25519,
			options: HTTPOptions{MaxBytes: int64(len(jwksEd25519))},
			kids:    []string{"ed-1", "ed-2"},
		},
		"BodyOverMaxBytes": {
			status:    http.StatusOK,
			body:      jwksEd25519,
			options:   HTTPOptions{MaxBytes: int64(len(jwksEd25519)) - 1},
			err:       ErrResponseTooLarge,
			errSubstr: "more than",
		},
		"BodyOverDefaultMaxBytes": {
			status: http.StatusOK,
			body:   large,
			err:    ErrResponseTooLarge,
		},
		"NoLimit": {
			status:  http.StatusOK,
			body:    large,
			options: HTTPOptions{MaxBytes: -1},
			kids:    []string{"ed-1", "ed-2"},
		},
		"InvalidJSON": {
			status:    http.StatusOK,
			body:      `{"keys": [`,
			errSubstr: "failed to decode JWK Set",
		},
		"NotAnObject": {
			status:    http.StatusOK,
			body:      `[]`,
			errSubstr: "failed to decode JWK Set",
		},
		"NoKeysMember": {
			status:    http.StatusOK,
			body:      jwksNoKeys,
			errSubstr: `no "keys" member`,
		},
		"NullKeys": {
			status:    http.StatusOK,
			body:      jwksNullKeys,
			errSubstr: `no "keys" member`,
		},
		"SkippedReported": {
			status:  http.StatusOK,
			body:    jwksMixed,
			kids:    []string{"ed-1", "hmac"},
			skipped: []string{"ed448"},
		},
		"SkippedRequired": {
			status:    http.StatusOK,
			body:      jwksMixed,
			options:   HTTPOptions{RequireAllKeys: true},
			err:       jwkset.ErrSkippedKey,
			errSubstr: "invalid JWK Set",
		},
		"SymmetricPublicOnly": {
			status:  http.StatusOK,
			body:    jwksMixed,
			options: HTTPOptions{MarshalOptions: &jwkset.JWKMarshalOptions{Private: false}},
			kids:    []string{"ed-1"},
			skipped: []string{"hmac", "ed448"},
		},
		"SymmetricPrivate": {
			status:  http.StatusOK,
			body:    jwksMixed,
			options: HTTPOptions{MarshalOptions: &jwkset.JWKMarshalOptions{Private: true}},
			kids:    []string{"ed-1", "hmac"},
			skipped: []string{"ed448"},
		},
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			server, requests := newJWKSServer(t, tc.status, tc.header, tc.body)
			src, err := HTTP(server.URL+"/jwks.json", tc.options)
			if err != nil {
				t.Fatalf("Failed to create source. %s", err)
			}
			fetched, err := src.Fetch(context.Background())
			request := <-requests
			method := cmp.Or(tc.method, http.MethodGet)
			if request.Method != method {
				t.Fatalf("Expected method %q, got %q.", method, request.Method)
			}
			if request.URL.Path != "/jwks.json" {
				t.Fatalf("Unexpected path %q.", request.URL.Path)
			}
			if tc.err != nil || tc.errSubstr != "" {
				if tc.err != nil && !errors.Is(err, tc.err) {
					t.Fatalf("Expected %v. %v", tc.err, err)
				}
				if err == nil || !strings.Contains(err.Error(), tc.errSubstr) {
					t.Fatalf("Expected an error containing %q. %v", tc.errSubstr, err)
				}
				if !strings.Contains(err.Error(), server.URL) {
					t.Fatalf("Expected the error to name the URL. %s", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("Failed to fetch. %s", err)
			}
			if got := kids(fetched.Keys); !slices.Equal(got, tc.kids) {
				t.Fatalf("Expected kids %v, got %v.", tc.kids, got)
			}
			if fetched.MaxAge != tc.maxAge {
				t.Fatalf("Expected max age %s, got %s.", tc.maxAge, fetched.MaxAge)
			}
			if len(tc.skipped) == 0 {
				if fetched.Skipped != nil {
					t.Fatalf("Expected no skipped keys. %s", fetched.Skipped)
				}
				return
			}
			if fetched.Skipped == nil {
				t.Fatalf("Expected skipped keys %v.", tc.skipped)
			}
			skipped := make([]string, len(fetched.Skipped.Keys))
			for i, k := range fetched.Skipped.Keys {
				skipped[i] = k.KID
			}
			if !slices.Equal(skipped, tc.skipped) {
				t.Fatalf("Expected skipped %v, got %v.", tc.skipped, skipped)
			}
		})
	}
}

func TestHTTPFetchTransportFailure(t *testing.T) {
	errTransport := errors.New("transport down")
	errRead := errors.New("connection reset mid-body")
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	testCases := map[string]struct {
		ctx       context.Context
		transport roundTripperFunc
		err       error
		errSubstr string
	}{
		"RequestFails": {
			ctx: context.Background(),
			transport: func(*http.Request) (*http.Response, error) {
				return nil, errTransport
			},
			err:       errTransport,
			errSubstr: "failed to fetch JWK Set",
		},
		"BodyReadFails": {
			ctx: context.Background(),
			transport: func(r *http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{},
					Body:       io.NopCloser(errReader{err: errRead}),
					Request:    r,
				}, nil
			},
			err:       errRead,
			errSubstr: "failed to read JWK Set",
		},
		"ContextCancelled": {
			ctx: cancelled,
			transport: func(r *http.Request) (*http.Response, error) {
				return nil, r.Context().Err()
			},
			err:       context.Canceled,
			errSubstr: "failed to fetch JWK Set",
		},
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			src, err := HTTP("https://user:secret@example.com/jwks.json", HTTPOptions{
				Client: &http.Client{Transport: tc.transport},
			})
			if err != nil {
				t.Fatalf("Failed to create source. %s", err)
			}
			_, err = src.Fetch(tc.ctx)
			if !errors.Is(err, tc.err) {
				t.Fatalf("Expected %v. %v", tc.err, err)
			}
			if !strings.Contains(err.Error(), tc.errSubstr) {
				t.Fatalf("Expected an error containing %q. %s", tc.errSubstr, err)
			}
			if !strings.Contains(err.Error(), "example.com/jwks.json") || strings.Contains(err.Error(), "secret") {
				t.Fatalf("Expected the error to name the redacted URL. %s", err)
			}
		})
	}
}

func TestHTTPFetchRequestContext(t *testing.T) {
	type key struct{}
	seen := make(chan any, 1)
	src, err := HTTP("https://example.com/jwks.json", HTTPOptions{
		Client: &http.Client{Transport: roundTripperFunc(func(r *http.Request) (*http.Response, error) {
			seen <- r.Context().Value(key{})
			return nil, errBoom
		})},
	})
	if err != nil {
		t.Fatalf("Failed to create source. %s", err)
	}
	for _, want := range []string{"first", "second"} {
		_, _ = src.Fetch(context.WithValue(context.Background(), key{}, want))
		if got := <-seen; got != want {
			t.Fatalf("Expected the request to carry the fetch's context, got %v.", got)
		}
	}
}

func TestMaxAge(t *testing.T) {
	testCases := map[string]struct {
		header http.Header
		maxAge time.Duration
	}{
		"Absent":               {header: http.Header{}},
		"MaxAge":               {header: http.Header{"Cache-Control": {"max-age=60"}}, maxAge: time.Minute},
		"MaxAgeZero":           {header: http.Header{"Cache-Control": {"max-age=0"}}, maxAge: time.Nanosecond},
		"Combined":             {header: http.Header{"Cache-Control": {"public, max-age=300, must-revalidate"}}, maxAge: 5 * time.Minute},
		"Spaces":               {header: http.Header{"Cache-Control": {"  public ,max-age=300 "}}, maxAge: 5 * time.Minute},
		"UpperCase":            {header: http.Header{"Cache-Control": {"MAX-AGE=60"}}, maxAge: time.Minute},
		"Quoted":               {header: http.Header{"Cache-Control": {`max-age="60"`}}, maxAge: time.Minute},
		"SeveralLines":         {header: http.Header{"Cache-Control": {"public", "max-age=30"}}, maxAge: 30 * time.Second},
		"FirstMaxAgeWins":      {header: http.Header{"Cache-Control": {"max-age=60, max-age=120"}}, maxAge: time.Minute},
		"FirstMaxAgeWinsLines": {header: http.Header{"Cache-Control": {"max-age=60", "max-age=junk"}}, maxAge: time.Minute},
		"SharedOnly":           {header: http.Header{"Cache-Control": {"s-maxage=600"}}},
		"Private":              {header: http.Header{"Cache-Control": {"private, max-age=60"}}, maxAge: time.Minute},
		"NoStore":              {header: http.Header{"Cache-Control": {"no-store, max-age=60"}}},
		"NoStoreAfter":         {header: http.Header{"Cache-Control": {"max-age=60, no-store"}}},
		"NoCache":              {header: http.Header{"Cache-Control": {"no-cache"}}},
		"NoCacheAfterMaxAge":   {header: http.Header{"Cache-Control": {"max-age=60, no-cache"}}, maxAge: time.Nanosecond},
		"NoCacheBeforeMaxAge":  {header: http.Header{"Cache-Control": {"no-cache", "max-age=60"}}, maxAge: time.Nanosecond},
		"NoCacheInvalidMaxAge": {header: http.Header{"Cache-Control": {"no-cache, max-age=junk"}}},
		"NoCacheAndNoStore":    {header: http.Header{"Cache-Control": {"no-cache, max-age=60, no-store"}}},
		"NoCacheQualified":     {header: http.Header{"Cache-Control": {`no-cache="Set-Cookie", max-age=60`}}, maxAge: time.Minute},
		"MalformedValue":       {header: http.Header{"Cache-Control": {"max-age=abc"}}},
		"MalformedNegative":    {header: http.Header{"Cache-Control": {"max-age=-60"}}},
		"MalformedSign":        {header: http.Header{"Cache-Control": {"max-age=+60"}}},
		"MalformedFraction":    {header: http.Header{"Cache-Control": {"max-age=1.5"}}},
		"MalformedEmpty":       {header: http.Header{"Cache-Control": {"max-age="}}},
		"MalformedNoValue":     {header: http.Header{"Cache-Control": {"max-age"}}},
		"MalformedFirst":       {header: http.Header{"Cache-Control": {"max-age=junk, max-age=60"}}},
		"Overflow":             {header: http.Header{"Cache-Control": {"max-age=99999999999999999999999"}}, maxAge: maxDeltaSeconds * time.Second},
		"AboveDeltaMax":        {header: http.Header{"Cache-Control": {"max-age=4294967296"}}, maxAge: maxDeltaSeconds * time.Second},
		"Age":                  {header: http.Header{"Cache-Control": {"max-age=600"}, "Age": {"120"}}, maxAge: 8 * time.Minute},
		"AgeWithSpaces":        {header: http.Header{"Cache-Control": {"max-age=600"}, "Age": {" 120 "}}, maxAge: 8 * time.Minute},
		"AgeOneBelowMaxAge":    {header: http.Header{"Cache-Control": {"max-age=600"}, "Age": {"599"}}, maxAge: time.Second},
		"AgeEqualsMaxAge":      {header: http.Header{"Cache-Control": {"max-age=600"}, "Age": {"600"}}, maxAge: time.Nanosecond},
		"AgeAboveMaxAge":       {header: http.Header{"Cache-Control": {"max-age=600"}, "Age": {"601"}}, maxAge: time.Nanosecond},
		"AgeOverflow":          {header: http.Header{"Cache-Control": {"max-age=600"}, "Age": {"99999999999999999999999"}}, maxAge: time.Nanosecond},
		"MaxAgeZeroWithAge":    {header: http.Header{"Cache-Control": {"max-age=0"}, "Age": {"30"}}, maxAge: time.Nanosecond},
		"AgeMalformed":         {header: http.Header{"Cache-Control": {"max-age=600"}, "Age": {"abc"}}, maxAge: 10 * time.Minute},
		"AgeNegative":          {header: http.Header{"Cache-Control": {"max-age=600"}, "Age": {"-60"}}, maxAge: 10 * time.Minute},
		"AgeWithoutMaxAge":     {header: http.Header{"Age": {"60"}}},
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			if got := maxAge(tc.header); got != tc.maxAge {
				t.Fatalf("Expected %s, got %s.", tc.maxAge, got)
			}
		})
	}
}

package jwksclient

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/MicahParks/jwkset"
)

var (
	// ErrHTTPStatus is wrapped by the error an HTTP source returns when the response status is not
	// HTTPOptions.ExpectedStatus.
	ErrHTTPStatus = errors.New("unexpected HTTP status")
	// ErrResponseTooLarge is wrapped by the error an HTTP source returns when the response body is larger than
	// HTTPOptions.MaxBytes.
	ErrResponseTooLarge = errors.New("HTTP response body too large")
)

const (
	defaultMaxBytes = 1 << 20
	// maxDeltaSeconds is the value RFC 9111 Section 1.2.2 says to use for a delta-seconds value that overflows.
	maxDeltaSeconds = 1 << 31
)

// HTTPOptions configures an HTTP source. The zero value is ready to use.
type HTTPOptions struct {
	// Client sends the requests. Nil means http.DefaultClient.
	Client *http.Client
	// Method is the request method. Empty means GET.
	Method string
	// ExpectedStatus is the only response status accepted. Zero means 200.
	ExpectedStatus int
	// MaxBytes is the largest response body accepted: a larger one fails the fetch before it is parsed. Zero means 1 MiB;
	// a negative value means no limit.
	MaxBytes int64
	// RequireAllKeys makes a fetch fail when any key in the JWK Set is skipped. When false, the keys that were not
	// skipped are used and the skipped ones are reported in Fetched.Skipped.
	RequireAllKeys bool
	// MarshalOptions are the options each key is read with. Nil means jwkset.JWKMarshalOptions{Private: true}, which
	// reads private and symmetric key material, so "oct" keys load for HMAC. With Private false, only public key
	// material is read and "oct" keys are skipped. HTTP copies the value, so a later change to it has no effect.
	MarshalOptions *jwkset.JWKMarshalOptions
	// ValidateOptions are the options each key is validated with.
	ValidateOptions jwkset.JWKValidateOptions
}

type httpSource struct {
	client          *http.Client
	request         *http.Request
	url             string
	expectedStatus  int
	maxBytes        int64
	requireAllKeys  bool
	marshalOptions  jwkset.JWKMarshalOptions
	validateOptions jwkset.JWKValidateOptions
}

// HTTP returns a Source that fetches the JWK Set at rawURL, an absolute http or https URL. It returns an error wrapping
// jwkset.ErrOptions when rawURL or the options are invalid.
//
// A fetch fails when the request fails, the response status is not HTTPOptions.ExpectedStatus (ErrHTTPStatus), the body
// is larger than HTTPOptions.MaxBytes (ErrResponseTooLarge), or the body is not a JWK Set with a "keys" member. Its
// errors name the URL, without any password it holds.
//
// Fetched.MaxAge is the response's Cache-Control max-age less its Age header, as RFC 9111 Section 4.2.3 computes the
// current age. When the max-age has run out (max-age=0, an Age at least the max-age, or an unqualified no-cache beside
// it, the most restrictive directive winning as RFC 9111 Section 4.2.1 says), it is time.Nanosecond, so the Client
// fetches again at its one-minute floor. It is zero, leaving Options.RefreshInterval to apply, when the response
// reports no max-age: none, an invalid one, or no-store.
func HTTP(rawURL string, o HTTPOptions) (Source, error) {
	u, err := url.ParseRequestURI(rawURL)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid JWK Set URL: %w", jwkset.ErrOptions, err)
	}
	if u.Scheme != "http" && u.Scheme != "https" || u.Host == "" {
		return nil, fmt.Errorf("%w: JWK Set URL %q is not an absolute http or https URL", jwkset.ErrOptions, u.Redacted())
	}
	if o.ExpectedStatus == 0 {
		o.ExpectedStatus = http.StatusOK
	}
	// RFC 9110 Section 15: values outside the range 100..599 are invalid.
	if o.ExpectedStatus < 100 || o.ExpectedStatus > 599 {
		return nil, fmt.Errorf("%w: expected HTTP status %d is outside 100 to 599", jwkset.ErrOptions, o.ExpectedStatus)
	}
	if o.Method == "" {
		o.Method = http.MethodGet
	}
	request, err := http.NewRequest(o.Method, u.String(), nil)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid HTTP request: %w", jwkset.ErrOptions, err)
	}
	request.Header.Set("Accept", "application/jwk-set+json, application/json")
	if o.Client == nil {
		o.Client = http.DefaultClient
	}
	if o.MaxBytes == 0 {
		o.MaxBytes = defaultMaxBytes
	}
	marshalOptions := jwkset.JWKMarshalOptions{Private: true}
	if o.MarshalOptions != nil {
		marshalOptions = *o.MarshalOptions
	}
	return &httpSource{
		client:          o.Client,
		request:         request,
		url:             u.Redacted(),
		expectedStatus:  o.ExpectedStatus,
		maxBytes:        o.MaxBytes,
		requireAllKeys:  o.RequireAllKeys,
		marshalOptions:  marshalOptions,
		validateOptions: o.ValidateOptions,
	}, nil
}

func (h *httpSource) Fetch(ctx context.Context) (Fetched, error) {
	response, err := h.client.Do(h.request.Clone(ctx))
	if err != nil {
		return Fetched{}, fmt.Errorf("failed to fetch JWK Set from %q: %w", h.url, err)
	}
	defer func() {
		_ = response.Body.Close()
	}()
	if response.StatusCode != h.expectedStatus {
		return Fetched{}, fmt.Errorf("%w from %q: got %d, want %d", ErrHTTPStatus, h.url, response.StatusCode, h.expectedStatus)
	}
	var body io.Reader = response.Body
	if h.maxBytes > 0 {
		body = io.LimitReader(response.Body, h.maxBytes+1)
	}
	raw, err := io.ReadAll(body)
	if err != nil {
		return Fetched{}, fmt.Errorf("failed to read JWK Set from %q: %w", h.url, err)
	}
	if h.maxBytes > 0 && int64(len(raw)) > h.maxBytes {
		return Fetched{}, fmt.Errorf("%w: %q sent more than %d bytes", ErrResponseTooLarge, h.url, h.maxBytes)
	}
	var set struct {
		Keys *[]jwkset.JWKMarshal `json:"keys"`
	}
	err = json.Unmarshal(raw, &set)
	if err != nil {
		return Fetched{}, fmt.Errorf("failed to decode JWK Set from %q: %w", h.url, err)
	}
	// RFC 7517 Section 5: the "keys" member is required.
	if set.Keys == nil {
		return Fetched{}, fmt.Errorf("JWK Set from %q has no \"keys\" member", h.url)
	}
	keys, err := jwkset.JWKSMarshal{Keys: *set.Keys}.JWKSlice(h.marshalOptions, h.validateOptions)
	skipped, isSkipped := errors.AsType[*jwkset.SkippedKeysError](err)
	if err != nil && (!isSkipped || h.requireAllKeys) {
		return Fetched{}, fmt.Errorf("invalid JWK Set from %q: %w", h.url, err)
	}
	return Fetched{
		Keys:    keys,
		MaxAge:  maxAge(response.Header),
		Skipped: skipped,
	}, nil
}

func maxAge(header http.Header) time.Duration {
	fresh, noCache, ok := cacheMaxAge(header.Values("Cache-Control"))
	if !ok {
		return 0
	}
	age, _ := deltaSeconds(strings.TrimSpace(header.Get("Age")))
	if noCache || age >= fresh {
		return time.Nanosecond
	}
	return time.Duration(fresh-age) * time.Second
}

// cacheMaxAge returns the first max-age directive and whether an unqualified no-cache is present. It reports false for
// no-store, no max-age, or an invalid max-age.
func cacheMaxAge(values []string) (fresh int64, noCache, ok bool) {
	for _, value := range values {
		for directive := range strings.SplitSeq(value, ",") {
			name, argument, hasArgument := strings.Cut(directive, "=")
			switch strings.ToLower(strings.TrimSpace(name)) {
			case "no-store":
				return 0, false, false
			case "no-cache":
				if !hasArgument {
					noCache = true
				}
			case "max-age":
				if ok {
					continue
				}
				fresh, ok = deltaSeconds(strings.Trim(strings.TrimSpace(argument), `"`))
				if !ok {
					return 0, false, false
				}
			}
		}
	}
	return fresh, noCache, ok
}

// deltaSeconds parses RFC 9111 Section 1.2.2 delta-seconds: one or more digits.
func deltaSeconds(s string) (int64, bool) {
	n, err := strconv.ParseUint(s, 10, 64)
	switch {
	case errors.Is(err, strconv.ErrRange):
		return maxDeltaSeconds, true
	case err != nil:
		return 0, false
	case n > maxDeltaSeconds:
		return maxDeltaSeconds, true
	}
	return int64(n), true
}

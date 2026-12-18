[![Go Reference](https://pkg.go.dev/badge/github.com/MicahParks/jwkset/jwksclient.svg)](https://pkg.go.dev/github.com/MicahParks/jwkset/jwksclient)

# jwksclient

A JWK Set client for Go: it keeps the keys of one or more sources cached in memory, refreshes them in the background,
and reads them by key ID. The client implements `jwkset.KeyReader`, so it stands wherever a `*jwkset.Set` does.

This module is v0 while [`github.com/MicahParks/jwkset`](https://github.com/MicahParks/jwkset), which does no I/O, is
v1. Its API may change in a minor release.

If you are using [`github.com/golang-jwt/jwt/v5`](https://github.com/golang-jwt/jwt), take a look
at [`github.com/MicahParks/keyfunc`](https://github.com/MicahParks/keyfunc).

## Install

```
go get github.com/MicahParks/jwkset/jwksclient
```

## Usage

Read keys from JWK Set URLs, logging failed fetches and skipped keys to `slog.Default`:

```go
client, err := jwksclient.NewDefault(ctx, "https://example.com/.well-known/jwks.json")
if err != nil {
	log.Fatalf("Failed to create JWK Set client. Error: %s", err)
}

keys, err := client.KeyRead(ctx, kid) // Every key with the key ID, in source order.
```

The background refreshes end when `ctx` does. A full example is in `examples/default_http_client/main.go`.

`New` takes any `Source`. `HTTP` and `Static` are provided; anything with a `Fetch` method, such as keys kept in a
database, is a `Source` too:

```go
type databaseSource struct{ db *sql.DB }

func (d databaseSource) Fetch(ctx context.Context) (jwksclient.Fetched, error) {
	keys, err := readKeys(ctx, d.db)
	return jwksclient.Fetched{Keys: keys}, err
}

issuer, err := jwksclient.HTTP("https://example.com/.well-known/jwks.json", jwksclient.HTTPOptions{
	RequireAllKeys: true, // Fail the fetch if any key is skipped, rather than report it.
})
if err != nil {
	log.Fatalf("Failed to create HTTP source. Error: %s", err)
}
client, err := jwksclient.New(ctx, jwksclient.Options{
	Sources: []jwksclient.Source{issuer, databaseSource{db: db}, jwksclient.Static(pinned)},
	RefreshErrorHandler: func(ctx context.Context, err error) {
		slog.ErrorContext(ctx, "Failed to refresh JWK Set.", "error", err)
	},
})
```

## Behavior

* **One cache per source.** A successful fetch replaces the source's keys; a failed one keeps the last good keys. A
  source whose first fetch fails does not stop `New`: it is retried in the background. Set `Options.RequireFirstFetch`
  to make `New` return that failure instead.
* **Refresh schedule.** Each source is fetched again after its `Fetched.MaxAge`, held between one minute and
  `Options.RefreshInterval` (default one hour), or after `RefreshInterval` when it reports none. A `RefreshInterval`
  under one minute is honored and lowers that floor to match. A failed fetch is retried after 10 seconds, doubling with
  each failure in a row, with jitter, up to `RefreshInterval`.
* **Cache-Control.** An HTTP source's `MaxAge` is the response's `Cache-Control: max-age` less its `Age` header
  ([RFC 9111 Section 4.2.3](https://www.rfc-editor.org/rfc/rfc9111#section-4.2.3)). A short or used-up `max-age`
  (`max-age=0`, an `Age` at least the `max-age`, or `no-cache` beside it) refreshes at the one-minute floor. No
  `max-age`, an invalid one, or `no-store` leaves the schedule at `RefreshInterval`.
* **Unknown key IDs.** When no source has a key ID, `KeyRead` refreshes every source and looks again as each fetch ends,
  as [OpenID Connect Core 1.0 Section 10.1.1](https://openid.net/specs/openid-connect-core-1_0.html#RotateSigKeys)
  describes for a signer that rotated its keys, so a slow source does not delay a key another one has. That refresh starts at most once per `Options.RefreshUnknownKIDMin`
  (default five minutes; negative turns it off). Callers that miss at the same time share it, a source already being
  fetched is not fetched twice, and a caller that misses within the interval gets `jwkset.ErrKeyNotFound` at once.
* **Skipped keys.** An HTTP source reads public key material only, so symmetric `oct` keys are skipped. Set
  `HTTPOptions.MarshalOptions.Private` to read private and symmetric key material, such as `oct` keys for HMAC. A key
  that cannot be used is skipped and passed to `Options.RefreshErrorHandler` on every fetch; drop those with
  `errors.Is(err, jwkset.ErrSkippedKey)`, or set `HTTPOptions.RequireAllKeys` to fail the fetch instead. `NewDefault`
  logs them at the warn level and failed fetches at the error level.
* **Limits.** An HTTP response body over `HTTPOptions.MaxBytes` (default 1 MiB) fails the fetch, as does a status other
  than `HTTPOptions.ExpectedStatus` (default 200). Each fetch is bounded by `Options.FetchTimeout` (default one minute).

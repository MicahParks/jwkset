// Package jwksclient keeps JWK Sets from one or more sources cached in memory and refreshed in the background, for
// verifiers that find keys by key ID.
//
// A Source supplies keys: HTTP fetches a JWK Set from a URL, Static holds fixed keys, and any other type, such as one
// that reads keys from a database or a gRPC service, can implement Source. A Client keeps one cache per source, a
// jwkset.Set that each successful fetch replaces and that a failed fetch leaves as it was, so the last good keys stay in
// use while a source is down. Each source is refreshed on its own schedule: after the freshness the source reports (for
// HTTP, the Cache-Control max-age), else after Options.RefreshInterval, and with backoff after a failure.
//
// Client implements jwkset.KeyReader, so it stands wherever a jwkset.Set does. KeyRead looks in every source's cache, in
// the order of Options.Sources. When no cache has the key ID, it refreshes every source and looks again as each one's
// fetch ends, as OpenID Connect Core 1.0 Section 10.1.1 describes: a verifier that sees an unfamiliar kid re-fetches the
// JWK Set, since the signer may have rotated its keys. That unknown-kid refresh starts at most once per Options.RefreshUnknownKIDMin.
// Callers that miss at the same time share it, and a caller that misses within the interval gets an error wrapping
// jwkset.ErrKeyNotFound at once rather than waiting.
//
// https://openid.net/specs/openid-connect-core-1_0.html#RotateSigKeys
package jwksclient

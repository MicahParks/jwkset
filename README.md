[![Go Reference](https://pkg.go.dev/badge/github.com/MicahParks/jwkset.svg)](https://pkg.go.dev/github.com/MicahParks/jwkset)

# JWK Set (JSON Web Key Set)

This is a JWK Set (JSON Web Key Set) implementation written in Golang.

The goal of this project is to provide a complete implementation of JWK and JWK Sets within the constraints of the
Golang standard library, without implementing any cryptographic algorithms. For example, `Ed25519` is supported, but
`Ed448` is not, because the Go standard library does not have a high level implementation of `Ed448`.

If you would like to generate or validate a JWK without writing any Golang code, please visit
the [Generate a JWK Set](#generate-a-jwk-set) section.

If you would like to have a JWK Set client to help verify JWTs without writing any Golang code, you can use the
[JWK Set Client Proxy (JCP) project](https://github.com/MicahParks/jcp) perform JWK Set client operations in the
language of your choice using an OpenAPI interface.

# Generate a JWK Set

If you would like to generate a JWK Set without writing Golang code, this project publishes utilities to generate a JWK
Set from:

* PEM encoded X.509 Certificates
* PEM encoded public keys
* PEM encoded private keys

The PEM block type is used to infer which key type to decode. Reference the [Supported keys](#supported-keys) section
for a list of supported cryptographic key types.

## Website

Visit [https://jwkset.com](https://jwkset.com) to use the web interface for this project. You can self-host this website
by following the instructions in the `README.md` in
the [website](https://github.com/MicahParks/jwkset/tree/main/website) directory.

## Command line

Gather your PEM encoded keys or certificates and use the `cmd/jwkset` command line tool to generate a JWK Set.

**Install**

```
go install github.com/MicahParks/jwkset/cmd/jwkset@latest
```

**Usage**

```
jwkset mykey.pem mycert.crt
```

## Custom server

A `Set` holds the keys a server publishes. A good place to start is `examples/http_server/main.go`.

```go
set := jwkset.NewSet(jwk)
http.HandleFunc("/jwks.json", func(w http.ResponseWriter, r *http.Request) {
	response, err := set.JSONPublic()
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/jwk-set+json")
	_, _ = w.Write(response)
})
```

Rotate keys with `KeyAppend`, `KeyDelete`, and `KeyReplaceAll`. A server whose keys live in a database reads them with
its own code and serves `jwkset.NewSet(keys...).JSONPublic()`.

# Golang JWK Set client

If you are using [`github.com/golang-jwt/jwt/v5`](https://github.com/golang-jwt/jwt) take a look
at [`github.com/MicahParks/keyfunc`](https://github.com/MicahParks/keyfunc).

The auto-refreshing JWK Set client is its own module,
[`github.com/MicahParks/jwkset/jwksclient`](https://pkg.go.dev/github.com/MicahParks/jwkset/jwksclient). It fetches
JWK Sets over HTTP or from any other source, refreshes them, and refetches when it sees an unknown key ID.

```go
client, err := jwksclient.NewDefault(ctx, server.URL)
if err != nil {
	log.Fatalf("Failed to create the JWK Set client. Error: %s", err)
}
keys, err := client.KeyRead(ctx, myKeyID)
if err != nil {
	log.Fatalf("Failed to read the key. Error: %s", err)
}
```

`KeyRead` returns every key with the key ID, since RFC 7517 lets key IDs repeat. A `*jwkset.Set` and a
`*jwksclient.Client` both implement `jwkset.KeyReader`, the interface to accept in code that only reads keys.

# Supported keys

This project supports the following key types:

* [Edwards-curve Digital Signature Algorithm (EdDSA)](https://en.wikipedia.org/wiki/EdDSA) (Ed25519 only)
    * Go Types: `ed25519.PrivateKey` and `ed25519.PublicKey`
    * New JWKs get the `alg` `Ed25519` ([RFC 9864](https://www.rfc-editor.org/rfc/rfc9864)). To write the deprecated
      `EdDSA` instead, give it in `JWKMetadataOptions.ALG`
* [Elliptic-curve Diffie–Hellman (ECDH)](https://en.wikipedia.org/wiki/Elliptic-curve_Diffie%E2%80%93Hellman) (X25519,
  P-256, P-384, and P-521)
    * Go Types: `*ecdh.PrivateKey` and `*ecdh.PublicKey`
    * P-256, P-384, and P-521 keys are `EC` JWKs, so they unmarshal as `*ecdsa.PrivateKey` and `*ecdsa.PublicKey`
* [Elliptic Curve Digital Signature Algorithm (ECDSA)](https://en.wikipedia.org/wiki/Elliptic_Curve_Digital_Signature_Algorithm)
  (P-256, P-384, and P-521)
    * Go Types: `*ecdsa.PrivateKey` and `*ecdsa.PublicKey`
* [Module-Lattice-Based Digital Signature Algorithm (ML-DSA)](https://csrc.nist.gov/pubs/fips/204/final) (ML-DSA-44,
  ML-DSA-65, and ML-DSA-87), as `AKP` JWKs ([RFC 9964](https://www.rfc-editor.org/rfc/rfc9964))
    * Go Types: `*mldsa.PrivateKey` and `*mldsa.PublicKey`
    * Unavailable with the FIPS 140-3 Go Cryptographic Module v1.0.0 (`GOFIPS140=v1.0.0`), where `AKP` JWKs are
      unsupported keys
* [Rivest–Shamir–Adleman (RSA)](https://en.wikipedia.org/wiki/RSA_(cryptosystem)), including multi-prime keys
    * Go Types: `*rsa.PrivateKey` and `*rsa.PublicKey`
* [HMAC](https://en.wikipedia.org/wiki/HMAC), [AES Key Wrap](https://en.wikipedia.org/wiki/Key_Wrap), and other
  symmetric keys
    * Go Type: `[]byte`

A `Set` holds JWKs in memory: keys can be appended, deleted, replaced, and read, and its JSON representation is ready
for hosting via HTTPS.

# Notes

This project aims to implement the relevant RFCs to the fullest extent possible using the Go standard library, but does
not implement any cryptographic algorithms itself.

* RFC 8037 adds support for `Ed448`, `X448`, and `secp256k1`, but there is no Golang standard library support for these
  key types.
* In order to be compatible with non-RFC compliant JWK Set providers, this project does not strictly enforce JWK
  parameters that are integers and have extra or missing leading padding. See the release notes
  of [`v0.5.15`](https://github.com/MicahParks/jwkset/releases/tag/v0.5.15) for details.
* `Base64url Encoding` requires that all trailing `=` characters be removed. This project automatically strips any
  trailing `=` characters in an attempt to be compatible with improper implementations of JWK.
* Reading a JWK Set skips the keys it cannot use, as RFC 7517 Section 5 says, and returns the rest with a
  `*jwkset.SkippedKeysError` that names each skipped key by index and key ID. `errors.Is(err, jwkset.ErrSkippedKey)`
  tells a skip apart from any other error.
* One JWK that cannot be decoded, such as one whose `kid` is a number, is skipped like any other unusable key. Member
  names match exactly: `KID` is an unknown member, not `kid`.
* `json.Marshal` of a `Set` or a `JWK` gives public keys only. Private and symmetric key material is written only by
  `Set.JSONPrivate`, `JWK.MarshalPrivate`, and a `Set` method given `JWKMarshalOptions.Private`.
* A registered `alg` must fit its key: a JWK of an RSA key with the `alg` `ES256` is refused, unless
  `JWKValidateOptions.SkipAll` is set. An unregistered `alg` is accepted, as RFC 7517 Section 4.4 allows.
* This project does no I/O. To check an `x5u`, fetch the certificates, load them with `LoadCertificates`, and give them
  as `JWKX509Options.X5C`.
* This project does not currently support JWK Set encryption using JWE. This would involve implementing the relevant JWE
  specifications. It may be implemented in the future if there is interest. Open a GitHub issue to express interest.

# Related projects

## [`github.com/MicahParks/keyfunc`](https://github.com/MicahParks/keyfunc)

A JWK Set client for the [`github.com/golang-jwt/jwt/v5`](https://github.com/golang-jwt/jwt) project.

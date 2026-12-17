package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"log"
	"os"

	"github.com/google/uuid"

	"github.com/MicahParks/jwkset"
)

const logFmt = "%s\nError: %s"

func main() {
	ctx := context.Background()
	logger := log.New(os.Stdout, "", 0)

	// Create a new JWK Set held in memory.
	jwkSet := jwkset.NewSet()

	// Create a new ECDSA key and store it in the JWK Set.
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		logger.Fatalf(logFmt, "Failed to generate ECDSA key.", err)
	}
	ecID := uuid.NewString()
	jwk, err := newKeyDefaultOptions(ec, ecID)
	if err != nil {
		logger.Fatalf(logFmt, "Failed to create JWK from ECDSA key.", err)
	}
	jwkSet.KeyAppend(jwk)

	// Create a new EdDSA key and store it in the JWK Set.
	_, ed, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		logger.Fatalf(logFmt, "Failed to generate EdDSA key.", err)
	}
	edID := uuid.NewString()
	jwk, err = newKeyDefaultOptions(ed, edID)
	if err != nil {
		logger.Fatalf(logFmt, "Failed to create JWK from EdDSA key.", err)
	}
	jwkSet.KeyAppend(jwk)

	// Create a new RSA key and store it in the JWK Set.
	r, err := rsa.GenerateKey(rand.Reader, 4096)
	if err != nil {
		logger.Fatalf(logFmt, "Failed to generate RSA key.", err)
	}
	rID := uuid.NewString()
	jwk, err = newKeyDefaultOptions(r, rID)
	if err != nil {
		logger.Fatalf(logFmt, "Failed to create JWK from RSA key.", err)
	}
	jwkSet.KeyAppend(jwk)

	// Create a new HMAC key and store it in the JWK Set.
	hmacSecret := []byte("my_hmac_secret")
	hid := uuid.NewString()
	jwk, err = newKeyDefaultOptions(hmacSecret, hid)
	if err != nil {
		logger.Fatalf(logFmt, "Failed to create JWK from HMAC key.", err)
	}
	jwkSet.KeyAppend(jwk)

	// Print the JSON representation of the JWK Set.
	jsonRepresentation, err := jwkSet.JSONPublic()
	if err != nil {
		logger.Fatalf(logFmt, "Failed to get JSON representation.", err)
	}
	logger.Println("Initial JSON representation:")
	logger.Println(string(jsonRepresentation))

	// Delete the previously added RSA key from the JWK Set, then reprint the JSON representation.
	jwkSet.KeyDelete(rID)
	jsonRepresentation, err = jwkSet.JSONPublic()
	if err != nil {
		logger.Fatalf(logFmt, "Failed to get JSON representation.", err)
	}
	logger.Println("Deleted RSA key:")
	logger.Println(string(jsonRepresentation))

	// Delete the previously added ECDSA key from the JWK Set, add a new one, then reprint the JSON representation.
	jwkSet.KeyDelete(ecID)
	ec, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		logger.Fatalf(logFmt, "Failed to generate ECDSA key.", err)
	}
	jwk, err = newKeyDefaultOptions(ec, uuid.NewString())
	if err != nil {
		logger.Fatalf(logFmt, "Failed to create JWK from ECDSA key.", err)
	}
	jwkSet.KeyAppend(jwk)
	jsonRepresentation, err = jwkSet.JSONPublic()
	if err != nil {
		logger.Fatalf(logFmt, "Failed to get JSON representation.", err)
	}
	logger.Println("Deleted ECDSA key and added a new one:")
	logger.Println(string(jsonRepresentation))

	// Read the previously added EdDSA key from the JWK Set, then print its private key. KeyRead returns every key with
	// the key ID, since RFC 7517 allows key IDs to repeat.
	keys, err := jwkSet.KeyRead(ctx, edID)
	if err != nil {
		logger.Fatalf(logFmt, "Failed to read EdDSA key.", err)
	}
	edKey, ok := keys[0].Key().(ed25519.PrivateKey)
	if !ok {
		logger.Fatalf(logFmt, "Failed to cast EdDSA key.", err)
	}
	logger.Printf("Retrieved EdDSA private key Base64RawURL: %s", base64.RawURLEncoding.EncodeToString(edKey))

	// Read the previously added HMAC key from the JWK Set, then print it.
	keys, err = jwkSet.KeyRead(ctx, hid)
	if err != nil {
		logger.Fatalf(logFmt, "Failed to read HMAC key.", err)
	}
	hKey, ok := keys[0].Key().([]byte)
	if !ok {
		logger.Fatalf(logFmt, "Failed to cast HMAC key.", err)
	}
	logger.Printf("Retrieved HMAC secret: %s", hKey)
}

func newKeyDefaultOptions(key any, keyID string) (jwkset.JWK, error) {
	marshal := jwkset.JWKMarshalOptions{
		Private: true,
	}
	metadata := jwkset.JWKMetadataOptions{
		KID: keyID,
	}
	options := jwkset.JWKOptions{
		Marshal:  marshal,
		Metadata: metadata,
	}
	return jwkset.NewJWKFromKey(key, options)
}

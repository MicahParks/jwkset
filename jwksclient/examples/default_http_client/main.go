package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"log"
	"net/http"
	"net/http/httptest"

	"github.com/MicahParks/jwkset"
	"github.com/MicahParks/jwkset/jwksclient"
)

const myKeyID = "my-key-id"

func main() {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Set up the server.
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		log.Fatalf("Failed to generate key pair for server. Error: %s", err)
	}
	jwk, err := jwkset.NewJWKFromKey(priv, jwkset.JWKOptions{
		Metadata: jwkset.JWKMetadataOptions{KID: myKeyID},
	})
	if err != nil {
		log.Fatalf("Failed to create JWK for server. Error: %s", err)
	}
	rawJWKS, err := jwkset.NewSet(jwk).JSONPrivate()
	if err != nil {
		log.Fatalf("Failed to get JWK Set for server. Error: %s", err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(rawJWKS)
	}))
	defer server.Close()

	// Create a JWK Set client from the server's HTTP URL. It refreshes in the background until ctx ends.
	client, err := jwksclient.NewDefault(ctx, server.URL)
	if err != nil {
		log.Fatalf("Failed to create JWK Set client. Error: %s", err)
	}

	// Read the keys with the key ID from the client.
	keys, err := client.KeyRead(ctx, myKeyID)
	if err != nil {
		log.Fatalf("Failed to read key from JWK Set client. Error: %s", err)
	}

	// Verify the key is correct. (Optional)
	if !bytes.Equal(keys[0].Key().(ed25519.PrivateKey), priv) {
		log.Fatalf("JWK Set client returned the wrong key.")
	}
	println("The correct key was returned and is ready to be used from the JWK Set client.")
}

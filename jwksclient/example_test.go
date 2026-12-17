package jwksclient_test

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"

	"github.com/MicahParks/jwkset"
	"github.com/MicahParks/jwkset/jwksclient"
)

func ExampleNewDefault() {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	server := newExampleServer("my-key-id")
	defer server.Close()

	client, err := jwksclient.NewDefault(ctx, server.URL)
	if err != nil {
		log.Fatalf("Failed to create client. %s", err)
	}

	keys, err := client.KeyRead(ctx, "my-key-id")
	if err != nil {
		log.Fatalf("Failed to read key. %s", err)
	}
	fmt.Println(len(keys), keys[0].Marshal().KID, keys[0].Marshal().ALG)

	_, err = client.KeyRead(ctx, "unknown-key-id")
	fmt.Println(errors.Is(err, jwkset.ErrKeyNotFound))
	// Output:
	// 1 my-key-id Ed25519
	// true
}

// databaseSource is a Source that reads keys from somewhere other than HTTP.
type databaseSource struct {
	keys []jwkset.JWK
}

func (d databaseSource) Fetch(context.Context) (jwksclient.Fetched, error) {
	return jwksclient.Fetched{Keys: d.keys}, nil
}

func ExampleNew() {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	server := newExampleServer("issuer-key")
	defer server.Close()
	issuer, err := jwksclient.HTTP(server.URL, jwksclient.HTTPOptions{RequireAllKeys: true})
	if err != nil {
		log.Fatalf("Failed to create HTTP source. %s", err)
	}

	hmac, err := jwkset.NewJWKFromKey([]byte("a shared secret"), jwkset.JWKOptions{
		Marshal:  jwkset.JWKMarshalOptions{Private: true},
		Metadata: jwkset.JWKMetadataOptions{KID: "internal-key"},
	})
	if err != nil {
		log.Fatalf("Failed to create JWK. %s", err)
	}

	client, err := jwksclient.New(ctx, jwksclient.Options{
		Sources: []jwksclient.Source{
			issuer,
			databaseSource{keys: []jwkset.JWK{hmac}},
			jwksclient.Static(newExampleJWK("pinned-key")),
		},
		RefreshErrorHandler: func(ctx context.Context, err error) {
			log.Printf("Failed to refresh JWK Set. %s", err)
		},
	})
	if err != nil {
		log.Fatalf("Failed to create client. %s", err)
	}

	keys, err := client.KeyReadAll(ctx)
	if err != nil {
		log.Fatalf("Failed to read keys. %s", err)
	}
	for _, key := range keys {
		fmt.Println(key.Marshal().KID)
	}
	// Output:
	// issuer-key
	// internal-key
	// pinned-key
}

func newExampleJWK(kid string) jwkset.JWK {
	priv := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	jwk, err := jwkset.NewJWKFromKey(priv.Public(), jwkset.JWKOptions{
		Metadata: jwkset.JWKMetadataOptions{KID: kid},
	})
	if err != nil {
		log.Fatalf("Failed to create JWK. %s", err)
	}
	return jwk
}

func newExampleServer(kid string) *httptest.Server {
	raw, err := jwkset.NewSet(newExampleJWK(kid)).JSONPublic()
	if err != nil {
		log.Fatalf("Failed to marshal JWK Set. %s", err)
	}
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/jwk-set+json")
		_, _ = w.Write(raw)
	}))
}

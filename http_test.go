package jwkset

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/time/rate"
)

func TestClient(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	kid := "my-key-id"
	secret := []byte("my-hmac-secret")
	serverStore := NewMemoryStorage()
	marshalOptions := JWKMarshalOptions{
		Private: true,
	}
	metadata := JWKMetadataOptions{
		KID: kid,
	}
	options := JWKOptions{
		Marshal:  marshalOptions,
		Metadata: metadata,
	}
	jwk, err := NewJWKFromKey(secret, options)
	if err != nil {
		t.Fatalf("Failed to create a JWK from the given HMAC secret.\nError: %s", err)
	}
	err = serverStore.KeyWrite(ctx, jwk)
	if err != nil {
		t.Fatalf("Failed to write the given JWK to the store.\nError: %s", err)
	}
	rawJWKS, err := serverStore.JSON(ctx)
	if err != nil {
		t.Fatalf("Failed to get the JSON.\nError: %s", err)
	}

	rawJWKSMux := sync.RWMutex{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rawJWKSMux.RLock()
		defer rawJWKSMux.RUnlock()
		_, _ = w.Write(rawJWKS)
	}))

	clientStore, err := NewDefaultHTTPClient([]string{server.URL})
	if err != nil {
		t.Fatalf("Failed to create a new HTTP client.\nError: %s", err)
	}

	jwk, err = clientStore.KeyRead(ctx, kid)
	if err != nil {
		t.Fatalf("Failed to read the JWK.\nError: %s", err)
	}

	if !bytes.Equal(jwk.Key().([]byte), secret) {
		t.Fatalf("The key read from the HTTP client did not match the original key.")
	}

	jwks, err := clientStore.KeyReadAll(ctx)
	if err != nil {
		t.Fatalf("Failed to read all the JWKs.\nError: %s", err)
	}
	if len(jwks) != 1 {
		t.Fatalf("Expected to read 1 JWK, but got %d.", len(jwks))
	}
	if !bytes.Equal(jwks[0].Key().([]byte), secret) {
		t.Fatalf("The key read from the HTTP client did not match the original key.")
	}

	ok, err := clientStore.KeyDelete(ctx, kid)
	if err != nil {
		t.Fatalf("Failed to delete the JWK.\nError: %s", err)
	}
	if !ok {
		t.Fatalf("Expected the key to be deleted.")
	}

	err = clientStore.KeyWrite(ctx, jwk)
	if err != nil {
		t.Fatalf("Failed to write the JWK.\nError: %s", err)
	}
	jwk, err = clientStore.KeyRead(ctx, kid)
	if err != nil {
		t.Fatalf("Failed to read the JWK.\nError: %s", err)
	}
	if !bytes.Equal(jwk.Key().([]byte), secret) {
		t.Fatalf("The key read from the HTTP client did not match the original key.")
	}

	otherKeyID := myKeyID + "2"
	options.Metadata.KID = otherKeyID
	otherSecret := []byte("my-other-hmac-secret")
	jwk, err = NewJWKFromKey(otherSecret, options)
	if err != nil {
		t.Fatalf("Failed to create a JWK from the given HMAC secret.\nError: %s", err)
	}
	err = serverStore.KeyWrite(ctx, jwk)
	if err != nil {
		t.Fatalf("Failed to write the given JWK to the store.\nError: %s", err)
	}
	rawJWKSMux.Lock()
	rawJWKS, err = serverStore.JSON(ctx)
	rawJWKSMux.Unlock()
	if err != nil {
		t.Fatalf("Failed to get the JSON.\nError: %s", err)
	}

	jwk, err = clientStore.KeyRead(ctx, otherKeyID)
	if err != nil {
		t.Fatalf("Failed to read the JWK.\nError: %s", err)
	}
	if !bytes.Equal(jwk.Key().([]byte), otherSecret) {
		t.Fatalf("The key read from the HTTP client did not match the original key.")
	}

	otherOtherKey := myKeyID + "3"
	options.Metadata.KID = otherOtherKey
	otherOtherSecret := []byte("my-other-other-hmac-secret")
	jwk, err = NewJWKFromKey(otherOtherSecret, options)
	if err != nil {
		t.Fatalf("Failed to create a JWK from the given HMAC secret.\nError: %s", err)
	}
	err = serverStore.KeyWrite(ctx, jwk)
	if err != nil {
		t.Fatalf("Failed to write the given JWK to the store.\nError: %s", err)
	}
	rawJWKSMux.Lock()
	rawJWKS, err = serverStore.JSON(ctx)
	rawJWKSMux.Unlock()
	if err != nil {
		t.Fatalf("Failed to get the JSON.\nError: %s", err)
	}
	shortCtx, shortCancel := context.WithTimeout(ctx, 100*time.Millisecond)
	defer shortCancel()
	jwk, err = clientStore.KeyRead(shortCtx, otherOtherKey)
	if err == nil || !strings.HasSuffix(err.Error(), "rate: Wait(n=1) would exceed context deadline") {
		t.Fatalf("Expected to exceed context deadline, but got %s.", err)
	}
}

func TestClientCacheReplacement(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	kid := "my-key-id"
	secret := []byte("my-hmac-secret")
	serverStore := NewMemoryStorage()
	marshalOptions := JWKMarshalOptions{
		Private: true,
	}
	metadata := JWKMetadataOptions{
		KID: kid,
	}
	options := JWKOptions{
		Marshal:  marshalOptions,
		Metadata: metadata,
	}
	jwk, err := NewJWKFromKey(secret, options)
	if err != nil {
		t.Fatalf("Failed to create a JWK from the given HMAC secret.\nError: %s", err)
	}
	err = serverStore.KeyWrite(ctx, jwk)
	if err != nil {
		t.Fatalf("Failed to write the given JWK to the store.\nError: %s", err)
	}
	rawJWKS, err := serverStore.JSON(ctx)
	if err != nil {
		t.Fatalf("Failed to get the JSON.\nError: %s", err)
	}

	rawJWKSMux := sync.RWMutex{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rawJWKSMux.RLock()
		defer rawJWKSMux.RUnlock()
		_, _ = w.Write(rawJWKS)
	}))
	defer server.Close()

	refreshInterval := 50 * time.Millisecond
	httpOptions := HTTPClientStorageOptions{
		Ctx:             ctx,
		RefreshInterval: refreshInterval,
	}
	clientStore, err := NewStorageFromHTTP(server.URL, httpOptions)
	if err != nil {
		t.Fatalf("Failed to create a new HTTP client.\nError: %s", err)
	}

	jwk, err = clientStore.KeyRead(ctx, kid)
	if err != nil {
		t.Fatalf("Failed to read the JWK.\nError: %s", err)
	}

	if !bytes.Equal(jwk.Key().([]byte), secret) {
		t.Fatalf("The key read from the HTTP client did not match the original key.")
	}

	jwks, err := clientStore.KeyReadAll(ctx)
	if err != nil {
		t.Fatalf("Failed to read all the JWKs.\nError: %s", err)
	}
	if len(jwks) != 1 {
		t.Fatalf("Expected to read 1 JWK, but got %d.", len(jwks))
	}
	if !bytes.Equal(jwks[0].Key().([]byte), secret) {
		t.Fatalf("The key read from the HTTP client did not match the original key.")
	}

	otherKeyID := myKeyID + "2"
	options.Metadata.KID = otherKeyID
	otherSecret := []byte("my-other-hmac-secret")
	jwk, err = NewJWKFromKey(otherSecret, options)
	if err != nil {
		t.Fatalf("Failed to create a JWK from the given HMAC secret.\nError: %s", err)
	}
	err = serverStore.KeyWrite(ctx, jwk)
	if err != nil {
		t.Fatalf("Failed to write the given JWK to the store.\nError: %s", err)
	}
	ok, err := serverStore.KeyDelete(ctx, kid)
	if err != nil {
		t.Fatalf("Failed to delete the given JWK from the store.\nError: %s", err)
	}
	if !ok {
		t.Fatalf("Expected the key to be deleted.")
	}
	rawJWKSMux.Lock()
	rawJWKS, err = serverStore.JSON(ctx)
	rawJWKSMux.Unlock()
	if err != nil {
		t.Fatalf("Failed to get the JSON.\nError: %s", err)
	}
	time.Sleep(2 * refreshInterval)

	jwks, err = clientStore.KeyReadAll(ctx)
	if err != nil {
		t.Fatalf("Failed to read the JWK.\nError: %s", err)
	}
	if len(jwks) != 1 {
		t.Fatalf("Expected to read 1 JWK, but got %d.", len(jwks))
	}
	if jwks[0].marshal.KID != otherKeyID {
		t.Fatalf("The key read from the HTTP client did not match the original key.")
	}
	if !bytes.Equal(jwks[0].Key().([]byte), otherSecret) {
		t.Fatalf("The key read from the HTTP client did not match the original key.")
	}
}

func TestClientHTTPURLs(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	kid := "my-key-id"
	secret := []byte("my-hmac-secret")
	serverStore := NewMemoryStorage()
	marshalOptions := JWKMarshalOptions{
		Private: true,
	}
	metadata := JWKMetadataOptions{
		KID: kid,
	}
	options := JWKOptions{
		Marshal:  marshalOptions,
		Metadata: metadata,
	}
	jwk, err := NewJWKFromKey(secret, options)
	if err != nil {
		t.Fatalf("Failed to create a JWK from the given HMAC secret.\nError: %s", err)
	}
	err = serverStore.KeyWrite(ctx, jwk)
	if err != nil {
		t.Fatalf("Failed to write the given JWK to the store.\nError: %s", err)
	}
	rawJWKS, err := serverStore.JSON(ctx)
	if err != nil {
		t.Fatalf("Failed to get the JSON.\nError: %s", err)
	}

	rawJWKSMux := sync.RWMutex{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rawJWKSMux.RLock()
		defer rawJWKSMux.RUnlock()
		_, _ = w.Write(rawJWKS)
	}))
	defer server.Close()

	clientOptions := HTTPClientOptions{
		HTTPURLs: map[string]Storage{server.URL: nil},
	}
	store, err := NewHTTPClient(clientOptions)
	if err != nil {
		t.Fatalf("Failed to create a new HTTP client.\nError: %s", err)
	}

	jwks, err := store.KeyReadAll(ctx)
	if err != nil {
		t.Fatalf("Failed to read the JWK.\nError: %s", err)
	}
	if len(jwks) != 1 {
		t.Fatalf("Expected to read 1 JWK, but got %d.", len(jwks))
	}
	if !bytes.Equal(jwks[0].Key().([]byte), secret) {
		t.Fatalf("The key read from the HTTP client did not match the original key.")
	}
}

func TestClientError(t *testing.T) {
	_, err := NewHTTPClient(HTTPClientOptions{})
	if err == nil {
		t.Fatalf("Expected an error when creating a new HTTP client without any URLs.")
	}
}

func TestClientRefreshUnknownKIDNothingToRefresh(t *testing.T) {
	testCases := map[string]struct {
		httpURLs map[string]Storage
	}{
		"No HTTP URLs": {
			httpURLs: nil,
		},
		"Only non-HTTP storage": {
			httpURLs: map[string]Storage{"https://example.com": NewMemoryStorage()},
		},
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			given := NewMemoryStorage()
			err := given.KeyWrite(ctx, newStorageTestJWK(t, hmacKey1, kidWritten))
			if err != nil {
				t.Fatalf("Failed to write key to given store.\nError: %s", err)
			}
			client, err := NewHTTPClient(HTTPClientOptions{
				Given:             given,
				HTTPURLs:          tc.httpURLs,
				RateLimitWaitMax:  time.Minute,
				RefreshUnknownKID: rate.NewLimiter(rate.Every(time.Hour), 1),
			})
			if err != nil {
				t.Fatalf("Failed to create HTTP client.\nError: %s", err)
			}

			for i := 0; i < 2; i++ {
				_, err = client.KeyRead(ctx, kidMissing)
				if !errors.Is(err, ErrKeyNotFound) {
					t.Fatalf("Expected ErrKeyNotFound without waiting on the rate limiter, but got %v.", err)
				}
			}
		})
	}
}

func TestClientJSON(t *testing.T) {
	c := httpClient{
		given: NewMemoryStorage(),
	}
	testJSON(context.Background(), t, c)
}

func TestHTTPClientKeyReplaceAll(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	givenStore := NewMemoryStorage()
	givenKey := newStorageTestJWK(t, hmacKey1, kidWritten)
	err := givenStore.KeyWrite(ctx, givenKey)
	if err != nil {
		t.Fatalf("Failed to write key to given store.\nError: %s", err)
	}

	httpStore := NewMemoryStorage()
	httpKey := newStorageTestJWK(t, hmacKey2, kidWritten2)
	err = httpStore.KeyWrite(ctx, httpKey)
	if err != nil {
		t.Fatalf("Failed to write key to HTTP store.\nError: %s", err)
	}

	client := httpClient{
		given:    givenStore,
		httpURLs: map[string]Storage{"https://example.com": httpStore},
	}

	keys, err := client.KeyReadAll(ctx)
	if err != nil {
		t.Fatalf("Failed to read all keys before replace.\nError: %s", err)
	}
	if len(keys) != 2 {
		t.Fatalf("Expected 2 keys before replace, got %d.", len(keys))
	}

	newKey := newStorageTestJWK(t, []byte("new key"), "new-kid")
	err = client.KeyReplaceAll(ctx, []JWK{newKey})
	if err != nil {
		t.Fatalf("KeyReplaceAll failed.\nError: %s", err)
	}

	givenKeys, err := givenStore.KeyReadAll(ctx)
	if err != nil {
		t.Fatalf("Failed to read all keys from given store after replace.\nError: %s", err)
	}
	if len(givenKeys) != 1 {
		t.Fatalf("Expected 1 key in given store after replace, got %d.", len(givenKeys))
	}
	if givenKeys[0].Marshal().KID != "new-kid" {
		t.Fatalf("Unexpected key ID in given store after replace. Got %q, expected %q.", givenKeys[0].Marshal().KID, "new-kid")
	}

	httpKeys, err := httpStore.KeyReadAll(ctx)
	if err != nil {
		t.Fatalf("Failed to read all keys from HTTP store after replace.\nError: %s", err)
	}
	if len(httpKeys) != 0 {
		t.Fatalf("Expected 0 keys in HTTP store after replace, got %d.", len(httpKeys))
	}

	allKeys, err := client.KeyReadAll(ctx)
	if err != nil {
		t.Fatalf("Failed to read all keys after replace.\nError: %s", err)
	}
	if len(allKeys) != 1 {
		t.Fatalf("Expected 1 key after replace, got %d.", len(allKeys))
	}
	if allKeys[0].Marshal().KID != "new-kid" {
		t.Fatalf("Unexpected key ID after replace. Got %q, expected %q.", allKeys[0].Marshal().KID, "new-kid")
	}
	if !bytes.Equal(allKeys[0].Key().([]byte), []byte("new key")) {
		t.Fatalf("Unexpected key material after replace.")
	}
}

func TestRequireSupportedKeys(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	validKID := "valid-key-id"
	unsupportedKID := "unsupported-key-id"
	serverStore := NewMemoryStorage()

	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("Failed to generate Ed25519 key.\nError: %s", err)
	}

	jwk, err := NewJWKFromKey(pub, JWKOptions{Metadata: JWKMetadataOptions{KID: validKID, ALG: AlgEdDSA}})
	if err != nil {
		t.Fatalf("Failed to create JWK from Ed25519 key.\nError: %s", err)
	}
	err = serverStore.KeyWrite(ctx, jwk)
	if err != nil {
		t.Fatalf("Failed to write Ed25519 JWK to store.\nError: %s", err)
	}

	jwk.marshal.KID = unsupportedKID
	jwk.marshal.CRV = "Ed448" // Unsupported curve type.
	err = serverStore.KeyWrite(ctx, jwk)
	if err != nil {
		t.Fatalf("Failed to write unsupported JWK to store.\nError: %s", err)
	}

	rawJWKS, err := serverStore.JSON(ctx)
	if err != nil {
		t.Fatalf("Failed to get JWKS JSON.\nError: %s", err)
	}

	rawJWKSMux := sync.RWMutex{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rawJWKSMux.RLock()
		defer rawJWKSMux.RUnlock()
		_, _ = w.Write(rawJWKS)
	}))
	defer server.Close()

	clientStore, err := NewDefaultHTTPClient([]string{server.URL})
	if err != nil {
		t.Fatalf("Failed to create HTTP client.\nError %s", err)
	}

	jwks, err := clientStore.KeyReadAll(ctx)
	if err != nil {
		t.Fatalf("Failed to read all JWKs.\nError %s", err)
	}
	if len(jwks) != 1 {
		t.Fatalf("Expected 1 valid JWK, got.\nError %d", len(jwks))
	}
	if jwks[0].options.Metadata.KID != validKID {
		t.Fatalf("Expected only the valid key to be present")
	}

	options := HTTPClientStorageOptions{
		RequireSupportedKeys: true,
	}
	clientStore, err = NewStorageFromHTTP(server.URL, options)
	if !errors.Is(err, ErrUnsupportedKey) {
		t.Fatalf("Expected ErrUnsupportedKey, got %s", err)
	}
}

func TestClientConcurrentUnknownKIDThunderingHerd(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	kid := "key-1"
	secret := []byte("my-hmac-secret")
	serverStore := NewMemoryStorage()
	jwk, err := NewJWKFromKey(secret, JWKOptions{
		Marshal:  JWKMarshalOptions{Private: true},
		Metadata: JWKMetadataOptions{KID: kid},
	})
	if err != nil {
		t.Fatalf("Failed to create JWK: %s", err)
	}
	if err := serverStore.KeyWrite(ctx, jwk); err != nil {
		t.Fatalf("Failed to write JWK: %s", err)
	}
	rawJWKS, err := serverStore.JSON(ctx)
	if err != nil {
		t.Fatalf("Failed to get JSON: %s", err)
	}

	var requestCount atomic.Int32
	rawJWKSMux := sync.RWMutex{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestCount.Add(1)
		rawJWKSMux.RLock()
		defer rawJWKSMux.RUnlock()
		_, _ = w.Write(rawJWKS)
	}))
	defer server.Close()

	storage, err := NewStorageFromHTTP(server.URL, HTTPClientStorageOptions{
		Ctx:                       ctx,
		NoErrorReturnFirstHTTPReq: true,
		RefreshInterval:           0,
	})
	if err != nil {
		t.Fatalf("Failed to create storage: %s", err)
	}

	clientOptions := HTTPClientOptions{
		HTTPURLs:          map[string]Storage{server.URL: storage},
		PrioritizeHTTP:    true,
		RateLimitWaitMax:  10 * time.Second,
		RefreshUnknownKID: rate.NewLimiter(rate.Every(100*time.Millisecond), 1),
	}
	client, err := NewHTTPClient(clientOptions)
	if err != nil {
		t.Fatalf("Failed to create client: %s", err)
	}

	_, err = client.KeyRead(ctx, kid)
	if err != nil {
		t.Fatalf("Initial KeyRead failed: %s", err)
	}

	ok, err := client.KeyDelete(ctx, kid)
	if err != nil || !ok {
		t.Fatalf("Failed to delete key from cache")
	}

	requestCount.Store(0)

	const goroutines = 5
	var wg sync.WaitGroup
	wg.Add(goroutines)
	barrier := make(chan struct{})

	for i := 0; i < goroutines; i++ {
		go func() {
			defer wg.Done()
			<-barrier
			_, _ = client.KeyRead(ctx, kid)
		}()
	}
	close(barrier)
	wg.Wait()

	refreshes := requestCount.Load()
	if refreshes != 1 {
		t.Fatalf("Expected 1 refresh, got %d", refreshes)
	}
}

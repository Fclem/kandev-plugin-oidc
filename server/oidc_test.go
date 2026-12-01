package main

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kdlbs/kandev/pluginsdk"
	"github.com/stretchr/testify/require"
)

const fixtureCallback = "https://kandev.example.test/api/v1/auth/sso/callback/kandev-plugin-oidc/oidc"

type oidcFixture struct {
	issuer     string
	discovery  atomic.Int32
	exchanges  atomic.Int32
	server     *httptest.Server
	adapter    *oidcAdapter
	mu         sync.Mutex
	authorize  *url.URL
	claims     map[string]any
	userinfo   map[string]any
	signingKey *rsa.PrivateKey
	publicKey  *rsa.PublicKey
}

func newOIDCFixture(t *testing.T) *oidcFixture {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	f := &oidcFixture{signingKey: key, publicKey: &key.PublicKey}
	f.server = httptest.NewUnstartedServer(http.HandlerFunc(f.serve))
	f.issuer = "https://" + f.server.Listener.Addr().String()
	t.Cleanup(f.server.Close)
	f.claims = map[string]any{"iss": f.issuer, "sub": "account-1", "aud": "client", "iat": time.Now().Unix(),
		"exp": time.Now().Add(time.Hour).Unix(), "email": "person@example.test", "groups": []string{"operators"}}
	f.userinfo = map[string]any{"sub": "account-1", "email": "other@example.test", "email_verified": true, "name": "A Person"}
	f.server.StartTLS()
	f.adapter = newOIDCAdapter(f.server.Client())
	f.adapter.loadConfig = func(context.Context) (oidcConfig, error) {
		return oidcConfig{issuer: f.issuer, clientID: "client", clientSecret: "fixture-secret"}, nil
	}
	return f
}

func (f *oidcFixture) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	var response any
	switch r.URL.Path {
	case "/.well-known/openid-configuration":
		f.discovery.Add(1)
		response = map[string]any{
			"issuer": f.issuer, "authorization_endpoint": f.issuer + "/authorize", "token_endpoint": f.issuer + "/token",
			"jwks_uri": f.issuer + "/keys", "userinfo_endpoint": f.issuer + "/userinfo",
			"id_token_signing_alg_values_supported": []string{"RS256"},
		}
	case "/token":
		f.exchanges.Add(1)
		id, secret, ok := r.BasicAuth()
		if !ok || id != "client" || secret != "fixture-secret" || r.ParseForm() != nil ||
			r.Form.Get("code") != "fixture-code" || r.Form.Get("redirect_uri") != fixtureCallback {
			http.Error(w, "invalid exchange", http.StatusBadRequest)
			return
		}
		proof := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
		if f.authorize.Query().Get("code_challenge") != base64.RawURLEncoding.EncodeToString(proof[:]) {
			http.Error(w, "invalid PKCE proof", http.StatusBadRequest)
			return
		}
		response = map[string]string{"access_token": "fixture-access", "token_type": "Bearer", "id_token": f.idToken()}
	case "/keys":
		response = map[string]any{"keys": []any{map[string]string{"kid": "fixture", "kty": "RSA", "alg": "RS256",
			"n": base64.RawURLEncoding.EncodeToString(f.publicKey.N.Bytes()),
			"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(f.publicKey.E)).Bytes())}}}
	case "/userinfo":
		if r.Header.Get("Authorization") != "Bearer fixture-access" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		response = f.userinfo
	default:
		w.WriteHeader(http.StatusNotFound)
		return
	}
	_ = json.NewEncoder(w).Encode(response)
}

func (f *oidcFixture) idToken() string {
	claims, _ := json.Marshal(f.claims)
	encoded := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","kid":"fixture"}`)) + "." + base64.RawURLEncoding.EncodeToString(claims)
	digest := sha256.Sum256([]byte(encoded))
	signature, _ := rsa.SignPKCS1v15(rand.Reader, f.signingKey, crypto.SHA256, digest[:])
	return encoded + "." + base64.RawURLEncoding.EncodeToString(signature)
}

func (f *oidcFixture) call(t *testing.T, key, state string, change func(*pluginsdk.WebhookRequest)) *pluginsdk.WebhookResponse {
	t.Helper()
	req := &pluginsdk.WebhookRequest{WebhookKey: key, Method: http.MethodGet, Headers: map[string]string{
		"X-Kandev-Login-Binding": "binding-" + state, "X-Kandev-Login-State": state,
		"X-Kandev-Login-Version": "2", "X-Kandev-Login-Redirect-Uri": fixtureCallback,
		"X-Kandev-Login-Issuer": f.issuer, "X-Kandev-Login-Authorization-Endpoint": f.issuer + "/authorize",
	}}
	if key == "callback" {
		req.Query = url.Values{"state": {state}, "code": {"fixture-code"}}.Encode()
	}
	if change != nil {
		change(req)
	}
	response, err := f.adapter.HandleWebhook(t.Context(), req)
	require.NoError(t, err)
	return response
}

func (f *oidcFixture) start(t *testing.T, state string) {
	t.Helper()
	started := f.call(t, "login", state, nil)
	require.EqualValues(t, http.StatusFound, started.Status)
	location, err := url.Parse(started.Headers["Location"])
	require.NoError(t, err)
	require.Equal(t, f.issuer+"/authorize", location.Scheme+"://"+location.Host+location.Path)
	query := location.Query()
	require.Equal(t, fixtureCallback, query.Get("redirect_uri"))
	require.Equal(t, "S256", query.Get("code_challenge_method"))
	require.Equal(t, state, query.Get("state"))
	require.NotEmpty(t, query.Get("nonce"))
	f.mu.Lock()
	defer f.mu.Unlock()
	f.authorize = location
	f.claims["nonce"] = query.Get("nonce")
}

func TestOIDCAcceptsOneBoundExchangeAndNeverMixesEmailVerification(t *testing.T) {
	f := newOIDCFixture(t)
	f.start(t, "first")
	ok := f.call(t, "callback", "first", nil)
	require.EqualValues(t, http.StatusOK, ok.Status)
	var assertion oidcAssertion
	require.NoError(t, json.Unmarshal([]byte(ok.Headers["X-Kandev-Auth-Login"]), &assertion))
	require.Equal(t, oidcAssertion{
		Version: 2, AuthProvider: "oidc", Subject: "account-1", Issuer: f.issuer, Binding: "binding-first",
		Email: "person@example.test", EmailVerified: false, DisplayName: "A Person", Groups: []string{"operators"},
	}, assertion)
	require.Empty(t, f.call(t, "callback", "first", nil).Headers["X-Kandev-Auth-Login"])
	require.EqualValues(t, 1, f.exchanges.Load())
}

func TestOIDCRejectsInvalidTokensAndUserinfo(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*testing.T, *oidcFixture)
	}{
		{"BadSignature", func(t *testing.T, f *oidcFixture) {
			key, err := rsa.GenerateKey(rand.Reader, 2048)
			require.NoError(t, err)
			f.signingKey = key
		}},
		{"WrongAudience", func(_ *testing.T, f *oidcFixture) { f.claims["aud"] = "other" }},
		{"ExpiredToken", func(_ *testing.T, f *oidcFixture) { f.claims["exp"] = time.Now().Add(-time.Hour).Unix() }},
		{"NonceReplay", func(_ *testing.T, f *oidcFixture) { f.claims["nonce"] = "previous-nonce" }},
		{"WrongUserinfoSubject", func(_ *testing.T, f *oidcFixture) { f.userinfo["sub"] = "different-account" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newOIDCFixture(t)
			f.start(t, "state")
			f.mu.Lock()
			tc.mutate(t, f)
			f.mu.Unlock()
			require.Empty(t, f.call(t, "callback", "state", nil).Headers["X-Kandev-Auth-Login"])
			require.EqualValues(t, 1, f.exchanges.Load())
		})
	}
}

func TestOIDCRequiresExactHostMetadataBeforeDiscoveryOrExchange(t *testing.T) {
	for _, header := range []string{"X-Kandev-Login-Issuer", "X-Kandev-Login-Authorization-Endpoint", "X-Kandev-Login-Version", "X-Kandev-Login-Binding"} {
		t.Run(header, func(t *testing.T) {
			f := newOIDCFixture(t)
			f.start(t, "state")
			for _, phase := range []string{"login", "callback"} {
				result := f.call(t, phase, "state", func(r *pluginsdk.WebhookRequest) {
					if pin := r.Headers[header]; pin == "2" || header == "X-Kandev-Login-Binding" {
						delete(r.Headers, header)
					} else {
						r.Headers[header] = pin + "/other"
					}
				})
				require.Empty(t, result.Headers["Location"])
				require.Empty(t, result.Headers["X-Kandev-Auth-Login"])
			}
			require.EqualValues(t, 1, f.discovery.Load(), "changed host pins must not bypass cached discovery")
			require.Zero(t, f.exchanges.Load())
		})
	}
	f := newOIDCFixture(t)
	f.start(t, "state")
	result := f.call(t, "callback", "state", func(r *pluginsdk.WebhookRequest) {
		r.Headers["X-Kandev-Login-Binding"] = "binding-other-state"
	})
	require.Empty(t, result.Headers["X-Kandev-Auth-Login"])
	require.Zero(t, f.exchanges.Load())
}

func TestOIDCFullStateStorePreservesPendingState(t *testing.T) {
	f := newOIDCFixture(t)
	f.adapter.attempts.limit = 1
	f.start(t, "first")
	for i := range 2 {
		failed := f.call(t, "login", "additional-"+strconv.Itoa(i), nil)
		require.Empty(t, failed.Headers["Location"])
	}
	require.NotEmpty(t, f.call(t, "callback", "first", nil).Headers["X-Kandev-Auth-Login"])
	require.EqualValues(t, 1, f.exchanges.Load())
}

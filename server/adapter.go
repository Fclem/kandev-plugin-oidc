package main

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/kdlbs/kandev/pluginsdk"
	"golang.org/x/oauth2"
)

const (
	attemptLifetime = 5 * time.Minute
	discoveryTTL    = time.Minute
	maxAttempts     = 1024
	callbackPath    = "/api/v1/auth/sso/callback/kandev-plugin-oidc/oidc"
	ssoVersion      = "X-Kandev-Login-Version"
	ssoBinding      = "X-Kandev-Login-Binding"
	ssoState        = "X-Kandev-Login-State"
	ssoRedirect     = "X-Kandev-Login-Redirect-Uri"
	ssoIssuer       = "X-Kandev-Login-Issuer"
	ssoEndpoint     = "X-Kandev-Login-Authorization-Endpoint"
)

var errUnavailable = errors.New("OIDC configuration or discovery unavailable")

type oidcAdapter struct {
	pluginsdk.UnimplementedPlugin
	loadConfig func(context.Context) (oidcConfig, error)
	client     *http.Client
	attempts   attemptStore
	cacheMu    sync.Mutex
	cached     discovery
}

type oidcConfig struct{ issuer, clientID, clientSecret string }

type hostMetadata struct{ binding, state, redirect, issuer, endpoint string }

func newOIDCAdapter(client *http.Client) *oidcAdapter {
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}}
	}
	p := &oidcAdapter{client: client, attempts: attemptStore{limit: maxAttempts, entries: make(map[string]loginAttempt)}}
	p.loadConfig = p.hostConfig
	return p
}

func (p *oidcAdapter) hostConfig(ctx context.Context) (oidcConfig, error) {
	host := p.Host()
	if host == nil {
		return oidcConfig{}, errUnavailable
	}
	values, err := host.GetConfig(ctx)
	if err != nil {
		return oidcConfig{}, errUnavailable
	}
	issuer, _ := values["issuer"].(string)
	id, _ := values["client_id"].(string)
	secret, _ := values["client_secret"].(string)
	return oidcConfig{issuer: issuer, clientID: id, clientSecret: secret}, nil
}

func (p *oidcAdapter) HandleWebhook(ctx context.Context, req *pluginsdk.WebhookRequest) (*pluginsdk.WebhookResponse, error) {
	meta, ok := readHostMetadata(req)
	if !ok {
		return rejected(http.StatusBadRequest, "expired"), nil
	}
	ctx = oidc.ClientContext(ctx, p.client)
	switch req.WebhookKey {
	case "login":
		return p.initiate(ctx, meta), nil
	case "callback":
		return p.callback(ctx, meta, req.Query), nil
	default:
		return rejected(http.StatusNotFound, "expired"), nil
	}
}

func (p *oidcAdapter) initiate(ctx context.Context, meta hostMetadata) *pluginsdk.WebhookResponse {
	_, config, err := p.protocolConfig(ctx, meta)
	if err != nil {
		return rejected(http.StatusServiceUnavailable, "unavailable")
	}
	entry := loginAttempt{meta: meta, clientID: config.ClientID, verifier: oauth2.GenerateVerifier(), nonce: oauth2.GenerateVerifier()}
	if !p.attempts.add(entry, time.Now()) {
		return rejected(http.StatusServiceUnavailable, "unavailable")
	}
	location := config.AuthCodeURL(meta.state, oauth2.S256ChallengeOption(entry.verifier), oidc.Nonce(entry.nonce))
	return &pluginsdk.WebhookResponse{Status: http.StatusFound, Headers: map[string]string{"Location": location}}
}

func (p *oidcAdapter) callback(ctx context.Context, meta hostMetadata, rawQuery string) *pluginsdk.WebhookResponse {
	query, err := url.ParseQuery(rawQuery)
	if err != nil || len(query["state"]) != 1 || query.Get("state") != meta.state {
		return rejected(http.StatusBadRequest, "expired")
	}
	entry, ok := p.attempts.take(meta, time.Now())
	if !ok || len(query["code"]) != 1 || query.Get("code") == "" || query.Has("error") {
		return rejected(http.StatusBadRequest, "expired")
	}
	provider, config, err := p.protocolConfig(ctx, meta)
	if err != nil || config.ClientID != entry.clientID {
		return rejected(http.StatusServiceUnavailable, "unavailable")
	}
	profile, err := redeem(ctx, provider, config, query.Get("code"), entry)
	if err != nil {
		return rejected(http.StatusBadRequest, "expired")
	}
	encoded, err := json.Marshal(profile)
	if err != nil {
		return rejected(http.StatusServiceUnavailable, "unavailable")
	}
	return &pluginsdk.WebhookResponse{Status: http.StatusOK, Headers: map[string]string{"X-Kandev-Auth-Login": string(encoded)}}
}

func readHostMetadata(req *pluginsdk.WebhookRequest) (hostMetadata, bool) {
	if req == nil || req.Method != http.MethodGet {
		return hostMetadata{}, false
	}
	var meta hostMetadata
	var version string
	for name, value := range req.Headers {
		var field *string
		switch {
		case strings.EqualFold(name, ssoVersion):
			field = &version
		case strings.EqualFold(name, ssoBinding):
			field = &meta.binding
		case strings.EqualFold(name, ssoState):
			field = &meta.state
		case strings.EqualFold(name, ssoRedirect):
			field = &meta.redirect
		case strings.EqualFold(name, ssoIssuer):
			field = &meta.issuer
		case strings.EqualFold(name, ssoEndpoint):
			field = &meta.endpoint
		default:
			continue
		}
		if *field != "" || value == "" || len(value) > 4096 {
			return hostMetadata{}, false
		}
		*field = value
	}
	if version != "2" || meta.binding == "" || meta.state == "" || meta.binding == meta.state {
		return hostMetadata{}, false
	}
	redirect := httpsURL(meta.redirect)
	issuer := httpsURL(meta.issuer)
	return meta, redirect != nil && redirect.EscapedPath() == callbackPath && !redirect.ForceQuery && redirect.RawQuery == "" &&
		issuer != nil && !issuer.ForceQuery && issuer.RawQuery == "" && httpsURL(meta.endpoint) != nil
}

func httpsURL(raw string) *url.URL {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.Opaque != "" || u.User != nil || strings.Contains(raw, "#") {
		return nil
	}
	return u
}

func rejected(status int32, code string) *pluginsdk.WebhookResponse {
	return &pluginsdk.WebhookResponse{Status: status, Headers: map[string]string{"X-Kandev-Login-Result": code}}
}

type loginAttempt struct {
	meta                      hostMetadata
	clientID, nonce, verifier string
	until                     time.Time
}

type attemptStore struct {
	mu      sync.Mutex
	limit   int
	entries map[string]loginAttempt
}

func (s *attemptStore) add(attempt loginAttempt, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.entries) >= s.limit {
		for state, pending := range s.entries {
			if !pending.until.After(now) {
				delete(s.entries, state)
			}
		}
	}
	if len(s.entries) >= s.limit || s.entries[attempt.meta.state].until.After(now) {
		return false
	}
	attempt.until = now.Add(attemptLifetime)
	s.entries[attempt.meta.state] = attempt
	return true
}

func (s *attemptStore) take(meta hostMetadata, now time.Time) (loginAttempt, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	attempt, ok := s.entries[meta.state]
	if !ok || !attempt.until.After(now) || !matchesHostMeta(meta, attempt.meta) {
		return loginAttempt{}, false
	}
	delete(s.entries, meta.state)
	return attempt, true
}

func matchesHostMeta(a, b hostMetadata) bool {
	return subtle.ConstantTimeCompare([]byte(a.binding), []byte(b.binding)) == 1 &&
		a.redirect == b.redirect && a.issuer == b.issuer && a.endpoint == b.endpoint
}

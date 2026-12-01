package main

import (
	"context"
	"crypto/subtle"
	"errors"
	"slices"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

type discovery struct {
	provider *oidc.Provider
	issuer   string
	endpoint oauth2.Endpoint
	until    time.Time
}

func (p *oidcAdapter) protocolConfig(ctx context.Context, meta hostMetadata) (*oidc.Provider, oauth2.Config, error) {
	cfg, err := p.loadConfig(ctx)
	if err != nil || cfg.issuer != meta.issuer || cfg.clientID == "" || cfg.clientSecret == "" {
		return nil, oauth2.Config{}, errUnavailable
	}
	approved, err := p.discover(ctx, meta)
	if err != nil {
		return nil, oauth2.Config{}, err
	}
	return approved.provider, oauth2.Config{
		ClientID: cfg.clientID, ClientSecret: cfg.clientSecret, RedirectURL: meta.redirect,
		Endpoint: approved.endpoint, Scopes: []string{oidc.ScopeOpenID, "profile", "email"},
	}, nil
}

func (p *oidcAdapter) discover(ctx context.Context, meta hostMetadata) (discovery, error) {
	now := time.Now()
	p.cacheMu.Lock()
	cached := p.cached
	p.cacheMu.Unlock()
	if cached.issuer == meta.issuer && cached.until.After(now) {
		if cached.endpoint.AuthURL != meta.endpoint {
			return discovery{}, errUnavailable
		}
		return cached, nil
	}
	provider, err := oidc.NewProvider(ctx, meta.issuer)
	if err != nil {
		return discovery{}, errUnavailable
	}
	endpoint, err := validateDiscovery(provider, meta)
	if err != nil {
		return discovery{}, err
	}
	approved := discovery{provider: provider, issuer: meta.issuer, endpoint: endpoint, until: now.Add(discoveryTTL)}
	p.cacheMu.Lock()
	p.cached = approved
	p.cacheMu.Unlock()
	return approved, nil
}

func validateDiscovery(provider *oidc.Provider, meta hostMetadata) (oauth2.Endpoint, error) {
	var claims struct {
		Issuer      string   `json:"issuer"`
		JWKSURL     string   `json:"jwks_uri"`
		AuthMethods []string `json:"token_endpoint_auth_methods_supported"`
	}
	endpoint := provider.Endpoint()
	userinfo := provider.UserInfoEndpoint()
	if err := provider.Claims(&claims); err != nil || claims.Issuer != meta.issuer || endpoint.AuthURL != meta.endpoint ||
		httpsURL(endpoint.TokenURL) == nil || httpsURL(claims.JWKSURL) == nil || (userinfo != "" && httpsURL(userinfo) == nil) {
		return oauth2.Endpoint{}, errUnavailable
	}
	switch {
	case len(claims.AuthMethods) == 0 || slices.Contains(claims.AuthMethods, "client_secret_basic"):
		endpoint.AuthStyle = oauth2.AuthStyleInHeader
	case slices.Contains(claims.AuthMethods, "client_secret_post"):
		endpoint.AuthStyle = oauth2.AuthStyleInParams
	default:
		return oauth2.Endpoint{}, errUnavailable
	}
	return endpoint, nil
}

type oidcAssertion struct {
	Version       int      `json:"version"`
	AuthProvider  string   `json:"auth_provider"`
	Issuer        string   `json:"issuer"`
	Subject       string   `json:"subject"`
	Binding       string   `json:"binding"`
	Email         string   `json:"email"`
	EmailVerified bool     `json:"email_verified"`
	DisplayName   string   `json:"display_name"`
	Groups        []string `json:"groups,omitempty"`
}

type identityClaims struct {
	Email           string   `json:"email"`
	EmailVerified   bool     `json:"email_verified"`
	DisplayName     string   `json:"name"`
	Groups          []string `json:"groups"`
	AuthorizedParty string   `json:"azp"`
}

var errToken = errors.New("OIDC token validation failed")

func redeem(ctx context.Context, provider *oidc.Provider, config oauth2.Config, code string, entry loginAttempt) (oidcAssertion, error) {
	tokens, err := config.Exchange(ctx, code, oauth2.VerifierOption(entry.verifier))
	if err != nil {
		return oidcAssertion{}, errToken
	}
	raw, ok := tokens.Extra("id_token").(string)
	if !ok || raw == "" {
		return oidcAssertion{}, errToken
	}
	id, err := provider.Verifier(&oidc.Config{ClientID: config.ClientID}).Verify(ctx, raw)
	if err != nil || id.Issuer != entry.meta.issuer || id.Subject == "" ||
		subtle.ConstantTimeCompare([]byte(id.Nonce), []byte(entry.nonce)) != 1 {
		return oidcAssertion{}, errToken
	}
	if id.AccessTokenHash != "" && id.VerifyAccessToken(tokens.AccessToken) != nil {
		return oidcAssertion{}, errToken
	}
	var identity identityClaims
	if err := id.Claims(&identity); err != nil || !validAuthorizedParty(identity.AuthorizedParty, config.ClientID, id.Audience) {
		return oidcAssertion{}, errToken
	}
	if err := supplementUserInfo(ctx, provider, tokens, id.Subject, &identity); err != nil {
		return oidcAssertion{}, err
	}
	return oidcAssertion{Version: 2, AuthProvider: "oidc", Issuer: id.Issuer, Subject: id.Subject, Binding: entry.meta.binding,
		Email: identity.Email, EmailVerified: identity.Email != "" && identity.EmailVerified, DisplayName: identity.DisplayName, Groups: identity.Groups}, nil
}

func validAuthorizedParty(party, clientID string, audience []string) bool {
	if party == "" {
		return len(audience) == 1
	}
	return party == clientID
}

func supplementUserInfo(ctx context.Context, provider *oidc.Provider, tokens *oauth2.Token, subject string, profile *identityClaims) error {
	if provider.UserInfoEndpoint() == "" {
		return nil
	}
	userinfo, err := provider.UserInfo(ctx, oauth2.StaticTokenSource(tokens))
	if err != nil || userinfo.Subject != subject {
		return errToken
	}
	var candidate identityClaims
	if err := userinfo.Claims(&candidate); err != nil {
		return errToken
	}
	// Never combine an address and verification flag from different sources.
	if profile.Email == "" {
		profile.Email, profile.EmailVerified = candidate.Email, candidate.EmailVerified
	}
	if profile.DisplayName == "" {
		profile.DisplayName = candidate.DisplayName
	}
	if profile.Groups == nil {
		profile.Groups = candidate.Groups
	}
	return nil
}

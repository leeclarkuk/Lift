package server

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

// OIDCOptions configure sign-in with an OpenID Connect provider.
type OIDCOptions struct {
	Issuer       string
	ClientID     string
	ClientSecret string
	// RedirectURL is this server's /auth/callback, as the provider calls it.
	RedirectURL string
	// AllowedEmails are email addresses or glob patterns such as
	// "*@example.com"; AllowedGroups are values of the groups claim. A user
	// matching either is let in. At least one must be set.
	AllowedEmails []string
	AllowedGroups []string
	// GroupsClaim names the ID token claim holding groups (default
	// "groups").
	GroupsClaim string
	// Scopes are requested in addition to "openid email profile".
	Scopes []string
}

type oidcAuth struct {
	opts     OIDCOptions
	verifier *oidc.IDTokenVerifier
	oauth    oauth2.Config
	sessions *Sessions
}

// NewOIDCAuth discovers the provider and returns an authenticator that
// signs users in through it. API clients may also send an ID token as a
// bearer token.
func NewOIDCAuth(ctx context.Context, o OIDCOptions, sessions *Sessions) (Authenticator, error) {
	if o.Issuer == "" || o.ClientID == "" || o.RedirectURL == "" {
		return nil, errors.New("OIDC needs an issuer, a client ID and a redirect URL")
	}
	if len(o.AllowedEmails) == 0 && len(o.AllowedGroups) == 0 {
		return nil, errors.New("OIDC needs at least one allowed email pattern or group, " +
			"or anyone the provider knows could sign in")
	}
	for _, p := range o.AllowedEmails {
		if _, err := path.Match(p, ""); err != nil {
			return nil, fmt.Errorf("allowed email %q: %w", p, err)
		}
	}
	if o.GroupsClaim == "" {
		o.GroupsClaim = "groups"
	}
	provider, err := oidc.NewProvider(ctx, o.Issuer)
	if err != nil {
		return nil, fmt.Errorf("OIDC discovery: %w", err)
	}
	// A changed allow list ends the sessions it admitted.
	emails, groups := slices.Sorted(slices.Values(o.AllowedEmails)), slices.Sorted(slices.Values(o.AllowedGroups))
	sessions.bindTo("oidc", o.Issuer, o.ClientID, o.GroupsClaim,
		strings.Join(emails, "\n"), strings.Join(groups, "\n"))
	return &oidcAuth{
		opts:     o,
		verifier: provider.Verifier(&oidc.Config{ClientID: o.ClientID}),
		oauth: oauth2.Config{
			ClientID: o.ClientID, ClientSecret: o.ClientSecret, RedirectURL: o.RedirectURL,
			Endpoint: provider.Endpoint(),
			Scopes:   append([]string{oidc.ScopeOpenID, "email", "profile"}, o.Scopes...),
		},
		sessions: sessions,
	}, nil
}

func (a *oidcAuth) Info() AuthInfo { return AuthInfo{Mode: "oidc", LoginURL: "/auth/login"} }

func (a *oidcAuth) Authenticate(r *http.Request) (*Principal, error) {
	if t := bearer(r); t != "" {
		tok, err := a.verifier.Verify(r.Context(), t)
		if err != nil {
			return nil, err
		}
		return a.admit(tok, "")
	}
	return a.sessions.Read(r), nil
}

// admit checks the token's nonce (when one is expected) and the allow
// lists.
func (a *oidcAuth) admit(tok *oidc.IDToken, nonce string) (*Principal, error) {
	if nonce != "" && tok.Nonce != nonce {
		return nil, errors.New("ID token nonce does not match")
	}
	var claims map[string]any
	if err := tok.Claims(&claims); err != nil {
		return nil, err
	}
	email, _ := claims["email"].(string)
	verified, _ := claims["email_verified"].(bool)
	name := email
	if name == "" {
		name = tok.Subject
	}
	// Only a verified email counts: providers that let users set their own
	// address unchecked would otherwise let anyone claim an allowed one.
	// Without email_verified, allow users by group instead.
	if email != "" && verified {
		for _, p := range a.opts.AllowedEmails {
			if ok, _ := path.Match(strings.ToLower(p), strings.ToLower(email)); ok {
				return &Principal{Name: name, Method: "oidc"}, nil
			}
		}
	}
	for _, g := range claimStrings(claims[a.opts.GroupsClaim]) {
		if slices.Contains(a.opts.AllowedGroups, g) {
			return &Principal{Name: name, Method: "oidc"}, nil
		}
	}
	msg := name + " is not in the dashboard's allowed emails or groups"
	if email != "" && !verified {
		msg += " (the provider did not say the email is verified)"
	}
	return nil, &notAllowedError{msg}
}

func claimStrings(v any) []string {
	switch v := v.(type) {
	case string:
		return []string{v}
	case []any:
		var out []string
		for _, e := range v {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

// oidcFlow is kept in a signed cookie between /auth/login and the callback.
type oidcFlow struct {
	State    string `json:"s"`
	Nonce    string `json:"n"`
	Verifier string `json:"v"`
	Expires  int64  `json:"e"`
	Purpose  string `json:"p"`
}

const flowCookie = "lift_oidc"

func randomString() string {
	b := make([]byte, 24)
	_, _ = rand.Read(b) // never fails (crypto/rand panics instead)
	return base64.RawURLEncoding.EncodeToString(b)
}

func (a *oidcAuth) addRoutes(mux *http.ServeMux) {
	addLogout(mux, a.sessions)
	mux.HandleFunc("GET /auth/login", func(w http.ResponseWriter, r *http.Request) {
		f := oidcFlow{State: randomString(), Nonce: randomString(), Verifier: oauth2.GenerateVerifier(),
			Expires: time.Now().Add(10 * time.Minute).Unix(), Purpose: "oidc"}
		v, err := a.sessions.sign(f)
		if err != nil {
			http.Error(w, "could not start sign-in", http.StatusInternalServerError)
			return
		}
		// Lax: the provider's redirect back is a cross-site navigation.
		http.SetCookie(w, &http.Cookie{Name: a.sessions.cookieName(flowCookie), Value: v, Path: "/", MaxAge: 600,
			HttpOnly: true, Secure: a.sessions.secure, SameSite: http.SameSiteLaxMode})
		http.Redirect(w, r, a.oauth.AuthCodeURL(f.State, oidc.Nonce(f.Nonce), oauth2.S256ChallengeOption(f.Verifier)),
			http.StatusFound)
	})
	mux.HandleFunc("GET /auth/callback", func(w http.ResponseWriter, r *http.Request) {
		fail := func(status int, msg string) {
			http.Error(w, "Sign-in failed: "+msg, status)
		}
		c, err := r.Cookie(a.sessions.cookieName(flowCookie))
		var f oidcFlow
		if err != nil || !a.sessions.verify(c.Value, &f) || f.Purpose != "oidc" || time.Now().Unix() >= f.Expires {
			fail(http.StatusBadRequest, "the sign-in expired or was started elsewhere; try again")
			return
		}
		http.SetCookie(w, &http.Cookie{Name: a.sessions.cookieName(flowCookie), Value: "", Path: "/", MaxAge: -1,
			HttpOnly: true, Secure: a.sessions.secure, SameSite: http.SameSiteLaxMode})
		q := r.URL.Query()
		if e := q.Get("error"); e != "" {
			fail(http.StatusUnauthorized, "the provider said "+e)
			return
		}
		if q.Get("state") != f.State {
			fail(http.StatusBadRequest, "state mismatch; try again")
			return
		}
		tok, err := a.oauth.Exchange(r.Context(), q.Get("code"), oauth2.VerifierOption(f.Verifier))
		if err != nil {
			fail(http.StatusBadGateway, "could not redeem the code")
			return
		}
		raw, _ := tok.Extra("id_token").(string)
		idt, err := a.verifier.Verify(r.Context(), raw)
		if err != nil {
			fail(http.StatusUnauthorized, "the ID token is not valid")
			return
		}
		p, err := a.admit(idt, f.Nonce)
		if p == nil {
			msg := "you are not allowed to use this dashboard"
			if errors.Is(err, errNotAllowed) {
				msg = err.Error()
			}
			fail(http.StatusForbidden, msg)
			return
		}
		if err := a.sessions.Issue(w, p); err != nil {
			fail(http.StatusInternalServerError, "could not start a session")
			return
		}
		http.Redirect(w, r, "/", http.StatusFound)
	})
}

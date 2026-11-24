package server

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	authnv1 "k8s.io/api/authentication/v1"
	authzv1 "k8s.io/api/authorization/v1"
	"k8s.io/apimachinery/pkg/runtime"
	authnfake "k8s.io/client-go/kubernetes/typed/authentication/v1/fake"
	authzfake "k8s.io/client-go/kubernetes/typed/authorization/v1/fake"
	k8stesting "k8s.io/client-go/testing"
)

func newJar(t *testing.T) http.CookieJar {
	j, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	return j
}

func testSessions(t *testing.T) *Sessions {
	s, err := NewSessions(nil, time.Hour, false)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

const goodToken = "0123456789abcdef-secret"

func TestTokenAuth(t *testing.T) {
	if _, err := NewTokenAuth("short", testSessions(t)); err == nil {
		t.Error("short tokens should be refused")
	}
	auth, err := NewTokenAuth(goodToken, testSessions(t))
	if err != nil {
		t.Fatal(err)
	}
	_, ts := newTestServer(t, Options{Listen: "0.0.0.0:0", Auth: auth})
	c := newClient(t, ts)

	code, body, _ := c.do(http.MethodGet, "/api/v1/overview", "")
	if code != 401 || !strings.Contains(string(body), `"tokenLogin":true`) {
		t.Fatalf("no credentials: %d %s", code, body)
	}
	c.hdr.Set("Authorization", "Bearer wrong-token-of-length")
	if code, _, _ := c.do(http.MethodGet, "/api/v1/overview", ""); code != 401 {
		t.Errorf("wrong bearer: %d", code)
	}
	c.hdr.Set("Authorization", "Bearer "+goodToken)
	if code, _, _ := c.do(http.MethodGet, "/api/v1/overview", ""); code != 200 {
		t.Errorf("right bearer: %d", code)
	}
	c.hdr.Del("Authorization")

	// Sign in from the page: needs the CSRF header, then sets a cookie.
	if code, _, _ := c.do(http.MethodPost, "/auth/token", `{"token":"`+goodToken+`"}`); code != 403 {
		t.Errorf("sign-in without the CSRF header: %d", code)
	}
	c.hdr.Set(csrfHeader, "1")
	if code, _, _ := c.do(http.MethodPost, "/auth/token", `{"token":"nope-nope-nope-nope"}`); code != 401 {
		t.Errorf("sign-in with a wrong token: %d", code)
	}
	if code, _, _ := c.do(http.MethodPost, "/auth/token", `not json`); code != 400 {
		t.Errorf("sign-in with a bad body: %d", code)
	}
	code, body, resp := c.do(http.MethodPost, "/auth/token", `{"token":"`+goodToken+`"}`)
	if code != 200 {
		t.Fatalf("sign-in: %d %s", code, body)
	}
	var sc *http.Cookie
	for _, ck := range resp.Cookies() {
		if ck.Name == sessionCookie {
			sc = ck
		}
	}
	if sc == nil || !sc.HttpOnly || sc.SameSite != http.SameSiteStrictMode {
		t.Fatalf("session cookie = %+v", sc)
	}
	var me struct {
		User Principal `json:"user"`
	}
	if c.getJSON("/api/v1/me", &me) != 200 || me.User.Method != "token" {
		t.Errorf("me = %+v", me)
	}

	// A tampered cookie is refused.
	tampered := newClient(t, ts)
	u, _ := url.Parse(ts.URL)
	tampered.http.Jar.SetCookies(u, []*http.Cookie{{Name: sessionCookie, Value: sc.Value[:len(sc.Value)-2] + "xx"}})
	if code := tampered.getJSON("/api/v1/overview", nil); code != 401 {
		t.Errorf("tampered cookie: %d", code)
	}

	// After the token is changed, with the same session key, sessions
	// started with the old one end.
	key := []byte(strings.Repeat("k", 32))
	oldSessions, _ := NewSessions(key, time.Hour, false)
	oldAuth, _ := NewTokenAuth(goodToken, oldSessions)
	rec := httptest.NewRecorder()
	if err := oldAuth.(*tokenAuth).sessions.Issue(rec, &Principal{Name: "token user", Method: "token"}); err != nil {
		t.Fatal(err)
	}
	newSessions, _ := NewSessions(key, time.Hour, false)
	newAuth, _ := NewTokenAuth(goodToken+"-rotated", newSessions)
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(rec.Result().Cookies()[0])
	if p, _ := oldAuth.Authenticate(req); p == nil {
		t.Error("the session should work under the token that started it")
	}
	if p, _ := newAuth.Authenticate(req); p != nil {
		t.Error("a session started with the old token outlived its rotation")
	}

	if code, _, _ := c.do(http.MethodPost, "/auth/logout", ""); code != 204 {
		t.Errorf("logout: %d", code)
	}
	if code := c.getJSON("/api/v1/overview", nil); code != 401 {
		t.Errorf("after logout: %d", code)
	}
}

func TestSessions(t *testing.T) {
	if _, err := NewSessions([]byte("short"), time.Hour, false); err == nil {
		t.Error("short keys should be refused")
	}
	s, err := NewSessions([]byte(strings.Repeat("k", 32)), time.Hour, true)
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	if err := s.Issue(rec, &Principal{Name: "alice", Method: "oidc"}); err != nil {
		t.Fatal(err)
	}
	ck := rec.Result().Cookies()[0]
	if ck.Name != "__Host-"+sessionCookie || !ck.Secure {
		t.Errorf("secure sessions use a __Host- cookie: %+v", ck)
	}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(ck)
	if p := s.Read(req); p == nil || p.Name != "alice" {
		t.Errorf("read = %+v", p)
	}
	// Another key cannot read it, and an OIDC flow value is not a session.
	other, _ := NewSessions([]byte(strings.Repeat("o", 32)), time.Hour, true)
	if other.Read(req) != nil {
		t.Error("a session signed with another key was accepted")
	}
	flow, _ := s.sign(oidcFlow{State: "x", Expires: time.Now().Add(time.Hour).Unix(), Purpose: "oidc"})
	req = httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(&http.Cookie{Name: ck.Name, Value: flow})
	if s.Read(req) != nil {
		t.Error("a signed OIDC flow was accepted as a session")
	}
	expired, _ := s.sign(sessionData{Name: "alice", Expires: time.Now().Add(-time.Minute).Unix(), Purpose: "session"})
	req = httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(&http.Cookie{Name: ck.Name, Value: expired})
	if s.Read(req) != nil {
		t.Error("an expired session was accepted")
	}
}

func TestKubeAuth(t *testing.T) {
	reviews, accessChecks := 0, 0
	aliceAllowed, apiDown := true, false
	clock := time.Now()
	authn := &authnfake.FakeAuthenticationV1{Fake: &k8stesting.Fake{}}
	authn.AddReactor("create", "tokenreviews", func(a k8stesting.Action) (bool, runtime.Object, error) {
		reviews++
		tr := a.(k8stesting.CreateAction).GetObject().(*authnv1.TokenReview)
		switch tr.Spec.Token {
		case "alice-token":
			tr.Status = authnv1.TokenReviewStatus{Authenticated: true, User: authnv1.UserInfo{Username: "alice", Groups: []string{"admins"}}}
		case "bob-token":
			tr.Status = authnv1.TokenReviewStatus{Authenticated: true, User: authnv1.UserInfo{Username: "bob"}}
		default:
			tr.Status = authnv1.TokenReviewStatus{Authenticated: false, Error: "invalid"}
		}
		return true, tr, nil
	})
	authz := &authzfake.FakeAuthorizationV1{Fake: &k8stesting.Fake{}}
	authz.AddReactor("create", "subjectaccessreviews", func(a k8stesting.Action) (bool, runtime.Object, error) {
		accessChecks++
		if apiDown {
			return true, nil, errors.New("connection refused")
		}
		sar := a.(k8stesting.CreateAction).GetObject().(*authzv1.SubjectAccessReview)
		ra := sar.Spec.ResourceAttributes
		sar.Status.Allowed = sar.Spec.User == "alice" && aliceAllowed && slices.Equal(sar.Spec.Groups, []string{"admins"}) &&
			ra.Verb == "list" && ra.Resource == "clusterrolebindings"
		return true, sar, nil
	})
	auth := newKubeAuth(authn.TokenReviews(), authz.SubjectAccessReviews(), testSessions(t), func() time.Time { return clock })
	_, ts := newTestServer(t, Options{Listen: "0.0.0.0:0", Auth: auth})
	c := newClient(t, ts)

	c.hdr.Set("Authorization", "Bearer alice-token")
	if code := c.getJSON("/api/v1/overview", nil); code != 200 {
		t.Errorf("alice: %d", code)
	}
	c.getJSON("/api/v1/overview", nil)
	if reviews != 1 || accessChecks != 1 {
		t.Errorf("reviews should be cached: %d token reviews, %d access reviews", reviews, accessChecks)
	}
	c.hdr.Set("Authorization", "Bearer bob-token")
	if code := c.getJSON("/api/v1/overview", nil); code != 401 {
		t.Errorf("bob may not list clusterrolebindings: %d", code)
	}
	c.hdr.Set("Authorization", "Bearer forged")
	if code := c.getJSON("/api/v1/overview", nil); code != 401 {
		t.Errorf("forged token: %d", code)
	}

	// Signing in from the page says why bob is refused.
	c.hdr.Del("Authorization")
	c.hdr.Set(csrfHeader, "1")
	code, body, _ := c.do(http.MethodPost, "/auth/token", `{"token":"bob-token"}`)
	if code != 401 || !strings.Contains(string(body), "not allowed to list clusterrolebindings") {
		t.Errorf("bob's sign-in: %d %s", code, body)
	}
	if code, _, _ := c.do(http.MethodPost, "/auth/token", `{"token":"alice-token"}`); code != 200 {
		t.Errorf("alice's sign-in: %d", code)
	}
	var me struct {
		User Principal `json:"user"`
	}
	if c.getJSON("/api/v1/me", &me); me.User.Name != "alice" || me.User.Method != "kubernetes" {
		t.Errorf("me = %+v", me)
	}

	// The session (the request for /me above was its first) is checked
	// again, with her groups, once its answer is a minute old: losing the
	// access ends it.
	checks := accessChecks
	c.getJSON("/api/v1/overview", nil)
	if accessChecks != checks {
		t.Errorf("the session check should be cached: %d checks, want %d", accessChecks, checks)
	}
	aliceAllowed = false
	if code := c.getJSON("/api/v1/overview", nil); code != 200 {
		t.Errorf("within the minute the cached answer holds: %d", code)
	}
	clock = clock.Add(reviewTTL + time.Second)
	if code := c.getJSON("/api/v1/overview", nil); code != 401 {
		t.Errorf("after losing access the session should end: %d", code)
	}

	// An unreachable API server refuses the request, but that is not kept.
	aliceAllowed = true
	clock = clock.Add(reviewTTL + time.Second)
	apiDown = true
	if code := c.getJSON("/api/v1/overview", nil); code != 401 {
		t.Errorf("with the API server down: %d", code)
	}
	apiDown = false
	if code := c.getJSON("/api/v1/overview", nil); code != 200 {
		t.Errorf("once the API server is back, alice is let in at once: %d", code)
	}
}

// fakeProvider is a minimal OpenID Connect provider.
type fakeProvider struct {
	t      *testing.T
	srv    *httptest.Server
	key    *rsa.PrivateKey
	claims map[string]any // of the next ID token
	nonce  string
}

func newFakeProvider(t *testing.T) *fakeProvider {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p := &fakeProvider{t: t, key: key}
	mux := http.NewServeMux()
	p.srv = httptest.NewServer(mux)
	t.Cleanup(p.srv.Close)
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer": p.srv.URL, "authorization_endpoint": p.srv.URL + "/authorize",
			"token_endpoint": p.srv.URL + "/token", "jwks_uri": p.srv.URL + "/keys",
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("/keys", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
			{Key: &key.PublicKey, KeyID: "k1", Algorithm: "RS256", Use: "sig"},
		}})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		if r.FormValue("code_verifier") == "" {
			http.Error(w, "PKCE required", 400)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "at", "token_type": "Bearer", "expires_in": 60, "id_token": p.idToken(p.nonce),
		})
	})
	return p
}

func (p *fakeProvider) idToken(nonce string) string {
	sig, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: p.key},
		(&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", "k1"))
	if err != nil {
		p.t.Fatal(err)
	}
	c := map[string]any{"iss": p.srv.URL, "aud": "lift", "sub": "u1",
		"exp": time.Now().Add(time.Hour).Unix(), "iat": time.Now().Unix()}
	if nonce != "" {
		c["nonce"] = nonce
	}
	for k, v := range p.claims {
		c[k] = v
	}
	tok, err := jwt.Signed(sig).Claims(c).Serialize()
	if err != nil {
		p.t.Fatal(err)
	}
	return tok
}

func TestOIDCAuth(t *testing.T) {
	p := newFakeProvider(t)
	opts := OIDCOptions{Issuer: p.srv.URL, ClientID: "lift", ClientSecret: "s", RedirectURL: "http://lift.test/auth/callback",
		AllowedEmails: []string{"*@example.com"}, AllowedGroups: []string{"rbac-readers"}}
	if _, err := NewOIDCAuth(context.Background(), OIDCOptions{Issuer: p.srv.URL, ClientID: "lift",
		RedirectURL: "http://x/auth/callback"}, testSessions(t)); err == nil {
		t.Error("OIDC without an allow list should be refused")
	}
	auth, err := NewOIDCAuth(context.Background(), opts, testSessions(t))
	if err != nil {
		t.Fatal(err)
	}
	_, ts := newTestServer(t, Options{Listen: "0.0.0.0:0", Auth: auth})

	signIn := func(claims map[string]any) (int, *client) {
		t.Helper()
		c := newClient(t, ts)
		code, _, resp := c.do(http.MethodGet, "/auth/login", "")
		if code != http.StatusFound {
			t.Fatalf("login: %d", code)
		}
		loc, _ := url.Parse(resp.Header.Get("Location"))
		q := loc.Query()
		if q.Get("code_challenge_method") != "S256" || q.Get("nonce") == "" {
			t.Fatalf("authorization request lacks PKCE or a nonce: %s", loc)
		}
		p.claims, p.nonce = claims, q.Get("nonce")
		code, body, _ := c.do(http.MethodGet, "/auth/callback?code=abc&state="+url.QueryEscape(q.Get("state")), "")
		if code == http.StatusFound {
			return code, c
		}
		t.Logf("callback: %d %s", code, body)
		return code, c
	}

	code, c := signIn(map[string]any{"email": "alice@example.com", "email_verified": true})
	if code != http.StatusFound {
		t.Fatalf("alice should be let in: %d", code)
	}
	var me struct {
		User Principal `json:"user"`
	}
	if c.getJSON("/api/v1/me", &me) != 200 || me.User.Name != "alice@example.com" {
		t.Errorf("me = %+v", me)
	}
	// A server with another allow list, sharing the session key, does
	// not accept the sessions this one issued.
	shared := []byte(strings.Repeat("s", 32))
	s1, _ := NewSessions(shared, time.Hour, false)
	a1, err := NewOIDCAuth(context.Background(), opts, s1)
	if err != nil {
		t.Fatal(err)
	}
	narrower := opts
	narrower.AllowedEmails = []string{"admin@example.com"}
	s2, _ := NewSessions(shared, time.Hour, false)
	a2, err := NewOIDCAuth(context.Background(), narrower, s2)
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	if err := s1.Issue(rec, &Principal{Name: "alice@example.com", Method: "oidc"}); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(rec.Result().Cookies()[0])
	if p, _ := a1.Authenticate(req); p == nil {
		t.Error("the session should work under the allow list that admitted it")
	}
	if p, _ := a2.Authenticate(req); p != nil {
		t.Error("a session outlived a change of the allow list")
	}
	if code, _ := signIn(map[string]any{"email": "mallory@evil.com", "email_verified": true}); code != http.StatusForbidden {
		t.Errorf("an email outside the allow list: %d", code)
	}
	if code, _ := signIn(map[string]any{"email": "eve@example.com", "email_verified": false}); code != http.StatusForbidden {
		t.Errorf("an unverified email: %d", code)
	}
	if code, _ := signIn(map[string]any{"email": "eve@example.com"}); code != http.StatusForbidden {
		t.Errorf("an email not said to be verified: %d", code)
	}
	if code, _ := signIn(map[string]any{"email": "carol@other.org", "groups": []string{"rbac-readers"}}); code != http.StatusFound {
		t.Errorf("an allowed group: %d", code)
	}

	// A callback without the flow cookie, or with the wrong state, fails.
	stranger := newClient(t, ts)
	if code, _, _ := stranger.do(http.MethodGet, "/auth/callback?code=abc&state=x", ""); code != 400 {
		t.Errorf("callback without a flow: %d", code)
	}
	c = newClient(t, ts)
	c.do(http.MethodGet, "/auth/login", "")
	if code, _, _ := c.do(http.MethodGet, "/auth/callback?code=abc&state=forged", ""); code != 400 {
		t.Errorf("callback with a forged state: %d", code)
	}

	// A replayed ID token from another sign-in has the wrong nonce.
	p.claims, p.nonce = map[string]any{"email": "alice@example.com"}, "stale-nonce"
	c = newClient(t, ts)
	_, _, resp := c.do(http.MethodGet, "/auth/login", "")
	loc, _ := url.Parse(resp.Header.Get("Location"))
	if code, _, _ := c.do(http.MethodGet, "/auth/callback?code=abc&state="+url.QueryEscape(loc.Query().Get("state")), ""); code != 401 &&
		code != 403 {
		t.Errorf("an ID token with another sign-in's nonce: %d", code)
	}

	// API clients may send an ID token directly.
	p.claims = map[string]any{"email": "bot@example.com", "email_verified": true}
	api := newClient(t, ts)
	api.hdr.Set("Authorization", "Bearer "+p.idToken(""))
	if code := api.getJSON("/api/v1/overview", nil); code != 200 {
		t.Errorf("ID token as bearer: %d", code)
	}
	p.claims = map[string]any{"email": "bot@example.com", "aud": "someone-else"}
	api.hdr.Set("Authorization", "Bearer "+p.idToken(""))
	if code := api.getJSON("/api/v1/overview", nil); code != 401 {
		t.Errorf("ID token for another client: %d", code)
	}
}

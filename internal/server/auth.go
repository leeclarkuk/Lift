package server

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// Principal is an authenticated user of the dashboard.
type Principal struct {
	Name string `json:"name"`
	// Method is how they signed in: none, token, oidc or kubernetes.
	Method string `json:"method"`
	// attrs is what a session keeps to check the principal again on later
	// requests, such as a Kubernetes user's groups. It is not shown.
	attrs json.RawMessage
}

// AuthInfo tells the UI how to sign in.
type AuthInfo struct {
	Mode string `json:"mode"`
	// LoginURL starts a browser sign-in (OIDC).
	LoginURL string `json:"loginURL,omitempty"`
	// TokenLogin means the sign-in page asks for a token, posted to
	// /auth/token.
	TokenLogin bool `json:"tokenLogin,omitempty"`
	// TokenHint describes the token asked for.
	TokenHint string `json:"tokenHint,omitempty"`
}

// Authenticator identifies the user behind a request.
type Authenticator interface {
	// Authenticate returns the request's principal, or nil when it has no
	// valid credentials. The error, if any, explains a rejected credential
	// for the log; it is not shown to the client.
	Authenticate(r *http.Request) (*Principal, error)
	Info() AuthInfo
}

// routeAdder is implemented by authenticators with sign-in endpoints.
type routeAdder interface {
	addRoutes(mux *http.ServeMux)
}

func authRoutes(mux *http.ServeMux, a Authenticator) {
	if ra, ok := a.(routeAdder); ok {
		ra.addRoutes(mux)
	}
}

type principalKey struct{}

func withPrincipal(ctx context.Context, p *Principal) context.Context {
	return context.WithValue(ctx, principalKey{}, p)
}

func principalFrom(ctx context.Context) *Principal {
	p, _ := ctx.Value(principalKey{}).(*Principal)
	return p
}

// NoAuth lets everyone in. New uses it only on loopback addresses.
type NoAuth struct{}

// Authenticate implements Authenticator.
func (NoAuth) Authenticate(*http.Request) (*Principal, error) {
	return &Principal{Name: "local user", Method: "none"}, nil
}

// Info implements Authenticator.
func (NoAuth) Info() AuthInfo { return AuthInfo{Mode: "none"} }

// ---- sessions ----------------------------------------------------------------

// Sessions issues and reads signed session cookies. A session holds who
// signed in, when it expires, and a binding to the sign-in settings that
// admitted them: the authenticator using the Sessions sets it, so that a
// new token or allow list ends the sessions issued under the old one.
type Sessions struct {
	key    []byte
	ttl    time.Duration
	secure bool
	bind   string
}

// bindTo ties the sessions issued and accepted from now on to the
// authenticator's mode and settings.
func (s *Sessions) bindTo(mode string, settings ...string) {
	h := sha256.New()
	for _, v := range settings {
		h.Write([]byte(v))
		h.Write([]byte{0})
	}
	s.bind = mode + ":" + base64.RawURLEncoding.EncodeToString(h.Sum(nil)[:16])
}

// NewSessions returns a cookie signer. An empty key generates a random one,
// so sessions end when the server restarts; replicas behind one address
// need a shared key. secure marks cookies HTTPS-only.
func NewSessions(key []byte, ttl time.Duration, secure bool) (*Sessions, error) {
	if len(key) == 0 {
		key = make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			return nil, err
		}
	} else if len(key) < 32 {
		return nil, errors.New("session key must be at least 32 bytes")
	}
	if ttl <= 0 {
		return nil, errors.New("session lifetime must be positive")
	}
	return &Sessions{key: key, ttl: ttl, secure: secure}, nil
}

func (s *Sessions) cookieName(base string) string {
	if s.secure {
		return "__Host-" + base // bound to this host, HTTPS and path /
	}
	return base
}

const sessionCookie = "lift_session"

type sessionData struct {
	Name    string `json:"n"`
	Method  string `json:"m"`
	Expires int64  `json:"e"`
	// Purpose separates session cookies from other signed values.
	Purpose string `json:"p"`
	// Bind is the Sessions' binding when it was issued.
	Bind  string          `json:"b"`
	Attrs json.RawMessage `json:"a,omitempty"`
}

func (s *Sessions) sign(v any) (string, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	payload := base64.RawURLEncoding.EncodeToString(b)
	return payload + "." + base64.RawURLEncoding.EncodeToString(s.mac(payload)), nil
}

func (s *Sessions) mac(payload string) []byte {
	m := hmac.New(sha256.New, s.key)
	m.Write([]byte(payload))
	return m.Sum(nil)
}

func (s *Sessions) verify(value string, v any) bool {
	payload, sig, ok := strings.Cut(value, ".")
	if !ok {
		return false
	}
	got, err := base64.RawURLEncoding.DecodeString(sig)
	if err != nil || !hmac.Equal(got, s.mac(payload)) {
		return false
	}
	b, err := base64.RawURLEncoding.DecodeString(payload)
	return err == nil && json.Unmarshal(b, v) == nil
}

// Issue sets a session cookie for p.
func (s *Sessions) Issue(w http.ResponseWriter, p *Principal) error {
	exp := time.Now().Add(s.ttl)
	v, err := s.sign(sessionData{Name: p.Name, Method: p.Method, Expires: exp.Unix(), Purpose: "session",
		Bind: s.bind, Attrs: p.attrs})
	if err != nil {
		return err
	}
	http.SetCookie(w, &http.Cookie{
		Name: s.cookieName(sessionCookie), Value: v, Path: "/", Expires: exp, MaxAge: int(s.ttl.Seconds()),
		HttpOnly: true, Secure: s.secure, SameSite: http.SameSiteStrictMode,
	})
	return nil
}

// Read returns the principal of a valid, unexpired session cookie.
func (s *Sessions) Read(r *http.Request) *Principal {
	c, err := r.Cookie(s.cookieName(sessionCookie))
	if err != nil {
		return nil
	}
	var d sessionData
	if !s.verify(c.Value, &d) || d.Purpose != "session" || d.Bind != s.bind || time.Now().Unix() >= d.Expires || d.Name == "" {
		return nil
	}
	return &Principal{Name: d.Name, Method: d.Method, attrs: d.Attrs}
}

// Clear removes the session cookie.
func (s *Sessions) Clear(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: s.cookieName(sessionCookie), Value: "", Path: "/", MaxAge: -1,
		HttpOnly: true, Secure: s.secure, SameSite: http.SameSiteStrictMode})
}

func addLogout(mux *http.ServeMux, s *Sessions) {
	mux.HandleFunc("POST /auth/logout", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(csrfHeader) == "" {
			writeError(w, http.StatusForbidden, "missing "+csrfHeader+" header")
			return
		}
		s.Clear(w)
		w.WriteHeader(http.StatusNoContent)
	})
}

// bearer returns the request's bearer token, if any.
func bearer(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if len(h) > 7 && strings.EqualFold(h[:7], "bearer ") {
		return strings.TrimSpace(h[7:])
	}
	return ""
}

// ---- bearer tokens (static token and Kubernetes) -------------------------------

// tokenAuth accepts a bearer token on each request, or a session cookie
// obtained by posting the token to /auth/token from the sign-in page.
type tokenAuth struct {
	info     AuthInfo
	validate func(ctx context.Context, token string) (*Principal, error)
	// recheck, when set, checks a session's principal again on each
	// request (it may cache its answer briefly).
	recheck  func(ctx context.Context, p *Principal) (*Principal, error)
	sessions *Sessions
}

func (a *tokenAuth) Authenticate(r *http.Request) (*Principal, error) {
	if t := bearer(r); t != "" {
		return a.validate(r.Context(), t)
	}
	p := a.sessions.Read(r)
	if p != nil && a.recheck != nil {
		return a.recheck(r.Context(), p)
	}
	return p, nil
}

func (a *tokenAuth) Info() AuthInfo { return a.info }

// maxTokenBody bounds a sign-in request.
const maxTokenBody = 16 << 10

func (a *tokenAuth) addRoutes(mux *http.ServeMux) {
	addLogout(mux, a.sessions)
	mux.HandleFunc("POST /auth/token", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(csrfHeader) == "" {
			writeError(w, http.StatusForbidden, "missing "+csrfHeader+" header")
			return
		}
		var body struct {
			Token string `json:"token"`
		}
		data, err := io.ReadAll(io.LimitReader(r.Body, maxTokenBody+1))
		if err != nil || len(data) > maxTokenBody || json.Unmarshal(data, &body) != nil || strings.TrimSpace(body.Token) == "" {
			writeError(w, http.StatusBadRequest, `want a JSON body {"token": "..."}`)
			return
		}
		p, err := a.validate(r.Context(), strings.TrimSpace(body.Token))
		if p == nil {
			msg := "that token was not accepted"
			if err != nil && errors.Is(err, errNotAllowed) {
				msg = err.Error()
			}
			writeError(w, http.StatusUnauthorized, msg)
			return
		}
		if err := a.sessions.Issue(w, p); err != nil {
			writeError(w, http.StatusInternalServerError, "could not start a session")
			return
		}
		writeJSON(w, http.StatusOK, p)
	})
}

// errNotAllowed marks a valid identity that may not use the dashboard; its
// message is safe to show the user.
var errNotAllowed = errors.New("not allowed")

type notAllowedError struct{ msg string }

func (e *notAllowedError) Error() string        { return e.msg }
func (e *notAllowedError) Is(target error) bool { return target == errNotAllowed }

// NewTokenAuth accepts one shared secret token.
func NewTokenAuth(token string, sessions *Sessions) (Authenticator, error) {
	token = strings.TrimSpace(token)
	if len(token) < 16 {
		return nil, errors.New("the auth token must be at least 16 characters")
	}
	want := sha256.Sum256([]byte(token))
	sessions.bindTo("token", token)
	return &tokenAuth{
		info:     AuthInfo{Mode: "token", TokenLogin: true, TokenHint: "the dashboard token"},
		sessions: sessions,
		validate: func(_ context.Context, t string) (*Principal, error) {
			got := sha256.Sum256([]byte(t)) // equal lengths for the comparison
			if subtle.ConstantTimeCompare(got[:], want[:]) != 1 {
				return nil, fmt.Errorf("wrong token")
			}
			return &Principal{Name: "token user", Method: "token"}, nil
		},
	}, nil
}

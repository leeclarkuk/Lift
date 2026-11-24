// Package server serves Lift's dashboard: a JSON API over the latest
// analysis and the embedded web UI, behind authentication.
package server

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/leeclarkuk/Lift/internal/analysis"
	"github.com/leeclarkuk/Lift/internal/history"
	"github.com/leeclarkuk/Lift/internal/server/ui"
)

// Loader produces a fresh analysis: it reads the input and runs the rules.
type Loader func(ctx context.Context) (*analysis.Result, error)

// Options configure a Server.
type Options struct {
	// Listen is the address to listen on, e.g. "127.0.0.1:8080".
	Listen string
	// Load is called at start and on every refresh.
	Load Loader
	// Auth decides who may use the dashboard. Nil means no authentication,
	// which New allows only on a loopback address.
	Auth Authenticator
	// TLSCertFile and TLSKeyFile serve HTTPS when both are set.
	TLSCertFile, TLSKeyFile string
	// Log receives request and error logs; nil discards them.
	Log *slog.Logger
	// Observer, when set, is told of each analysis, in order.
	Observer Observer
	// History, when set, serves the trend of findings at /api/v1/history.
	History interface{ Entries() []history.Entry }
	// Follow describes, for the overview, how the analysis keeps up with
	// its input besides reloads.
	Follow func() Follow
}

// Observer is told of each analysis the server runs.
type Observer interface {
	Analysed(res *analysis.Result)
	Failed(err error, took time.Duration)
}

// Follow says how the dashboard keeps up with its input.
type Follow struct {
	// Watch is true when changes to the cluster start a new analysis.
	Watch bool `json:"watch"`
	// LastChange is when the watch last saw the cluster change.
	LastChange *time.Time `json:"lastChange,omitempty"`
	// Interval, when not zero, is how often the input is read again, in
	// seconds.
	Interval float64 `json:"interval,omitempty"`
}

func (s *Server) follow() Follow {
	if s.opts.Follow == nil {
		return Follow{}
	}
	return s.opts.Follow()
}

// Server is the dashboard. Create one with New.
type Server struct {
	opts    Options
	log     *slog.Logger
	current atomic.Pointer[analysis.Result]

	refreshMu sync.Mutex // one load at a time
	lastErr   atomic.Pointer[loadError]

	handler http.Handler
}

type loadError struct {
	Message string    `json:"message"`
	At      time.Time `json:"at"`
}

// New validates the options and builds the server. It does not load the
// input; Run does.
func New(opts Options) (*Server, error) {
	if opts.Load == nil {
		return nil, errors.New("server: no loader")
	}
	if opts.Auth == nil {
		if !IsLoopback(opts.Listen) {
			return nil, fmt.Errorf("listening on %s needs authentication: use --auth token, oidc or kubernetes, "+
				"or listen on a loopback address such as 127.0.0.1", opts.Listen)
		}
		opts.Auth = NoAuth{}
	}
	if (opts.TLSCertFile == "") != (opts.TLSKeyFile == "") {
		return nil, errors.New("TLS needs both a certificate and a key file")
	}
	log := opts.Log
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	s := &Server{opts: opts, log: log}
	s.handler = s.routes()
	return s, nil
}

// IsLoopback reports whether a listen address only accepts local
// connections. An empty host (all interfaces) is not loopback.
func IsLoopback(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// Handler returns the server's HTTP handler, for tests and embedding.
func (s *Server) Handler() http.Handler { return s.handler }

// Refresh loads a new analysis and makes it current. Concurrent calls
// wait for one another; the previous analysis stays current on error.
func (s *Server) Refresh(ctx context.Context) error {
	s.refreshMu.Lock()
	defer s.refreshMu.Unlock()
	// However it was started, an analysis that hangs must not keep every
	// later one waiting.
	ctx, cancel := context.WithTimeout(ctx, refreshTimeout)
	defer cancel()
	start := time.Now()
	res, err := s.opts.Load(ctx)
	if err != nil {
		s.lastErr.Store(&loadError{Message: err.Error(), At: time.Now()})
		s.log.Error("analysis failed", "error", err)
		if s.opts.Observer != nil {
			s.opts.Observer.Failed(err, time.Since(start))
		}
		return err
	}
	res.Took = time.Since(start)
	s.current.Store(res)
	s.lastErr.Store(nil)
	if s.opts.Observer != nil {
		s.opts.Observer.Analysed(res)
	}
	s.log.Info("analysis loaded", "cluster", res.Snapshot.Cluster, "findings", res.Report.Summary.Total,
		"took", res.Took.Round(time.Millisecond))
	return nil
}

// Run loads the first analysis, then serves until ctx is cancelled. ready,
// when not nil, is called with the bound address once listening.
func (s *Server) Run(ctx context.Context, ready func(addr string)) error {
	if err := s.Refresh(ctx); err != nil {
		return err
	}
	ln, err := net.Listen("tcp", s.opts.Listen)
	if err != nil {
		return err
	}
	srv := &http.Server{
		Handler:           s.handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      2 * time.Minute, // a who-can over a big cluster can take a while
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    64 << 10,
		ErrorLog:          slog.NewLogLogger(s.log.Handler(), slog.LevelWarn),
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS12},
	}
	errc := make(chan error, 1)
	go func() {
		if s.opts.TLSCertFile != "" {
			errc <- srv.ServeTLS(ln, s.opts.TLSCertFile, s.opts.TLSKeyFile)
		} else {
			errc <- srv.Serve(ln)
		}
	}()
	if ready != nil {
		ready(ln.Addr().String())
	}
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdown); err != nil {
		return err
	}
	if err := <-errc; !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func (s *Server) routes() http.Handler {
	api := http.NewServeMux()
	api.HandleFunc("GET /api/v1/me", s.handleMe)
	api.HandleFunc("GET /api/v1/overview", s.handleOverview)
	api.HandleFunc("GET /api/v1/findings", s.handleFindings)
	api.HandleFunc("GET /api/v1/subjects", s.handleSubjects)
	api.HandleFunc("GET /api/v1/subject", s.handleSubject)
	api.HandleFunc("GET /api/v1/roles", s.handleRoles)
	api.HandleFunc("GET /api/v1/role", s.handleRole)
	api.HandleFunc("GET /api/v1/who-can", s.handleWhoCan)
	api.HandleFunc("GET /api/v1/can", s.handleCan)
	api.HandleFunc("GET /api/v1/graph", s.handleGraph)
	api.HandleFunc("GET /api/v1/rules", s.handleRules)
	api.HandleFunc("GET /api/v1/history", s.handleHistory)
	api.HandleFunc("POST /api/v1/refresh", s.handleRefresh)
	api.HandleFunc("/api/", func(w http.ResponseWriter, _ *http.Request) {
		writeError(w, http.StatusNotFound, "no such API endpoint")
	})

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) {
		if s.current.Load() == nil {
			http.Error(w, "no analysis yet\n", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.Handle("/api/", s.requireAuth(api))
	authRoutes(mux, s.opts.Auth)
	// The UI's files hold no data, so they are served to anyone; the UI
	// asks the API who the user is and shows a sign-in page when needed.
	mux.Handle("/", ui.Handler())
	var h http.Handler = mux
	if _, open := s.opts.Auth.(NoAuth); open {
		h = loopbackHostOnly(h)
	}
	return s.recoverer(securityHeaders(h))
}

// loopbackHostOnly refuses requests whose Host is not a loopback name or
// address. Without authentication, this stops DNS rebinding: a web page on
// a domain the attacker points at 127.0.0.1 would otherwise be able to read
// the API from the user's browser.
func loopbackHostOnly(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := r.Host
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		host = strings.Trim(host, "[]")
		if ip := net.ParseIP(host); (ip == nil || !ip.IsLoopback()) && host != "localhost" {
			http.Error(w, "Lift without authentication answers only to localhost addresses", http.StatusMisdirectedRequest)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// requireAuth admits requests with a valid identity, and requires a custom
// header on requests that change state, which a cross-site form cannot set.
func (s *Server) requireAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Header.Get(csrfHeader) == "" {
			writeError(w, http.StatusForbidden, "missing "+csrfHeader+" header")
			return
		}
		p, err := s.opts.Auth.Authenticate(r)
		if err != nil {
			s.log.Warn("authentication failed", "remote", r.RemoteAddr, "error", err)
		}
		if p == nil {
			writeJSON(w, http.StatusUnauthorized, map[string]any{
				"error": "sign in to use Lift", "auth": s.opts.Auth.Info(),
			})
			return
		}
		next.ServeHTTP(w, r.WithContext(withPrincipal(r.Context(), p)))
	})
}

// csrfHeader must be present on API requests that change state.
const csrfHeader = "X-Lift-Request"

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "+
			"object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		if r.TLS != nil {
			h.Set("Strict-Transport-Security", "max-age=31536000")
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) recoverer(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if v := recover(); v != nil {
				if err, ok := v.(error); ok && errors.Is(err, http.ErrAbortHandler) {
					panic(v) // net/http's way to abort a response; let it through
				}
				s.log.Error("panic serving request", "path", r.URL.Path, "panic", v, "stack", string(debug.Stack()))
				writeError(w, http.StatusInternalServerError, "internal error")
			}
		}()
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(true)
	_ = enc.Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

// result returns the current analysis, or writes 503 when there is none.
func (s *Server) result(w http.ResponseWriter) *analysis.Result {
	res := s.current.Load()
	if res == nil {
		writeError(w, http.StatusServiceUnavailable, "no analysis yet")
	}
	return res
}

func trimmed(r *http.Request, key string) string { return strings.TrimSpace(r.URL.Query().Get(key)) }

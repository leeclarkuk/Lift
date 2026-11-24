package cli

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"
	"k8s.io/client-go/dynamic"

	"github.com/leeclarkuk/Lift/internal/analysis"
	"github.com/leeclarkuk/Lift/internal/findings"
	"github.com/leeclarkuk/Lift/internal/history"
	"github.com/leeclarkuk/Lift/internal/ingest"
	"github.com/leeclarkuk/Lift/internal/metrics"
	"github.com/leeclarkuk/Lift/internal/model"
	"github.com/leeclarkuk/Lift/internal/monitor"
	"github.com/leeclarkuk/Lift/internal/notify"
	"github.com/leeclarkuk/Lift/internal/server"
	"github.com/leeclarkuk/Lift/internal/server/ui"
	"github.com/leeclarkuk/Lift/internal/watch"
)

type serveFlags struct {
	listen          string
	auth            string
	tokenFile       string
	oidc            server.OIDCOptions
	oidcSecretFile  string
	externalURL     string
	tlsCert, tlsKey string
	sessionKeyFile  string
	sessionTTL      time.Duration

	watch           bool
	debounce        time.Duration
	maxDelay        time.Duration
	refreshInterval time.Duration
	metricsListen   string
	historyFile     string
	historySize     int
	slackURLFile    string
	webhookURL      string
	webhookSecret   string
	notifyMin       string
}

// Environment variables that can hold secrets instead of files.
const (
	envAuthToken     = "LIFT_AUTH_TOKEN"
	envOIDCSecret    = "LIFT_OIDC_CLIENT_SECRET"
	envSlackURL      = "LIFT_SLACK_WEBHOOK_URL"
	envWebhookURL    = "LIFT_WEBHOOK_URL"
	envWebhookSecret = "LIFT_WEBHOOK_SECRET"
)

func newServeCommand() *cobra.Command {
	var src sourceFlags
	var rf ruleFlags
	var f serveFlags
	cmd := &cobra.Command{
		Use:   "serve",
		Short: "Serve the dashboard: findings, who-can, subjects, roles and access paths",
		Long: "Analyses the input and serves a web dashboard and JSON API over it.\n\n" +
			"On a loopback address (the default, 127.0.0.1:8080) no sign-in is needed. On any\n" +
			"other address --auth is required:\n\n" +
			"  token       a shared secret (--auth-token-file, or $" + envAuthToken + ")\n" +
			"  oidc        sign in with an OpenID Connect provider (--oidc-*, --external-url)\n" +
			"  kubernetes  sign in with a Kubernetes token; users must be allowed to list\n" +
			"              clusterrolebindings (TokenReview and SubjectAccessReview)\n\n" +
			"The dashboard's Reload button, or POST /api/v1/refresh, reads the input and the\n" +
			"rules again. To keep up by itself, --watch follows a live cluster and analyses\n" +
			"it again a few seconds after it changes; --refresh-interval reads any input again\n" +
			"on a schedule.\n\n" +
			"Each analysis is compared with the one before: --slack-webhook-url-file and\n" +
			"--webhook-url announce findings that are new or no longer reported, and\n" +
			"--metrics-listen serves Prometheus metrics. --history-file keeps the trend and the\n" +
			"last findings across restarts; without it, a restart does not announce what\n" +
			"changed while Lift was down.",
		Example: `  lift serve                                  # the current kube context, on http://127.0.0.1:8080
  lift serve -f ./manifests --listen 127.0.0.1:9000
  lift serve --in-cluster --listen :8080 --auth kubernetes
  lift serve --in-cluster --listen :8080 --auth kubernetes --watch --metrics-listen :9090 \
    --history-file /data/history.json --slack-webhook-url-file /etc/lift/slack-url
  lift serve --listen :8443 --auth oidc --external-url https://lift.example.com \
    --oidc-issuer https://accounts.example.com --oidc-client-id lift \
    --oidc-client-secret-file /etc/lift/oidc-secret --oidc-allowed-email '*@example.com' \
    --tls-cert-file tls.crt --tls-key-file tls.key`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return f.run(cmd, &src, &rf)
		},
	}
	src.register(cmd)
	rf.register(cmd)
	fl := cmd.Flags()
	fl.StringVar(&f.listen, "listen", "127.0.0.1:8080", "address to serve on")
	fl.StringVar(&f.auth, "auth", "", "authentication: none, token, oidc or kubernetes (default: none on a loopback address)")
	fl.StringVar(&f.tokenFile, "auth-token-file", "", "file holding the token for --auth token (or $"+envAuthToken+")")
	fl.StringVar(&f.oidc.Issuer, "oidc-issuer", "", "OpenID Connect issuer URL")
	fl.StringVar(&f.oidc.ClientID, "oidc-client-id", "", "OpenID Connect client ID")
	fl.StringVar(&f.oidcSecretFile, "oidc-client-secret-file", "", "file holding the OIDC client secret (or $"+envOIDCSecret+")")
	fl.StringArrayVar(&f.oidc.AllowedEmails, "oidc-allowed-email", nil, "email address or pattern allowed in, e.g. '*@example.com' (repeatable)")
	fl.StringArrayVar(&f.oidc.AllowedGroups, "oidc-allowed-group", nil, "group allowed in (repeatable)")
	fl.StringVar(&f.oidc.GroupsClaim, "oidc-groups-claim", "groups", "ID token claim holding the user's groups")
	fl.StringArrayVar(&f.oidc.Scopes, "oidc-scope", nil, "extra scope to request, e.g. groups (repeatable)")
	fl.StringVar(&f.externalURL, "external-url", "", "URL users reach the dashboard at, e.g. https://lift.example.com (needed for oidc)")
	fl.StringVar(&f.tlsCert, "tls-cert-file", "", "serve HTTPS with this certificate")
	fl.StringVar(&f.tlsKey, "tls-key-file", "", "private key for --tls-cert-file")
	fl.StringVar(&f.sessionKeyFile, "session-key-file", "", "file holding a 32+ byte key for signing sessions, shared by replicas (default: random)")
	fl.DurationVar(&f.sessionTTL, "session-ttl", 8*time.Hour, "how long a sign-in lasts")
	fl.BoolVar(&f.watch, "watch", false, "watch the cluster and analyse it again when its RBAC or workloads change")
	fl.DurationVar(&f.debounce, "debounce", 5*time.Second, "with --watch, wait until the cluster has not changed for this long before analysing")
	fl.DurationVar(&f.maxDelay, "max-delay", time.Minute, "with --watch, analyse at most this long after a change, even if changes go on")
	fl.DurationVar(&f.refreshInterval, "refresh-interval", 0, "read the input and the rules again this often (e.g. 1h; default: only on reload)")
	fl.StringVar(&f.metricsListen, "metrics-listen", "", "serve Prometheus metrics at /metrics on this address, without authentication (e.g. :9090)")
	fl.StringVar(&f.historyFile, "history-file", "", "keep the trend of findings and the last findings in this file, across restarts")
	fl.IntVar(&f.historySize, "history-size", 2000, "analyses kept in the trend")
	fl.StringVar(&f.slackURLFile, "slack-webhook-url-file", "", "file holding a Slack incoming-webhook URL to notify about new and resolved findings (or $"+envSlackURL+")")
	fl.StringVar(&f.webhookURL, "webhook-url", "", "URL to POST new and resolved findings to as JSON (or $"+envWebhookURL+")")
	fl.StringVar(&f.webhookSecret, "webhook-secret-file", "", "file holding a secret to sign webhook requests with (or $"+envWebhookSecret+")")
	fl.StringVar(&f.notifyMin, "notify-min-severity", "medium", "notify only about findings of this severity or worse")
	return cmd
}

func (f *serveFlags) run(cmd *cobra.Command, src *sourceFlags, rf *ruleFlags) error {
	ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	log := slog.New(slog.NewTextHandler(cmd.ErrOrStderr(), nil))
	if f.watch && src.fromFiles() {
		return errors.New("--watch follows a live cluster; it cannot be used with -f, --helm or --kustomize (use --refresh-interval)")
	}
	if f.watch && (f.debounce <= 0 || f.maxDelay < f.debounce) {
		return errors.New("--debounce must be positive and --max-delay at least as long")
	}
	if f.refreshInterval < 0 || (f.refreshInterval > 0 && f.refreshInterval < 10*time.Second) {
		return errors.New("--refresh-interval must be at least 10s")
	}
	dispatcher, err := f.notifications(log)
	if err != nil {
		return err
	}
	hist, err := history.Open(f.historyFile, f.historySize)
	if err != nil {
		return err
	}
	auth, err := f.authenticator(ctx, src)
	if err != nil {
		return err
	}
	var met *metrics.Metrics
	var metricsLn net.Listener
	if f.metricsListen != "" {
		if metricsLn, err = net.Listen("tcp", f.metricsListen); err != nil {
			return fmt.Errorf("--metrics-listen: %w", err)
		}
		defer metricsLn.Close()
		met = metrics.New()
	}
	if dispatcher != nil && met != nil {
		dispatcher.Result = met.Notification
	}
	mon := &monitor.Monitor{History: hist, Metrics: met, Notify: dispatcher, Dashboard: f.externalURL, Log: log}

	snapshot := src.load
	var watcher *watch.Watcher
	if f.watch {
		if watcher, err = f.startWatch(ctx, src, met, log); err != nil {
			return err
		}
		snapshot = func(context.Context) (*model.Snapshot, error) {
			return watcher.Snapshot(ingest.Options{DefaultNamespace: src.defaultNamespace, Cluster: src.cluster})
		}
	}
	follow := func() server.Follow {
		fo := server.Follow{Watch: watcher != nil, Interval: f.refreshInterval.Seconds()}
		if watcher != nil {
			if t := watcher.LastEvent(); !t.IsZero() {
				fo.LastChange = &t
			}
		}
		return fo
	}
	srv, err := server.New(server.Options{
		Listen: f.listen, Auth: auth, TLSCertFile: f.tlsCert, TLSKeyFile: f.tlsKey, Log: log,
		Observer: mon, History: hist, Follow: follow,
		Load: func(ctx context.Context) (*analysis.Result, error) {
			// Rules and config are read again too, so edits apply on reload.
			cfg, engine, err := rf.load()
			if err != nil {
				return nil, err
			}
			snap, err := snapshot(ctx)
			if err != nil {
				return nil, err
			}
			return analysis.Run(snap, engine, cfg.Suppressions, time.Now())
		},
	})
	if err != nil {
		return err
	}
	if !ui.Built() {
		log.Warn("this binary was built without the dashboard UI; only the API is available")
	}
	if dispatcher != nil {
		go dispatcher.Run(ctx)
	}
	if metricsLn != nil {
		go serveMetrics(ctx, metricsLn, met, log)
	}
	refresh := func() {
		if ctx.Err() == nil { // not while shutting down, which would count as a failure
			_ = srv.Refresh(ctx) // failures are logged and shown on the dashboard
		}
	}
	if watcher != nil {
		go watch.Debounce(ctx, watcher.Changes(), f.debounce, f.maxDelay, refresh)
	}
	if f.refreshInterval > 0 {
		go func() {
			t := time.NewTicker(f.refreshInterval)
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-t.C:
					refresh()
				}
			}
		}()
	}
	return srv.Run(ctx, func(addr string) {
		scheme := "http"
		if f.tlsCert != "" {
			scheme = "https"
		}
		mode := "none"
		if auth != nil {
			mode = auth.Info().Mode
		}
		fmt.Fprintf(cmd.ErrOrStderr(), "Lift dashboard on %s://%s (auth: %s)\n", scheme, addr, mode)
		if metricsLn != nil {
			fmt.Fprintf(cmd.ErrOrStderr(), "Metrics on http://%s/metrics\n", metricsLn.Addr())
		}
	})
}

// startWatch starts following the cluster the source flags select.
func (f *serveFlags) startWatch(ctx context.Context, src *sourceFlags, met *metrics.Metrics, log *slog.Logger) (*watch.Watcher, error) {
	cfg, name, err := ingest.RESTConfig(src.live)
	if err != nil {
		return nil, err
	}
	cfg.UserAgent = "lift"
	client, err := dynamic.NewForConfig(cfg)
	if err != nil {
		return nil, err
	}
	if src.cluster != "" {
		name = src.cluster
	}
	w := watch.New(client, name, log)
	if met != nil {
		w.OnEvent = met.WatchEvent
		w.OnWatchError = func(resource string, _ error) { met.WatchError(resource) }
	}
	if err := w.Start(ctx); err != nil {
		return nil, err
	}
	return w, nil
}

// notifications returns a dispatcher for the notifiers set up, or nil.
func (f *serveFlags) notifications(log *slog.Logger) (*notify.Dispatcher, error) {
	minimum, err := findings.ParseSeverity(f.notifyMin)
	if err != nil {
		return nil, fmt.Errorf("--notify-min-severity: %w", err)
	}
	var ns []notify.Notifier
	slackURL, err := secret(f.slackURLFile, envSlackURL, "--slack-webhook-url-file")
	if err != nil {
		return nil, err
	}
	if slackURL != "" {
		s, err := notify.NewSlack(slackURL)
		if err != nil {
			return nil, err
		}
		ns = append(ns, s)
	}
	hookURL := f.webhookURL
	if hookURL == "" {
		hookURL = strings.TrimSpace(os.Getenv(envWebhookURL))
	}
	hookSecret, err := secret(f.webhookSecret, envWebhookSecret, "--webhook-secret-file")
	if err != nil {
		return nil, err
	}
	if hookURL != "" {
		w, err := notify.NewWebhook(hookURL, []byte(hookSecret))
		if err != nil {
			return nil, err
		}
		ns = append(ns, w)
	} else if hookSecret != "" {
		return nil, errors.New("a webhook secret needs --webhook-url")
	}
	if len(ns) == 0 {
		return nil, nil
	}
	return notify.NewDispatcher(ns, minimum, log), nil
}

// serveMetrics serves /metrics until ctx ends.
func serveMetrics(ctx context.Context, ln net.Listener, met *metrics.Metrics, log *slog.Logger) {
	mux := http.NewServeMux()
	mux.Handle("GET /metrics", met.Handler())
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok\n")) })
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second, WriteTimeout: time.Minute,
		ErrorLog: slog.NewLogLogger(log.Handler(), slog.LevelWarn)}
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdown)
	}()
	if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Error("metrics server stopped", "error", err)
	}
}

// secret reads a secret from a file, else from an environment variable.
func secret(file, env, what string) (string, error) {
	if file != "" {
		b, err := os.ReadFile(file)
		if err != nil {
			return "", fmt.Errorf("%s: %w", what, err)
		}
		return strings.TrimSpace(string(b)), nil
	}
	return strings.TrimSpace(os.Getenv(env)), nil
}

func (f *serveFlags) authenticator(ctx context.Context, src *sourceFlags) (server.Authenticator, error) {
	var ext *url.URL
	if f.externalURL != "" {
		u, err := url.Parse(f.externalURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return nil, fmt.Errorf("--external-url %q: want an http or https URL", f.externalURL)
		}
		ext = u
	}
	// Cookies are HTTPS-only when the dashboard is reached over HTTPS.
	secure := f.tlsCert != "" || (ext != nil && ext.Scheme == "https")
	newSessions := func() (*server.Sessions, error) {
		var key []byte
		if f.sessionKeyFile != "" {
			b, err := os.ReadFile(f.sessionKeyFile)
			if err != nil {
				return nil, fmt.Errorf("--session-key-file: %w", err)
			}
			key = []byte(strings.TrimSpace(string(b)))
		}
		return server.NewSessions(key, f.sessionTTL, secure)
	}
	switch f.auth {
	case "":
		if server.IsLoopback(f.listen) {
			return nil, nil
		}
		return nil, fmt.Errorf("--listen %s is not a loopback address, so --auth is required (token, oidc or kubernetes)", f.listen)
	case "none":
		return nil, nil // server.New refuses this off loopback
	case "token":
		tok, err := secret(f.tokenFile, envAuthToken, "--auth-token-file")
		if err != nil {
			return nil, err
		}
		if tok == "" {
			return nil, fmt.Errorf("--auth token needs --auth-token-file or $%s", envAuthToken)
		}
		s, err := newSessions()
		if err != nil {
			return nil, err
		}
		return server.NewTokenAuth(tok, s)
	case "oidc":
		if ext == nil {
			return nil, errors.New("--auth oidc needs --external-url, for the sign-in redirect")
		}
		sec, err := secret(f.oidcSecretFile, envOIDCSecret, "--oidc-client-secret-file")
		if err != nil {
			return nil, err
		}
		o := f.oidc
		o.ClientSecret = sec
		o.RedirectURL = strings.TrimSuffix(ext.String(), "/") + "/auth/callback"
		s, err := newSessions()
		if err != nil {
			return nil, err
		}
		return server.NewOIDCAuth(ctx, o, s)
	case "kubernetes":
		cfg, _, err := ingest.RESTConfig(src.live)
		if err != nil {
			return nil, err
		}
		cfg.UserAgent = "lift"
		s, err := newSessions()
		if err != nil {
			return nil, err
		}
		return server.NewKubeAuth(cfg, s)
	default:
		return nil, fmt.Errorf("--auth %q: want none, token, oidc or kubernetes", f.auth)
	}
}

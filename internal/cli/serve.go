package cli

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/leeclarkuk/Lift/internal/analysis"
	"github.com/leeclarkuk/Lift/internal/ingest"
	"github.com/leeclarkuk/Lift/internal/server"
	"github.com/leeclarkuk/Lift/internal/server/ui"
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
}

// Environment variables that can hold secrets instead of files.
const (
	envAuthToken  = "LIFT_AUTH_TOKEN"
	envOIDCSecret = "LIFT_OIDC_CLIENT_SECRET"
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
			"rules again.",
		Example: `  lift serve                                  # the current kube context, on http://127.0.0.1:8080
  lift serve -f ./manifests --listen 127.0.0.1:9000
  lift serve --in-cluster --listen :8080 --auth kubernetes
  lift serve --listen :8443 --auth oidc --external-url https://lift.example.com \
    --oidc-issuer https://accounts.example.com --oidc-client-id lift \
    --oidc-client-secret-file /etc/lift/oidc-secret --oidc-allowed-email '*@example.com' \
    --tls-cert-file tls.crt --tls-key-file tls.key`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			log := slog.New(slog.NewTextHandler(cmd.ErrOrStderr(), nil))
			auth, err := f.authenticator(ctx, &src)
			if err != nil {
				return err
			}
			srv, err := server.New(server.Options{
				Listen: f.listen, Auth: auth, TLSCertFile: f.tlsCert, TLSKeyFile: f.tlsKey, Log: log,
				Load: func(ctx context.Context) (*analysis.Result, error) {
					// Rules and config are read again too, so edits apply on reload.
					cfg, engine, err := rf.load()
					if err != nil {
						return nil, err
					}
					snap, err := src.load(ctx)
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
			})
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
	return cmd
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

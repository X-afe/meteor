// SPDX-License-Identifier: MPL-2.0

package cli

import (
	"context"
	"fmt"
	"io"
	"net"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"

	"github.com/X-afe/meteor/orchestrator/internal/adapters/api"
	"github.com/X-afe/meteor/orchestrator/internal/adapters/c2"
	"github.com/X-afe/meteor/orchestrator/internal/adapters/state"
	"github.com/X-afe/meteor/orchestrator/internal/core/ports"
)

// NewServeCmd constructs the `meteor serve` Cobra command.
func NewServeCmd(v *viper.Viper) *cobra.Command {
	return newServeCmd(v)
}

func newServeCmd(v *viper.Viper) *cobra.Command {
	var (
		listenAddr          string
		stateDSN            string
		stateKeyFile        string
		authRequired        bool
		bootstrapAdminUser  string
		bootstrapAdminToken string
		webDir              string
		tlsCert             string
		tlsKey              string
		corsOrigins         []string
	)

	cmd := &cobra.Command{
		Use:   "serve",
		Short: "Start the multi-user METEOR REST and WebSocket API server",
		Long:  "Serve the METEOR v0.2 multi-user REST API, RFC 6455 WebSocket event hub, and optional Web Dashboard over SQLite or PostgreSQL state.",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if !cmd.Flags().Changed("listen") && v.IsSet("serve.listen") {
				listenAddr = v.GetString("serve.listen")
			}
			if !cmd.Flags().Changed("state-dsn") {
				if v.IsSet("serve.state-dsn") && strings.TrimSpace(v.GetString("serve.state-dsn")) != "" {
					stateDSN = v.GetString("serve.state-dsn")
				} else {
					stateDSN = expandHome(v.GetString("state-db"))
				}
			}
			if !cmd.Flags().Changed("state-key-file") && v.IsSet("serve.state-key-file") {
				stateKeyFile = expandHome(v.GetString("serve.state-key-file"))
			}
			if !cmd.Flags().Changed("auth-required") && v.IsSet("serve.auth-required") {
				authRequired = v.GetBool("serve.auth-required")
			}
			if !cmd.Flags().Changed("bootstrap-admin-user") && v.IsSet("serve.bootstrap-admin-user") {
				bootstrapAdminUser = v.GetString("serve.bootstrap-admin-user")
			}
			if !cmd.Flags().Changed("bootstrap-admin-token") && v.IsSet("serve.bootstrap-admin-token") {
				bootstrapAdminToken = v.GetString("serve.bootstrap-admin-token")
			}
			if !cmd.Flags().Changed("web-dir") && v.IsSet("serve.web-dir") {
				webDir = expandHome(v.GetString("serve.web-dir"))
			}
			if !cmd.Flags().Changed("tls-cert") && v.IsSet("serve.tls-cert") {
				tlsCert = expandHome(v.GetString("serve.tls-cert"))
			}
			if !cmd.Flags().Changed("tls-key") && v.IsSet("serve.tls-key") {
				tlsKey = expandHome(v.GetString("serve.tls-key"))
			}
			if !cmd.Flags().Changed("cors-origins") && v.IsSet("serve.cors-origins") {
				corsOrigins = v.GetStringSlice("serve.cors-origins")
			}

			if !authRequired && !isLoopbackListenAddr(listenAddr) {
				return fmt.Errorf("serve: refusing to bind non-loopback address %q without --auth-required=true", listenAddr)
			}

			if !state.IsPostgresDSN(stateDSN) {
				stateDSN = expandHome(stateDSN)
			}
			store, err := state.OpenStore(stateDSN, stateKeyFile)
			if err != nil {
				return err
			}
			if closer, ok := store.(io.Closer); ok {
				defer func() { _ = closer.Close() }()
			}

			baseCtx := cmd.Context()
			if baseCtx == nil {
				baseCtx = context.Background()
			}
			if strings.TrimSpace(bootstrapAdminToken) != "" {
				adminUser, err := api.BootstrapAdmin(baseCtx, store, bootstrapAdminUser, bootstrapAdminToken)
				if err != nil {
					return err
				}
				logVerbose(cmd, v, "bootstrapped admin account %q (%s)", adminUser.Username, adminUser.ID)
			}

			homeDir := expandHome(v.GetString("home-dir"))
			srv, err := api.NewServer(store, api.Config{
				ListenAddr:         listenAddr,
				AuthRequired:       authRequired,
				CORSAllowedOrigins: corsOrigins,
				WebDir:             webDir,
				TLSCertFile:        tlsCert,
				TLSKeyFile:         tlsKey,
				C2Resolver: func(ctx context.Context, rangeID string) ports.AgentC2Port {
					sockPath := ipcSocketPath(homeDir, rangeID)
					if c2.ProbeIPC(ctx, sockPath) {
						return c2.NewIPCClient(sockPath)
					}
					return nil
				},
			})
			if err != nil {
				return err
			}

			sigCtx, stop := signal.NotifyContext(baseCtx, syscall.SIGINT, syscall.SIGTERM)
			defer stop()

			if err := srv.Start(sigCtx); err != nil {
				return err
			}

			scheme := "http"
			if tlsCert != "" {
				scheme = "https"
			}
			_, _ = fmt.Fprintf(
				cmd.OutOrStdout(),
				"METEOR API server listening on %s://%s (state=%s, auth_required=%t)\n",
				scheme,
				srv.Addr(),
				state.StoreMode(store),
				authRequired,
			)

			<-sigCtx.Done()

			shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			return srv.Shutdown(shutdownCtx)
		},
	}

	flags := cmd.Flags()
	flags.StringVar(&listenAddr, "listen", "127.0.0.1:8080", "HTTP/HTTPS listen address")
	flags.StringVar(&stateDSN, "state-dsn", "", "State store DSN (postgres://... or SQLite path; defaults to --state-db)")
	flags.StringVar(&stateKeyFile, "state-key-file", "", "Optional path to 32-byte AES-256-GCM state encryption key")
	flags.BoolVar(&authRequired, "auth-required", false, "Require Bearer token authentication and RBAC enforcement")
	flags.StringVar(&bootstrapAdminUser, "bootstrap-admin-user", "admin", "Username for bootstrapped admin account")
	flags.StringVar(&bootstrapAdminToken, "bootstrap-admin-token", "", "Initial plaintext admin API token to hash and persist on startup")
	flags.StringVar(&webDir, "web-dir", "", "Optional directory containing built Web Dashboard static SPA assets")
	flags.StringVar(&tlsCert, "tls-cert", "", "Optional TLS certificate PEM path (enforces TLS 1.3)")
	flags.StringVar(&tlsKey, "tls-key", "", "Optional TLS private key PEM path (enforces TLS 1.3)")
	flags.StringSliceVar(&corsOrigins, "cors-origins", nil, "Allowed CORS origins (empty enforces strict same-origin)")

	_ = v.BindPFlag("serve.listen", flags.Lookup("listen"))
	_ = v.BindPFlag("serve.state-dsn", flags.Lookup("state-dsn"))
	_ = v.BindPFlag("serve.state-key-file", flags.Lookup("state-key-file"))
	_ = v.BindPFlag("serve.auth-required", flags.Lookup("auth-required"))
	_ = v.BindPFlag("serve.bootstrap-admin-user", flags.Lookup("bootstrap-admin-user"))
	_ = v.BindPFlag("serve.bootstrap-admin-token", flags.Lookup("bootstrap-admin-token"))
	_ = v.BindPFlag("serve.web-dir", flags.Lookup("web-dir"))
	_ = v.BindPFlag("serve.tls-cert", flags.Lookup("tls-cert"))
	_ = v.BindPFlag("serve.tls-key", flags.Lookup("tls-key"))
	_ = v.BindPFlag("serve.cors-origins", flags.Lookup("cors-origins"))

	return cmd
}

func isLoopbackListenAddr(addr string) bool {
	host, _, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

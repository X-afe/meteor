// SPDX-License-Identifier: MPL-2.0

package cli

import (
	"context"
	"fmt"
	"net"
	"os"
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
		authRequired        bool
		bootstrapAdminUser  string
		bootstrapAdminToken string
		webDir              string
		tlsCert             string
		tlsKey              string
		corsOrigins         []string
		allowedHosts        []string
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
			if !cmd.Flags().Changed("allowed-hosts") {
				if rawEnv, ok := os.LookupEnv("METEOR_SERVE_ALLOWED_HOSTS"); ok && rawEnv != "" {
					allowedHosts = splitEnvStringSlice(rawEnv)
				} else if v.IsSet("serve.allowed-hosts") {
					allowedHosts = v.GetStringSlice("serve.allowed-hosts")
				}
			}

			if !authRequired && !isLoopbackListenAddr(listenAddr) {
				return fmt.Errorf("serve: refusing to bind non-loopback address %q without --auth-required=true", listenAddr)
			}

			store, _, closeStore, err := openCLIStateStore(v, []string{"serve.state-dsn"}, []string{"serve.state-key-file"})
			if err != nil {
				return err
			}
			defer closeStore()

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
				AllowedHosts:       allowedHosts,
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

			bridgeMgr := startServeIPCBridge(sigCtx, homeDir, srv, func(format string, args ...any) {
				logVerbose(cmd, v, format, args...)
			})
			defer bridgeMgr.Stop()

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

			bridgeMgr.Stop()
			shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			return srv.Shutdown(shutdownCtx)
		},
	}

	flags := cmd.Flags()
	flags.StringVar(&listenAddr, "listen", "127.0.0.1:8080", "HTTP/HTTPS listen address")
	flags.BoolVar(&authRequired, "auth-required", false, "Require Bearer token authentication and RBAC enforcement")
	flags.StringVar(&bootstrapAdminUser, "bootstrap-admin-user", "admin", "Username for bootstrapped admin account")
	flags.StringVar(&bootstrapAdminToken, "bootstrap-admin-token", "", "Initial plaintext admin API token to hash and persist on startup")
	flags.StringVar(&webDir, "web-dir", "", "Optional directory containing built Web Dashboard static SPA assets")
	flags.StringVar(&tlsCert, "tls-cert", "", "Optional TLS certificate PEM path (enforces TLS 1.3)")
	flags.StringVar(&tlsKey, "tls-key", "", "Optional TLS private key PEM path (enforces TLS 1.3)")
	flags.StringSliceVar(&corsOrigins, "cors-origins", nil, "Allowed CORS origins (empty enforces strict same-origin)")
	flags.StringSliceVar(&allowedHosts, "allowed-hosts", nil, "Allowed Host header hostnames for DNS rebinding protection (in addition to listen address/loopback)")

	_ = v.BindPFlag("serve.listen", flags.Lookup("listen"))
	_ = v.BindPFlag("serve.auth-required", flags.Lookup("auth-required"))
	_ = v.BindPFlag("serve.bootstrap-admin-user", flags.Lookup("bootstrap-admin-user"))
	_ = v.BindPFlag("serve.bootstrap-admin-token", flags.Lookup("bootstrap-admin-token"))
	_ = v.BindPFlag("serve.web-dir", flags.Lookup("web-dir"))
	_ = v.BindPFlag("serve.tls-cert", flags.Lookup("tls-cert"))
	_ = v.BindPFlag("serve.tls-key", flags.Lookup("tls-key"))
	_ = v.BindPFlag("serve.cors-origins", flags.Lookup("cors-origins"))
	_ = v.BindPFlag("serve.allowed-hosts", flags.Lookup("allowed-hosts"))

	return cmd
}

func splitEnvStringSlice(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return []string{raw}
	}
	if strings.Contains(raw, ",") {
		parts := strings.Split(raw, ",")
		out := make([]string, 0, len(parts))
		for _, part := range parts {
			out = append(out, strings.TrimSpace(part))
		}
		return out
	}
	return strings.Fields(raw)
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

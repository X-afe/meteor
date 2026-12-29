// SPDX-License-Identifier: MPL-2.0

package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"

	"github.com/X-afe/meteor/orchestrator/internal/adapters/fakeinet"
)

// NewFakeInetCmd builds the `meteor fakeinet` command tree.
func NewFakeInetCmd(v *viper.Viper) *cobra.Command {
	return newFakeInetCmd(v)
}

func newFakeInetCmd(v *viper.Viper) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "fakeinet",
		Short: "Run the built-in Fake Internet node (INetSim-compatible DNS and HTTP/HTTPS responder)",
	}

	cmd.AddCommand(newFakeInetStartCmd(v))
	return cmd
}

func newFakeInetStartCmd(v *viper.Viper) *cobra.Command {
	var bindIP string
	var allowWildcard bool
	var dnsPort int
	var httpPort int
	var httpsPort int
	var sinkholeIP string
	var sinkholeIPv6 string
	var logFile string
	var configPath string

	cmd := &cobra.Command{
		Use:   "start",
		Short: "Start the air-gapped Fake Internet DNS, HTTP, and HTTPS responders",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var cfg fakeinet.Config
			var err error

			if trimmed := strings.TrimSpace(configPath); trimmed != "" {
				cfg, err = fakeinet.LoadConfigFile(expandHome(trimmed))
				if err != nil {
					return err
				}
			}

			flags := cmd.Flags()
			if cfg.BindIP == "" || flags.Changed("bind") {
				cfg.BindIP = strings.TrimSpace(bindIP)
			}
			if flags.Changed("allow-wildcard") {
				cfg.AllowWildcard = allowWildcard
			}
			if flags.Changed("dns-port") {
				cfg.DNSPort = dnsPort
				cfg.DNS.ListenAddr = ""
			} else if strings.TrimSpace(configPath) == "" {
				cfg.DNSPort = dnsPort
			} else if cfg.DNSPort == 0 && cfg.DNS.ListenAddr == "" {
				cfg.DNSPort = dnsPort
			}

			if flags.Changed("http-port") {
				cfg.HTTPPort = httpPort
				cfg.HTTP.HTTPAddr = ""
			} else if strings.TrimSpace(configPath) == "" {
				cfg.HTTPPort = httpPort
			} else if cfg.HTTPPort == 0 && cfg.HTTP.HTTPAddr == "" {
				cfg.HTTPPort = httpPort
			}

			if flags.Changed("https-port") {
				cfg.HTTPSPort = httpsPort
				cfg.HTTP.HTTPSAddr = ""
			} else if strings.TrimSpace(configPath) == "" {
				cfg.HTTPSPort = httpsPort
			} else if cfg.HTTPSPort == 0 && cfg.HTTP.HTTPSAddr == "" {
				cfg.HTTPSPort = httpsPort
			}

			if flags.Changed("sinkhole-ip") {
				cfg.SinkholeIP = strings.TrimSpace(sinkholeIP)
				cfg.DNS.DefaultIPv4 = cfg.SinkholeIP
			}
			if flags.Changed("sinkhole-ipv6") {
				cfg.SinkholeIPv6 = strings.TrimSpace(sinkholeIPv6)
				cfg.DNS.DefaultIPv6 = cfg.SinkholeIPv6
			}
			if flags.Changed("log-file") {
				cfg.LogFile = expandHome(strings.TrimSpace(logFile))
			} else if cfg.LogFile != "" {
				cfg.LogFile = expandHome(strings.TrimSpace(cfg.LogFile))
			}

			var outMu sync.Mutex
			cfg.OnEvent = func(ev fakeinet.Event) {
				line, marshalErr := json.Marshal(ev)
				if marshalErr != nil {
					return
				}
				line = append(line, '\n')
				outMu.Lock()
				_, _ = cmd.OutOrStdout().Write(line)
				outMu.Unlock()
			}

			srv, err := fakeinet.New(cfg)
			if err != nil {
				return err
			}

			baseCtx := cmd.Context()
			if baseCtx == nil {
				baseCtx = context.Background()
			}
			sigCtx, stop := signal.NotifyContext(baseCtx, os.Interrupt, syscall.SIGTERM)
			defer stop()

			if err := srv.Start(sigCtx); err != nil {
				return err
			}
			defer func() { _ = srv.Close() }()

			logVerbose(cmd, v, "fakeinet started with bind=%s sinkhole=%s", cfg.BindIP, cfg.SinkholeIP)
			_, _ = fmt.Fprintf(
				cmd.ErrOrStderr(),
				"METEOR FakeInternet listening: dns_udp=%s dns_tcp=%s http=%s https=%s\n",
				displayAddr(srv.DNSUDPAddr()),
				displayAddr(srv.DNSTCPAddr()),
				displayAddr(srv.HTTPAddr()),
				displayAddr(srv.HTTPSAddr()),
			)
			if cfg.LogFile != "" {
				_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "Audit JSONL log: %s\n", cfg.LogFile)
			}

			<-sigCtx.Done()

			if err := srv.Close(); err != nil {
				return err
			}
			st := srv.Stats()
			_, _ = fmt.Fprintf(
				cmd.ErrOrStderr(),
				"METEOR FakeInternet stopped: total_events=%d dns=%d http=%d https=%d\n",
				st.TotalEvents,
				st.DNS.TotalQueries,
				st.HTTP.HTTPRequests,
				st.HTTP.HTTPSRequests,
			)
			return nil
		},
	}

	cmd.Flags().StringVar(&bindIP, "bind", "127.0.0.1", "Specific unicast or loopback IP to bind DNS/HTTP/HTTPS listeners")
	cmd.Flags().BoolVar(&allowWildcard, "allow-wildcard", false, "Explicitly permit binding to 0.0.0.0 or ::")
	cmd.Flags().IntVar(&dnsPort, "dns-port", 5353, "UDP/TCP port for RFC 1035 DNS responder (-1 to disable)")
	cmd.Flags().IntVar(&httpPort, "http-port", 8080, "TCP port for HTTP responder (-1 to disable)")
	cmd.Flags().IntVar(&httpsPort, "https-port", 8443, "TCP port for HTTPS responder (-1 to disable)")
	cmd.Flags().StringVar(&sinkholeIP, "sinkhole-ip", "", "Catch-all IPv4 address for unmatched DNS A queries (defaults to --bind)")
	cmd.Flags().StringVar(&sinkholeIPv6, "sinkhole-ipv6", "", "Optional catch-all IPv6 address for unmatched DNS AAAA queries")
	cmd.Flags().StringVar(&logFile, "log-file", "", "Optional JSONL file path for persisting structured DNS/HTTP events")
	cmd.Flags().StringVar(&configPath, "fakeinet-config", "", "Optional YAML or JSON configuration file for custom DNS records and HTTP routes")

	return cmd
}

func displayAddr(addr string) string {
	if strings.TrimSpace(addr) == "" {
		return "disabled"
	}
	return addr
}

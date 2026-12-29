// SPDX-License-Identifier: MPL-2.0

package cli

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"
	"golang.org/x/crypto/ssh"

	"github.com/X-afe/meteor/orchestrator/internal/adapters/hypervisor"
	"github.com/X-afe/meteor/orchestrator/internal/adapters/images"
	"github.com/X-afe/meteor/orchestrator/internal/adapters/pki"
	"github.com/X-afe/meteor/orchestrator/internal/adapters/provisioner"
	"github.com/X-afe/meteor/orchestrator/internal/adapters/staging"
	"github.com/X-afe/meteor/orchestrator/internal/core/config"
	"github.com/X-afe/meteor/orchestrator/internal/core/domain"
	"github.com/X-afe/meteor/orchestrator/internal/core/engine"
	"github.com/X-afe/meteor/orchestrator/internal/core/ports"
)

type imageAssetPreparer struct {
	store         *images.Store
	sshPubKey     string
	adminPassword string
}

func (p *imageAssetPreparer) PrepareNodeAssets(
	ctx context.Context,
	rangeID string,
	node domain.Node,
	networks map[string]domain.Network,
) (engine.NodeAssets, error) {
	golden, err := p.store.Resolve(node.Image)
	if err != nil {
		return engine.NodeAssets{}, err
	}

	overlayPath, err := p.store.CreateOverlay(ctx, rangeID, node.ID, golden.Path)
	if err != nil {
		return engine.NodeAssets{}, err
	}

	seedPath := filepath.Join(p.store.SeedISOsDir(rangeID), node.ID+".iso")
	var isWin bool
	if strings.TrimSpace(golden.OS) != "" {
		isWin = strings.EqualFold(strings.TrimSpace(golden.OS), "windows")
	} else {
		isWin = strings.Contains(strings.ToLower(node.Image), "win")
	}
	if isWin {
		if err := images.BuildWindowsUnattendISOForRange(seedPath, rangeID, node, networks, p.adminPassword); err != nil {
			return engine.NodeAssets{}, err
		}
	} else {
		if err := images.BuildLinuxCloudInitISOForRange(seedPath, rangeID, node, networks, p.sshPubKey); err != nil {
			return engine.NodeAssets{}, err
		}
	}

	virtioPath := ""
	if isWin {
		virtioPath = p.store.ResolveVirtIOWinISO()
	}

	return engine.NodeAssets{
		OS:            golden.OS,
		OverlayQCOW2:  overlayPath,
		SeedISOPath:   seedPath,
		VirtIOISOPath: virtioPath,
		EnableTPM:     node.TPM,
	}, nil
}

func (p *imageAssetPreparer) CleanupRangeAssets(rangeID string) error {
	return p.store.RemoveRangeArtifacts(rangeID)
}

type applyProvisioner struct {
	store            ports.StatePort
	homeDir          string
	sshPrivPEM       []byte
	sshPubKey        string
	adminPassword    string
	adAuthKind       ports.AuthKind
	krbConfigPath    string
	skipProvision    bool
	webhookTLS       bool
	certTTL          time.Duration
	orchestratorAddr string
	orchestratorBind string
	stagingTLS       bool
	timeout          time.Duration
	verboseLog       func(format string, args ...any)
	warnLog          func(format string, args ...any)
	provisionRouter  ports.ProvisionerPort
	onStagingReady   func(ctx context.Context, stagingPort int) func()
}

type orchestratorEndpoint struct {
	AdvertiseAddr string
	BindIP        string
	UseTLS        bool
}

func resolveOrchestratorEndpoint(mgmtBridgeIP, orchestratorAddr, orchestratorBind string, forceStagingTLS bool) (orchestratorEndpoint, error) {
	mgmt := strings.TrimSpace(mgmtBridgeIP)
	adv := strings.TrimSpace(orchestratorAddr)
	bind := strings.TrimSpace(orchestratorBind)

	if adv == "" && bind == "" {
		if mgmt == "" {
			return orchestratorEndpoint{}, fmt.Errorf("topology has no management network bridge IP (set --orchestrator-addr)")
		}
		return orchestratorEndpoint{
			AdvertiseAddr: mgmt,
			BindIP:        mgmt,
			UseTLS:        forceStagingTLS,
		}, nil
	}

	if bind != "" {
		bindAddr, err := netip.ParseAddr(bind)
		if err != nil {
			return orchestratorEndpoint{}, fmt.Errorf("invalid --orchestrator-bind %q: %w", bind, err)
		}
		if bindAddr.IsUnspecified() || bindAddr.IsMulticast() {
			return orchestratorEndpoint{}, fmt.Errorf("invalid --orchestrator-bind %q: wildcard or multicast addresses are forbidden", bind)
		}
		bind = bindAddr.Unmap().String()
	}

	if adv != "" {
		if strings.ContainsAny(adv, " \t\r\n/?#@") || strings.Contains(adv, "://") {
			return orchestratorEndpoint{}, fmt.Errorf("invalid --orchestrator-addr %q: expected IP address or hostname without scheme or path", adv)
		}
		if advAddr, err := netip.ParseAddr(adv); err == nil {
			if advAddr.IsUnspecified() || advAddr.IsMulticast() {
				return orchestratorEndpoint{}, fmt.Errorf("invalid --orchestrator-addr %q: wildcard or multicast addresses are forbidden", adv)
			}
			adv = advAddr.Unmap().String()
			if bind == "" {
				bind = adv
			}
		} else {
			if strings.ContainsAny(adv, ":[]") {
				return orchestratorEndpoint{}, fmt.Errorf("invalid --orchestrator-addr %q: hostname must not include port or brackets", adv)
			}
			if bind == "" {
				return orchestratorEndpoint{}, fmt.Errorf("--orchestrator-addr %q is a hostname and requires --orchestrator-bind <local-ip>", adv)
			}
		}
	} else {
		adv = bind
	}

	useTLS := forceStagingTLS || mgmt == "" || bind != mgmt || adv != mgmt
	return orchestratorEndpoint{
		AdvertiseAddr: adv,
		BindIP:        bind,
		UseTLS:        useTLS,
	}, nil
}

func appendUniqueSANs(ipAddrs []net.IP, dnsNames []string, hosts ...string) ([]net.IP, []string) {
	seenIPs := make(map[string]struct{}, len(ipAddrs))
	for _, ip := range ipAddrs {
		if ip != nil {
			seenIPs[ip.String()] = struct{}{}
		}
	}
	seenDNS := make(map[string]struct{}, len(dnsNames))
	for _, d := range dnsNames {
		if d != "" {
			seenDNS[strings.ToLower(d)] = struct{}{}
		}
	}
	for _, raw := range hosts {
		h := strings.TrimSpace(raw)
		if h == "" {
			continue
		}
		if parsed := net.ParseIP(h); parsed != nil {
			key := parsed.String()
			if _, ok := seenIPs[key]; !ok {
				seenIPs[key] = struct{}{}
				ipAddrs = append(ipAddrs, parsed)
			}
			continue
		}
		key := strings.ToLower(h)
		if _, ok := seenDNS[key]; !ok {
			seenDNS[key] = struct{}{}
			dnsNames = append(dnsNames, h)
		}
	}
	return ipAddrs, dnsNames
}

func formatNonLocalBindError(rangeID string, err error) error {
	return fmt.Errorf(
		"provision range %q: %w; pass --orchestrator-addr <reachable-ip-or-host> (and --orchestrator-bind <local-ip> when using a hostname) for remote hypervisors",
		rangeID,
		err,
	)
}

func (p *applyProvisioner) ProvisionRange(ctx context.Context, rs ports.RangeState) error {
	certTTL := p.certTTL
	if certTTL <= 0 {
		certTTL = pki.DefaultPKITTL
	}
	rangePKI, err := pki.NewRangePKI(rs.RangeID, certTTL)
	if err != nil {
		return err
	}
	if p.verboseLog != nil {
		p.verboseLog("range %q CA valid until %s (ttl=%s)", rs.RangeID, rangePKI.CANotAfter().Format(time.RFC3339), certTTL)
	}
	caCertPEM, caKeyPEM, err := rangePKI.ExportCA()
	if err != nil {
		return err
	}
	tokBytes := make([]byte, 24)
	if _, err := rand.Read(tokBytes); err != nil {
		return fmt.Errorf("generate webhook token: %w", err)
	}

	secrets := domain.RangeSecrets{
		RangeID:              rs.RangeID,
		CACertPEM:            caCertPEM,
		CAKeyPEM:             caKeyPEM,
		WebhookToken:         hex.EncodeToString(tokBytes),
		SSHPrivateKeyPEM:     p.sshPrivPEM,
		SSHPublicKey:         p.sshPubKey,
		WindowsAdminPassword: p.adminPassword,
	}
	if err := p.store.SaveRangeSecrets(ctx, secrets); err != nil {
		return err
	}

	if p.skipProvision {
		p.verboseLog("skipping post-boot provisioning for range %q (--skip-provision)", rs.RangeID)
		return nil
	}

	mgmtBridgeIP := managementBridgeIP(rs.Topology)
	ep, err := resolveOrchestratorEndpoint(mgmtBridgeIP, p.orchestratorAddr, p.orchestratorBind, p.stagingTLS)
	if err != nil {
		return fmt.Errorf("provision range %q: %w", rs.RangeID, err)
	}
	if err := staging.CheckLocalBindIP(ep.BindIP); err != nil {
		if errors.Is(err, staging.ErrNonLocalBindIP) {
			return formatNonLocalBindError(rs.RangeID, err)
		}
		return fmt.Errorf("provision range %q: %w", rs.RangeID, err)
	}

	cache := staging.NewArtifactCache(p.homeDir)
	artifacts, err := cache.List()
	if err != nil {
		return fmt.Errorf("list staging artifact cache %q: %w", cache.Dir(), err)
	}
	opts := staging.ServerOptions{
		BindIP:        ep.BindIP,
		AdvertiseAddr: ep.AdvertiseAddr,
	}
	if ep.UseTLS {
		ipSANs, dnsSANs := appendUniqueSANs(nil, []string{"meteor-staging"}, ep.AdvertiseAddr, ep.BindIP)
		stgCert, certErr := rangePKI.IssueServerCert("meteor-staging", dnsSANs, ipSANs)
		if certErr != nil {
			return fmt.Errorf("issue staging TLS certificate for %q: %w", rs.RangeID, certErr)
		}
		stgTLS, tlsErr := rangePKI.StagingTLSConfig(stgCert)
		if tlsErr != nil {
			return fmt.Errorf("configure staging TLS for %q: %w", rs.RangeID, tlsErr)
		}
		opts.TLSConfig = stgTLS
	}
	srv, err := staging.StartEphemeralServerWithOptions(opts, artifacts)
	if err != nil {
		if errors.Is(err, staging.ErrNonLocalBindIP) {
			return formatNonLocalBindError(rs.RangeID, err)
		}
		return fmt.Errorf("start ephemeral staging on %s: %w", ep.BindIP, err)
	}
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Close(shutCtx)
	}()

	if p.onStagingReady != nil {
		if _, portStr, splitErr := net.SplitHostPort(srv.Addr()); splitErr == nil {
			var stagingPort int
			if _, scanErr := fmt.Sscanf(portStr, "%d", &stagingPort); scanErr == nil && stagingPort > 0 {
				if restore := p.onStagingReady(ctx, stagingPort); restore != nil {
					defer restore()
				}
			}
		}
	}

	router := p.provisionRouter
	if router == nil {
		winAd := provisioner.NewWinRMAdapter()
		winAd.SetHTTPS(true, true)
		defer func() { _ = winAd.Close() }()
		router = provisioner.NewRouter(provisioner.NewSSHAdapter(), winAd)
	}

	if krbCfg, ok := router.(krbConfigurer); ok {
		if strings.TrimSpace(p.krbConfigPath) != "" {
			krbCfg.SetKrbConfigPath(p.krbConfigPath)
		}
		if dcIP := resolveADDCIP(rs.Topology); dcIP != "" {
			krbCfg.SetKrbKDC(resolveADDomain(domain.Node{}, rs.Topology), dcIP)
		}
	}

	adAuthKind := p.adAuthKind
	if adAuthKind == "" {
		adAuthKind = ports.AuthNTLM
	}

	waitTimeout := p.timeout
	if waitTimeout <= 0 {
		waitTimeout = 3 * time.Minute
	}

	imgStore := images.NewStore(p.homeDir)
	for _, node := range orderNodesForProvisioning(rs.Topology.Nodes) {
		ip := nodeManagementIP(node, rs.Topology)
		if ip == "" {
			continue
		}
		isWin := isWindowsNodeWithStore(imgStore, node)
		target := ports.Target{
			NodeID: node.ID,
			Host:   ip,
			OS:     "linux",
			Auth: ports.AuthConfig{
				Kind:       ports.AuthSSHKey,
				Username:   "meteor",
				PrivateKey: p.sshPrivPEM,
			},
		}
		remoteCertDir := "/etc/meteor/certs"
		if isWin {
			target.OS = "windows"
			target.Port = 5986
			target.Auth = ports.AuthConfig{
				Kind:     ports.AuthNTLM,
				Username: "Administrator",
				Password: p.adminPassword,
			}
			remoteCertDir = `C:\ProgramData\meteor\certs`
		}

		p.verboseLog("waiting for %s readiness on %s (%s)", target.OS, node.ID, ip)
		if err := router.WaitReady(ctx, target, waitTimeout); err != nil {
			return fmt.Errorf("provision node %q: %w", node.ID, err)
		}

		if !isWin {
			prepCmd := "sudo install -d -m 0755 /etc/meteor && sudo install -d -o \"$(id -u)\" -g \"$(id -g)\" -m 0750 /etc/meteor/certs"
			if res, prepErr := router.Exec(ctx, target, prepCmd); prepErr != nil || res.ExitCode != 0 {
				return fmt.Errorf("prepare cert directory on %q (exit=%d stderr=%q): %v", node.ID, res.ExitCode, res.Stderr, prepErr)
			}
		}

		nodeIPs := collectNodeIPs(node)
		nodeCert, err := rangePKI.IssueNodeCert(node.ID, nodeIPs)
		if err != nil {
			return fmt.Errorf("issue node cert for %q: %w", node.ID, err)
		}
		if err := pki.DeployNodeCerts(ctx, router, target, nodeCert, remoteCertDir); err != nil {
			return err
		}

		if err := provisionNodeRoles(ctx, router, target, node, rs.Topology, srv, ep.AdvertiseAddr, secrets.WebhookToken, p.webhookTLS, adAuthKind, waitTimeout, p.verboseLog, p.warnLog); err != nil {
			return err
		}
	}
	return nil
}

func stageAndLaunchAgent(
	ctx context.Context,
	prov ports.ProvisionerPort,
	target ports.Target,
	srv *staging.EphemeralServer,
	mgmtBridgeIP string,
	isWindows bool,
) error {
	if isWindows {
		url, err := srv.ArtifactURL("meteor-bot-windows-amd64.exe")
		if err != nil {
			return fmt.Errorf("meteor-bot-windows-amd64.exe not found in staging cache: %w", err)
		}
		expectedSHA, err := srv.ArtifactSHA256("meteor-bot-windows-amd64.exe")
		if err != nil {
			return fmt.Errorf("meteor-bot-windows-amd64.exe sha256 unavailable: %w", err)
		}
		verifyCmd := psVerifySHA256Cmd(`C:\ProgramData\meteor\meteor-bot.exe`, expectedSHA, "meteor-bot-windows-amd64.exe")
		dlCmd := psStagingDownloadCmd(srv, url, `C:\ProgramData\meteor\meteor-bot.exe`)
		c2Endpoint := "https://" + net.JoinHostPort(mgmtBridgeIP, "50051")
		cmd := fmt.Sprintf(
			"powershell -NoProfile -Command \"New-Item -ItemType Directory -Force -Path 'C:\\ProgramData\\meteor' | Out-Null; %s; %s; $p = Start-Process -FilePath 'C:\\ProgramData\\meteor\\meteor-bot.exe' -ArgumentList '--endpoint','%s','--server-name','meteor-core','--ca-cert','C:\\ProgramData\\meteor\\certs\\ca.crt','--client-cert','C:\\ProgramData\\meteor\\certs\\node.crt','--client-key','C:\\ProgramData\\meteor\\certs\\node.key','--agent-id','%s' -RedirectStandardOutput 'C:\\ProgramData\\meteor\\meteor-bot.out.log' -RedirectStandardError 'C:\\ProgramData\\meteor\\meteor-bot.err.log' -WindowStyle Hidden -PassThru; Start-Sleep -Milliseconds 500; if (-not (Get-Process -Id $p.Id -ErrorAction SilentlyContinue)) { if (Test-Path 'C:\\ProgramData\\meteor\\meteor-bot.err.log') { Get-Content 'C:\\ProgramData\\meteor\\meteor-bot.err.log' -Tail 20 | Write-Error }; exit 1 }\"",
			dlCmd, verifyCmd, psSingleQuote(c2Endpoint), psSingleQuote(target.NodeID),
		)
		res, err := prov.Exec(ctx, target, cmd)
		if err != nil || res.ExitCode != 0 {
			return fmt.Errorf("windows stage/launch failed (exit=%d stderr=%q): %v", res.ExitCode, res.Stderr, err)
		}
		return nil
	}

	url, err := srv.ArtifactURL("meteor-bot-linux-amd64")
	if err != nil {
		return fmt.Errorf("meteor-bot-linux-amd64 not found in staging cache: %w", err)
	}
	expectedSHA, err := srv.ArtifactSHA256("meteor-bot-linux-amd64")
	if err != nil {
		return fmt.Errorf("meteor-bot-linux-amd64 sha256 unavailable: %w", err)
	}
	verifyCmd := shVerifySHA256Cmd("/usr/local/bin/meteor-bot", expectedSHA)
	dlCmd := linuxStagingDownloadCmd(srv, url, "/usr/local/bin/meteor-bot")
	endpointURL := "https://" + net.JoinHostPort(mgmtBridgeIP, "50051")
	cmd := fmt.Sprintf(
		"sudo mkdir -p /usr/local/bin /var/log/meteor && sudo chown \"$(id -u):$(id -g)\" /var/log/meteor && sudo chmod 0750 /var/log/meteor && "+
			"if [ -f /etc/meteor/certs/node.key ]; then sudo chown \"$(id -u):$(id -g)\" /etc/meteor/certs/node.key && sudo chmod 0600 /etc/meteor/certs/node.key; fi && "+
			"%s && %s && sudo chmod 0755 /usr/local/bin/meteor-bot && "+
			"if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then "+
			"UNIT=$(printf '[Unit]\\nDescription=METEOR Attack Agent\\nAfter=network-online.target\\n\\n[Service]\\nType=simple\\nUser=%%s\\nGroup=%%s\\nExecStart=/usr/local/bin/meteor-bot --endpoint \"%%s\" --server-name meteor-core --ca-cert /etc/meteor/certs/ca.crt --client-cert /etc/meteor/certs/node.crt --client-key /etc/meteor/certs/node.key --agent-id \"%%s\"\\nStandardOutput=append:/var/log/meteor/meteor-bot.log\\nStandardError=append:/var/log/meteor/meteor-bot.log\\nRestart=on-failure\\n\\n[Install]\\nWantedBy=multi-user.target\\n' \"$(id -un)\" \"$(id -gn)\" %s %s); "+
			"printf '%%s' \"$UNIT\" | sudo tee /etc/systemd/system/meteor-bot.service >/dev/null && sudo systemctl daemon-reload && sudo systemctl enable --now meteor-bot.service && sleep 0.5 && (sudo systemctl is-active --quiet meteor-bot.service || { sudo tail -n 20 /var/log/meteor/meteor-bot.log >&2; exit 1; }); "+
			"else nohup /usr/local/bin/meteor-bot --endpoint %s --server-name meteor-core --ca-cert /etc/meteor/certs/ca.crt --client-cert /etc/meteor/certs/node.crt --client-key /etc/meteor/certs/node.key --agent-id %s >/var/log/meteor/meteor-bot.log 2>&1 </dev/null & pid=$!; sleep 0.5; kill -0 \"$pid\"; fi",
		dlCmd,
		verifyCmd,
		shQuote(endpointURL),
		shQuote(target.NodeID),
		shQuote(endpointURL),
		shQuote(target.NodeID),
	)
	res, err := prov.Exec(ctx, target, cmd)
	if err != nil || res.ExitCode != 0 {
		return fmt.Errorf("linux stage/launch failed (exit=%d stderr=%q): %v", res.ExitCode, res.Stderr, err)
	}
	return nil
}

type nwFilterUpdater interface {
	UpdateManagementNWFilter(ctx context.Context, rangeID string, net domain.Network, allowPorts []int) error
}

func buildHypervisorConfig(v *viper.Viper, homeDir string, allowPorts []int) hypervisor.ProviderConfig {
	hvType := ""
	if v != nil {
		hvType = strings.TrimSpace(v.GetString("hypervisor.type"))
		if hvType == "" {
			hvType = strings.TrimSpace(v.GetString("hypervisor"))
		}
	}
	if hvType == "" {
		hvType = hypervisor.ProviderLibvirt
	}

	imgStore := images.NewStore(homeDir)
	sock := ""
	if v != nil {
		sock = strings.TrimSpace(v.GetString("libvirt-socket"))
		if sock == "" {
			sock = strings.TrimSpace(v.GetString("hypervisor.libvirt.socket_path"))
		}
	}

	cfg := hypervisor.ProviderConfig{
		Type: hvType,
		Libvirt: hypervisor.LibvirtConfig{
			SocketPath:     sock,
			VirtIOISOPath:  imgStore.ResolveVirtIOWinISO(),
			HostAllowPorts: append([]int(nil), allowPorts...),
		},
	}

	if v == nil {
		return cfg
	}

	cfg.Proxmox = hypervisor.ProxmoxConfig{
		Endpoint:           strings.TrimSpace(v.GetString("hypervisor.proxmox.endpoint")),
		Node:               strings.TrimSpace(v.GetString("hypervisor.proxmox.node")),
		User:               strings.TrimSpace(v.GetString("hypervisor.proxmox.user")),
		TokenID:            strings.TrimSpace(v.GetString("hypervisor.proxmox.token_id")),
		TokenSecret:        strings.TrimSpace(v.GetString("hypervisor.proxmox.token_secret")),
		Storage:            strings.TrimSpace(v.GetString("hypervisor.proxmox.storage")),
		ISOStorage:         strings.TrimSpace(v.GetString("hypervisor.proxmox.iso_storage")),
		SDNZone:            strings.TrimSpace(v.GetString("hypervisor.proxmox.sdn_zone")),
		DefaultBridge:      strings.TrimSpace(v.GetString("hypervisor.proxmox.default_bridge")),
		TemplateVMIDs:      viperStringIntMap(v, "hypervisor.proxmox.template_vmids"),
		VMIDMin:            v.GetInt("hypervisor.proxmox.vmid_min"),
		VMIDMax:            v.GetInt("hypervisor.proxmox.vmid_max"),
		CACertPath:         expandHome(strings.TrimSpace(v.GetString("hypervisor.proxmox.ca_cert_path"))),
		InsecureSkipVerify: v.GetBool("hypervisor.proxmox.insecure_skip_verify"),
		RequestTimeout:     v.GetDuration("hypervisor.proxmox.request_timeout"),
		TaskPollInterval:   v.GetDuration("hypervisor.proxmox.task_poll_interval"),
		TaskTimeout:        v.GetDuration("hypervisor.proxmox.task_timeout"),
	}

	cfg.VMware = hypervisor.VMwareConfig{
		Endpoint:           strings.TrimSpace(v.GetString("hypervisor.vmware.endpoint")),
		Username:           strings.TrimSpace(v.GetString("hypervisor.vmware.username")),
		Password:           v.GetString("hypervisor.vmware.password"),
		Datacenter:         strings.TrimSpace(v.GetString("hypervisor.vmware.datacenter")),
		Cluster:            strings.TrimSpace(v.GetString("hypervisor.vmware.cluster")),
		ResourcePool:       strings.TrimSpace(v.GetString("hypervisor.vmware.resource_pool")),
		Folder:             strings.TrimSpace(v.GetString("hypervisor.vmware.folder")),
		Datastore:          strings.TrimSpace(v.GetString("hypervisor.vmware.datastore")),
		DistributedSwitch:  strings.TrimSpace(v.GetString("hypervisor.vmware.distributed_switch")),
		CACertPath:         expandHome(strings.TrimSpace(v.GetString("hypervisor.vmware.ca_cert_path"))),
		InsecureSkipVerify: v.GetBool("hypervisor.vmware.insecure_skip_verify"),
		RequestTimeout:     v.GetDuration("hypervisor.vmware.request_timeout"),
		StopPollInterval:   v.GetDuration("hypervisor.vmware.stop_poll_interval"),
		StopTimeout:        v.GetDuration("hypervisor.vmware.stop_timeout"),
	}

	workDir := strings.TrimSpace(v.GetString("hypervisor.opentofu.work_dir"))
	if workDir != "" {
		workDir = expandHome(workDir)
	}
	cfg.OpenTofu = hypervisor.OpenTofuConfig{
		CloudProvider:  strings.TrimSpace(v.GetString("hypervisor.opentofu.cloud_provider")),
		Binary:         strings.TrimSpace(v.GetString("hypervisor.opentofu.binary")),
		WorkDir:        workDir,
		Region:         strings.TrimSpace(v.GetString("hypervisor.opentofu.region")),
		ProjectID:      strings.TrimSpace(v.GetString("hypervisor.opentofu.project_id")),
		Zone:           strings.TrimSpace(v.GetString("hypervisor.opentofu.zone")),
		SubscriptionID: strings.TrimSpace(v.GetString("hypervisor.opentofu.subscription_id")),
		ResourceGroup:  strings.TrimSpace(v.GetString("hypervisor.opentofu.resource_group")),
		VPCCIDR:        strings.TrimSpace(v.GetString("hypervisor.opentofu.vpc_cidr")),
		DefaultImage:   strings.TrimSpace(v.GetString("hypervisor.opentofu.default_image")),
		ImageMap:       v.GetStringMapString("hypervisor.opentofu.image_map"),
		Env:            v.GetStringSlice("hypervisor.opentofu.env"),
	}

	return cfg
}

func viperStringIntMap(v *viper.Viper, key string) map[string]int {
	raw := v.GetStringMap(key)
	if len(raw) == 0 {
		return nil
	}
	out := make(map[string]int, len(raw))
	for k, val := range raw {
		switch n := val.(type) {
		case int:
			out[k] = n
		case int64:
			out[k] = int(n)
		case float64:
			out[k] = int(n)
		case string:
			if parsed, err := strconv.Atoi(strings.TrimSpace(n)); err == nil {
				out[k] = parsed
			}
		}
	}
	return out
}

func openRangeEngine(ctx context.Context, v *viper.Viper) (*engine.RangeEngine, ports.StatePort, func(), error) {
	homeDir := expandHome(v.GetString("home-dir"))

	store, _, closeStore, err := openCLIStateStore(v, nil, nil)
	if err != nil {
		return nil, nil, nil, err
	}

	hvCfg := buildHypervisorConfig(v, homeDir, nil)
	hv, err := hypervisor.NewHypervisor(ctx, hvCfg)
	if err != nil {
		closeStore()
		return nil, nil, nil, err
	}

	imgStore := images.NewStore(homeDir)
	eng := engine.NewRangeEngine(hv, store, &imageAssetPreparer{store: imgStore})
	cleanup := func() {
		if closer, ok := hv.(io.Closer); ok {
			_ = closer.Close()
		}
		closeStore()
	}
	return eng, store, cleanup, nil
}

func newApplyCmd(v *viper.Viper) *cobra.Command {
	var topologyPath string
	var fileAlias string
	var sshPubKey string
	var sshPrivKeyPath string
	var adminPassword string
	var adAuth string
	var krbConfigPath string
	var skipProvision bool
	var webhookTLS bool
	var certTTL time.Duration
	var orchestratorAddr string
	var orchestratorBind string
	var stagingTLS bool
	var provisionTimeout time.Duration
	var owner string

	cmd := &cobra.Command{
		Use:   "apply",
		Short: "Deploy isolated lab topology, networks, overlays, VMs, PKI, and provisioning",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			path := strings.TrimSpace(topologyPath)
			if path == "" {
				path = strings.TrimSpace(fileAlias)
			}
			if path == "" {
				return fmt.Errorf("--topology (-t) is required")
			}

			resolvedADAuth := strings.TrimSpace(adAuth)
			if !cmd.Flags().Changed("ad-auth") {
				if cfgAuth := strings.TrimSpace(v.GetString("apply.ad-auth")); cfgAuth != "" {
					resolvedADAuth = cfgAuth
				}
			}
			adAuthKind, err := parseADAuthKind(resolvedADAuth)
			if err != nil {
				return err
			}

			resolvedKrbConf := strings.TrimSpace(krbConfigPath)
			if !cmd.Flags().Changed("krb5-conf") {
				if cfgKrb := strings.TrimSpace(v.GetString("apply.krb5-conf")); cfgKrb != "" {
					resolvedKrbConf = cfgKrb
				}
			}
			if resolvedKrbConf != "" {
				resolvedKrbConf = expandHome(resolvedKrbConf)
			}

			resolvedOwner := strings.TrimSpace(owner)
			if !cmd.Flags().Changed("owner") {
				if cfgOwner := strings.TrimSpace(v.GetString("apply.owner")); cfgOwner != "" {
					resolvedOwner = cfgOwner
				}
			}

			resolvedCertTTL := certTTL
			if !cmd.Flags().Changed("cert-ttl") && v.IsSet("apply.cert-ttl") {
				resolvedCertTTL = v.GetDuration("apply.cert-ttl")
			}
			if err := pki.ValidatePKITTL(resolvedCertTTL); err != nil {
				return fmt.Errorf("invalid --cert-ttl: %w", err)
			}

			resolvedOrchAddr := strings.TrimSpace(orchestratorAddr)
			if !cmd.Flags().Changed("orchestrator-addr") {
				if cfgAddr := strings.TrimSpace(v.GetString("apply.orchestrator-addr")); cfgAddr != "" {
					resolvedOrchAddr = cfgAddr
				} else if cfgAddr := strings.TrimSpace(v.GetString("orchestrator.addr")); cfgAddr != "" {
					resolvedOrchAddr = cfgAddr
				}
			}

			resolvedOrchBind := strings.TrimSpace(orchestratorBind)
			if !cmd.Flags().Changed("orchestrator-bind") {
				if cfgBind := strings.TrimSpace(v.GetString("apply.orchestrator-bind")); cfgBind != "" {
					resolvedOrchBind = cfgBind
				} else if cfgBind := strings.TrimSpace(v.GetString("orchestrator.bind")); cfgBind != "" {
					resolvedOrchBind = cfgBind
				}
			}

			resolvedStagingTLS := stagingTLS
			if !cmd.Flags().Changed("staging-tls") && v.IsSet("apply.staging-tls") {
				resolvedStagingTLS = v.GetBool("apply.staging-tls")
			}

			topo, err := config.LoadTopology(path)
			if err != nil {
				return err
			}

			rangeID := sanitizeRangeIDForCLI(topo.Metadata.Name)
			mgmtIP := managementBridgeIP(topo)
			explicitOrchOverride := resolvedOrchAddr != "" || resolvedOrchBind != ""
			var orchEP orchestratorEndpoint
			if !skipProvision || explicitOrchOverride {
				orchEP, err = resolveOrchestratorEndpoint(mgmtIP, resolvedOrchAddr, resolvedOrchBind, resolvedStagingTLS)
				if err != nil {
					return err
				}
			}

			sshPrivPEM, resolvedPubKey, err := resolveSSHKeypair(sshPubKey, sshPrivKeyPath, skipProvision)
			if err != nil {
				return err
			}

			resolvedPass := strings.TrimSpace(adminPassword)
			if resolvedPass == "" {
				resolvedPass, err = images.GenerateRandomPassword()
				if err != nil {
					return err
				}
			}

			homeDir := expandHome(v.GetString("home-dir"))

			baseAllowPorts := baseHostAllowPorts(topo)
			hvCfg := buildHypervisorConfig(v, homeDir, baseAllowPorts)
			if !skipProvision && (!strings.EqualFold(hvCfg.Type, hypervisor.ProviderLibvirt) || (explicitOrchOverride && orchEP.BindIP != mgmtIP)) {
				if err := staging.CheckLocalBindIP(orchEP.BindIP); err != nil {
					if errors.Is(err, staging.ErrNonLocalBindIP) {
						return formatNonLocalBindError(rangeID, err)
					}
					return err
				}
			}

			store, _, closeStore, err := openCLIStateStore(v, nil, nil)
			if err != nil {
				return err
			}
			defer closeStore()

			var ownerUserID string
			if resolvedOwner != "" {
				ownerUser, err := resolveRangeOwnerID(cmd.Context(), store, resolvedOwner)
				if err != nil {
					return err
				}
				ownerUserID = ownerUser.ID
			}

			hv, err := hypervisor.NewHypervisor(cmd.Context(), hvCfg)
			if err != nil {
				return err
			}
			if closer, ok := hv.(io.Closer); ok {
				defer func() { _ = closer.Close() }()
			}

			imgStore := images.NewStore(homeDir)

			eng := engine.NewRangeEngine(hv, store, &imageAssetPreparer{
				store:         imgStore,
				sshPubKey:     resolvedPubKey,
				adminPassword: resolvedPass,
			})
			eng.SetOwner(ownerUserID)
			if explicitOrchOverride {
				eng.SetOrchestratorAddress(orchEP.AdvertiseAddr, orchEP.BindIP)
			}
			if report, recErr := eng.Reconcile(cmd.Context()); recErr != nil {
				logWarn(cmd, "startup reconcile failed: %v", recErr)
			} else if len(report.OrphanDomains) > 0 || len(report.OrphanNetworks) > 0 || len(report.MissingDomains) > 0 || len(report.MissingNetworks) > 0 {
				logWarn(cmd, "startup reconcile: missing_vms=%d missing_nets=%d orphan_vms=%d orphan_nets=%d",
					len(report.MissingDomains), len(report.MissingNetworks), len(report.OrphanDomains), len(report.OrphanNetworks))
			}

			var onStagingReady func(ctx context.Context, stagingPort int) func()
			if nwUpdater, ok := hv.(nwFilterUpdater); ok {
				onStagingReady = func(ctx context.Context, stagingPort int) func() {
					withStaging := append(append([]int(nil), baseAllowPorts...), stagingPort)
					for _, n := range topo.Networks {
						if n.Management {
							if err := nwUpdater.UpdateManagementNWFilter(ctx, sanitizeRangeIDForCLI(topo.Metadata.Name), n, withStaging); err != nil {
								logVerbose(cmd, v, "warning: failed to open staging port %d in nwfilter for %q: %v", stagingPort, n.Name, err)
							}
						}
					}
					return func() {
						restoreCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
						defer cancel()
						for _, n := range topo.Networks {
							if n.Management {
								_ = nwUpdater.UpdateManagementNWFilter(restoreCtx, sanitizeRangeIDForCLI(topo.Metadata.Name), n, baseAllowPorts)
							}
						}
					}
				}
			}

			eng.SetProvisioner(&applyProvisioner{
				store:            store,
				homeDir:          homeDir,
				sshPrivPEM:       sshPrivPEM,
				sshPubKey:        resolvedPubKey,
				adminPassword:    resolvedPass,
				adAuthKind:       adAuthKind,
				krbConfigPath:    resolvedKrbConf,
				skipProvision:    skipProvision,
				webhookTLS:       webhookTLS,
				certTTL:          resolvedCertTTL,
				orchestratorAddr: resolvedOrchAddr,
				orchestratorBind: resolvedOrchBind,
				stagingTLS:       resolvedStagingTLS,
				timeout:          provisionTimeout,
				verboseLog: func(format string, args ...any) {
					logVerbose(cmd, v, format, args...)
				},
				warnLog: func(format string, args ...any) {
					logWarn(cmd, format, args...)
				},
				onStagingReady: onStagingReady,
			})

			rs, err := eng.Apply(cmd.Context(), topo)
			if err != nil {
				return formatApplyError(sanitizeRangeIDForCLI(topo.Metadata.Name), err)
			}

			_, err = fmt.Fprintf(
				cmd.OutOrStdout(),
				"Applied range %q (status=%s, vms=%d)\n",
				rs.RangeID,
				rs.Status,
				len(rs.Handles),
			)
			return err
		},
	}

	cmd.Flags().StringVarP(&topologyPath, "topology", "t", "", "Path to topology.yaml")
	cmd.Flags().StringVarP(&fileAlias, "file", "f", "", "Deprecated alias for --topology")
	_ = cmd.Flags().MarkHidden("file")
	cmd.Flags().StringVar(&sshPubKey, "ssh-pubkey", "", "SSH public key for Linux cloud-init (auto-generated if omitted)")
	cmd.Flags().StringVar(&sshPrivKeyPath, "ssh-privkey", "", "Path to SSH private key matching --ssh-pubkey for Linux provisioning")
	cmd.Flags().StringVar(&adminPassword, "admin-password", "", "Windows Administrator password for autounattend/WinRM (random if omitted)")
	cmd.Flags().StringVar(&adAuth, "ad-auth", "ntlm", "Post-promotion Active Directory WinRM auth mechanism (ntlm or kerberos)")
	cmd.Flags().StringVar(&krbConfigPath, "krb5-conf", "", "Optional krb5.conf path for Kerberos WinRM sessions (auto-generated from range ad-dc if omitted)")
	cmd.Flags().BoolVar(&skipProvision, "skip-provision", false, "Skip waiting for SSH/WinRM provisioning after starting VMs")
	cmd.Flags().BoolVar(&webhookTLS, "webhook-tls", false, "Configure SIEM webhook integration URLs to use HTTPS/TLS 1.3 regardless of port")
	cmd.Flags().DurationVar(&certTTL, "cert-ttl", pki.DefaultPKITTL, "Lifetime for the ephemeral range Root CA and node certificates (5m..720h)")
	cmd.Flags().StringVar(&orchestratorAddr, "orchestrator-addr", "", "IP or hostname reachable by guests for staging, C2 (50051), and SIEM webhooks")
	cmd.Flags().StringVar(&orchestratorBind, "orchestrator-bind", "", "Local interface IP to bind staging/control-plane listeners (defaults to --orchestrator-addr if IP, or management bridge IP)")
	cmd.Flags().BoolVar(&stagingTLS, "staging-tls", false, "Force TLS 1.3 on ephemeral artifact staging even on a local management bridge")
	cmd.Flags().DurationVar(&provisionTimeout, "provision-timeout", 3*time.Minute, "Maximum time to wait for each VM SSH/WinRM endpoint")
	cmd.Flags().StringVar(&owner, "owner", "", "Optional RBAC username or user ID owning the deployed range")

	return cmd
}

func formatApplyError(rangeID string, err error) error {
	if errors.Is(err, engine.ErrRangeExists) {
		return fmt.Errorf("%w; run `meteor destroy --range %s` first", err, rangeID)
	}
	return err
}

func parseADAuthKind(raw string) (ports.AuthKind, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "ntlm":
		return ports.AuthNTLM, nil
	case "kerberos", "krb5":
		return ports.AuthKerberos, nil
	default:
		return "", fmt.Errorf("invalid --ad-auth %q: expected ntlm or kerberos", raw)
	}
}

func newStopCmd(v *viper.Viper) *cobra.Command {
	var rangeID string

	cmd := &cobra.Command{
		Use:   "stop",
		Short: "Pause/shut down running range VMs cleanly",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			eng, _, cleanup, err := openRangeEngine(cmd.Context(), v)
			if err != nil {
				return err
			}
			defer cleanup()

			rs, err := eng.Stop(cmd.Context(), rangeID)
			if err != nil {
				return err
			}

			_, err = fmt.Fprintf(
				cmd.OutOrStdout(),
				"Stopped range %q (status=%s, vms=%d)\n",
				rs.RangeID,
				rs.Status,
				len(rs.Handles),
			)
			return err
		},
	}

	cmd.Flags().StringVar(&rangeID, "range", "", "Target range ID")
	_ = cmd.MarkFlagRequired("range")

	return cmd
}

func newDestroyCmd(v *viper.Viper) *cobra.Command {
	var rangeID string

	cmd := &cobra.Command{
		Use:   "destroy",
		Short: "Tear down range VMs, overlays, networks, and persisted state",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			eng, _, cleanup, err := openRangeEngine(cmd.Context(), v)
			if err != nil {
				return err
			}
			defer cleanup()

			if err := eng.Destroy(cmd.Context(), rangeID); err != nil {
				return err
			}

			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Destroyed range %q\n", rangeID)
			return err
		},
	}

	cmd.Flags().StringVar(&rangeID, "range", "", "Target range ID")
	_ = cmd.MarkFlagRequired("range")

	return cmd
}

func resolveSSHKeypair(sshPubKey, sshPrivKeyPath string, skipProvision bool) ([]byte, string, error) {
	pub := strings.TrimSpace(sshPubKey)
	privPath := strings.TrimSpace(sshPrivKeyPath)
	if privPath != "" {
		privPEM, err := os.ReadFile(expandHome(privPath))
		if err != nil {
			return nil, "", fmt.Errorf("read --ssh-privkey %q: %w", privPath, err)
		}
		signer, err := ssh.ParsePrivateKey(privPEM)
		if err != nil {
			return nil, "", fmt.Errorf("parse --ssh-privkey %q: %w", privPath, err)
		}
		if pub == "" {
			pub = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))
		}
		return privPEM, pub, nil
	}
	if pub != "" {
		if !skipProvision {
			return nil, "", fmt.Errorf("--ssh-pubkey requires --ssh-privkey for SSH provisioning (or pass --skip-provision)")
		}
		return nil, pub, nil
	}
	return generateEphemeralSSHKeypair()
}

func generateEphemeralSSHKeypair() ([]byte, string, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, "", fmt.Errorf("generate ephemeral ssh keypair: %w", err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		return nil, "", fmt.Errorf("marshal ephemeral ssh private key: %w", err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		return nil, "", fmt.Errorf("encode ephemeral ssh public key: %w", err)
	}
	pubLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))
	return pem.EncodeToMemory(block), pubLine, nil
}

func managementBridgeIP(topo domain.Topology) string {
	for _, n := range topo.Networks {
		if !n.Management {
			continue
		}
		prefix, err := netip.ParsePrefix(n.CIDR)
		if err != nil {
			continue
		}
		gw := prefix.Masked().Addr().Next()
		if prefix.Contains(gw) {
			return gw.String()
		}
	}
	return ""
}

func nodeManagementIP(node domain.Node, topo domain.Topology) string {
	mgmtName := ""
	for _, n := range topo.Networks {
		if n.Management {
			mgmtName = n.Name
			break
		}
	}
	for _, iface := range node.Interfaces {
		if iface.Network == mgmtName && iface.IP != "" {
			return iface.IP
		}
	}
	if len(node.Interfaces) > 0 {
		return node.Interfaces[0].IP
	}
	return ""
}

func collectNodeIPs(node domain.Node) []net.IP {
	ips := make([]net.IP, 0, len(node.Interfaces))
	for _, iface := range node.Interfaces {
		if parsed := net.ParseIP(iface.IP); parsed != nil {
			ips = append(ips, parsed)
		}
	}
	return ips
}

func isWindowsNodeWithStore(store *images.Store, node domain.Node) bool {
	if store != nil {
		if golden, err := store.Resolve(node.Image); err == nil && strings.TrimSpace(golden.OS) != "" {
			return strings.EqualFold(strings.TrimSpace(golden.OS), "windows")
		}
	}
	return isWindowsNode(node)
}

func isWindowsNode(node domain.Node) bool {
	return strings.Contains(strings.ToLower(node.Image), "win")
}

func baseHostAllowPorts(topo domain.Topology) []int {
	whPort := topo.Telemetry.WebhookPort
	if whPort <= 0 {
		whPort = 8443
	}
	return []int{50051, whPort}
}

func sanitizeRangeIDForCLI(name string) string {
	lower := strings.ToLower(strings.TrimSpace(name))
	var b strings.Builder
	lastDash := false
	for _, r := range lower {
		isAlnum := (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9')
		if isAlnum {
			b.WriteRune(r)
			lastDash = false
		} else if !lastDash && b.Len() > 0 {
			b.WriteByte('-')
			lastDash = true
		}
	}
	return strings.TrimRight(b.String(), "-")
}

func nodeHasRole(node domain.Node, role string) bool {
	for _, r := range node.Roles {
		if strings.EqualFold(r, role) {
			return true
		}
	}
	return false
}

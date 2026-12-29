// SPDX-License-Identifier: MPL-2.0

package cli

import (
	"context"
	"encoding/base64"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/X-afe/meteor/orchestrator/internal/adapters/staging"
	"github.com/X-afe/meteor/orchestrator/internal/core/domain"
	"github.com/X-afe/meteor/orchestrator/internal/core/ports"
)

type postRebootAuthSwitcher interface {
	SetPostRebootAuth(targetID string, auth ports.AuthConfig) error
}

type krbConfigurer interface {
	SetKrbConfigPath(path string)
	SetKrbKDC(realm, kdcAddr string)
}

func orderNodesForProvisioning(nodes []domain.Node) []domain.Node {
	ordered := make([]domain.Node, 0, len(nodes))
	bucket := func(pred func(domain.Node) bool) {
		for _, n := range nodes {
			if pred(n) {
				ordered = append(ordered, n)
			}
		}
	}
	bucket(func(n domain.Node) bool { return nodeHasRole(n, "siem-wazuh") })
	bucket(func(n domain.Node) bool {
		return !nodeHasRole(n, "siem-wazuh") && nodeHasRole(n, "fake-internet")
	})
	bucket(func(n domain.Node) bool {
		return !nodeHasRole(n, "siem-wazuh") && !nodeHasRole(n, "fake-internet") &&
			(nodeHasRole(n, "ad-dc") || nodeHasRole(n, "domain-controller"))
	})
	bucket(func(n domain.Node) bool {
		return !nodeHasRole(n, "siem-wazuh") && !nodeHasRole(n, "fake-internet") &&
			!nodeHasRole(n, "ad-dc") && !nodeHasRole(n, "domain-controller") &&
			(nodeHasRole(n, "ad-member") || nodeHasRole(n, "domain-member"))
	})
	bucket(func(n domain.Node) bool {
		return !nodeHasRole(n, "siem-wazuh") && !nodeHasRole(n, "fake-internet") &&
			!nodeHasRole(n, "ad-dc") && !nodeHasRole(n, "domain-controller") &&
			!nodeHasRole(n, "ad-member") && !nodeHasRole(n, "domain-member")
	})
	return ordered
}

func resolveADDCIP(topo domain.Topology) string {
	for _, n := range topo.Nodes {
		if nodeHasRole(n, "ad-dc") || nodeHasRole(n, "domain-controller") {
			if ip := nodeManagementIP(n, topo); ip != "" {
				return ip
			}
		}
	}
	return ""
}

func resolveADDomain(node domain.Node, topo domain.Topology) string {
	if dom := strings.TrimSpace(node.ADDomain); dom != "" {
		return dom
	}
	for _, n := range topo.Nodes {
		if nodeHasRole(n, "ad-dc") || nodeHasRole(n, "domain-controller") {
			if dom := strings.TrimSpace(n.ADDomain); dom != "" {
				return dom
			}
		}
	}
	return "meteor.local"
}

func resolveWazuhManagerIP(topo domain.Topology) string {
	for _, n := range topo.Nodes {
		if nodeHasRole(n, "siem-wazuh") {
			if ip := nodeManagementIP(n, topo); ip != "" {
				return ip
			}
		}
	}
	return ""
}

func resolveWebhookTLS(topo domain.Topology, forceTLS bool) bool {
	if forceTLS {
		return true
	}
	if topo.Telemetry.WebhookTLS != nil {
		return *topo.Telemetry.WebhookTLS
	}
	whPort := topo.Telemetry.WebhookPort
	if whPort <= 0 {
		whPort = 8443
	}
	return whPort == 8443
}

func provisionNodeRoles(
	ctx context.Context,
	prov ports.ProvisionerPort,
	target ports.Target,
	node domain.Node,
	topo domain.Topology,
	srv *staging.EphemeralServer,
	mgmtBridgeIP string,
	webhookToken string,
	forceWebhookTLS bool,
	adAuthKind ports.AuthKind,
	waitTimeout time.Duration,
	verboseLog func(format string, args ...any),
	warnLog func(format string, args ...any),
) error {
	if verboseLog == nil {
		verboseLog = func(string, ...any) {}
	}
	if warnLog == nil {
		warnLog = verboseLog
	}
	isWin := target.OS == "windows"
	if isWin && (nodeHasRole(node, "ad-dc") || nodeHasRole(node, "domain-controller")) {
		adDomain := resolveADDomain(node, topo)
		if err := provisionADRole(ctx, prov, target, srv, "ad-dc-setup.ps1", "", adDomain, adAuthKind, waitTimeout, warnLog); err != nil {
			return fmt.Errorf("provision ad-dc on %q: %w", node.ID, err)
		}
	}
	if isWin && (nodeHasRole(node, "ad-member") || nodeHasRole(node, "domain-member")) {
		dcIP := resolveADDCIP(topo)
		adDomain := resolveADDomain(node, topo)
		if err := provisionADRole(ctx, prov, target, srv, "ad-member-join.ps1", dcIP, adDomain, adAuthKind, waitTimeout, warnLog); err != nil {
			return fmt.Errorf("provision ad-member on %q: %w", node.ID, err)
		}
	}
	if nodeHasRole(node, "fake-internet") && !isWin {
		if err := provisionFakeInternet(ctx, prov, target, node, topo, srv, warnLog); err != nil {
			return fmt.Errorf("provision fake-internet on %q: %w", node.ID, err)
		}
	}
	if nodeHasRole(node, "meteor-bot") {
		if err := stageAndLaunchAgent(ctx, prov, target, srv, mgmtBridgeIP, isWin); err != nil {
			return fmt.Errorf("stage meteor-bot on %q: %w", node.ID, err)
		}
	}
	if nodeHasRole(node, "siem-wazuh") {
		if err := provisionWazuhManager(ctx, prov, target, srv, topo, mgmtBridgeIP, webhookToken, forceWebhookTLS, warnLog); err != nil {
			return fmt.Errorf("provision siem-wazuh on %q: %w", node.ID, err)
		}
	}
	if nodeHasRole(node, "wazuh-agent") {
		wazuhIP := resolveWazuhManagerIP(topo)
		if err := provisionWazuhAgent(ctx, prov, target, srv, wazuhIP, isWin, waitTimeout, verboseLog, warnLog); err != nil {
			return fmt.Errorf("provision wazuh-agent on %q: %w", node.ID, err)
		}
	}
	if isWin && nodeHasRole(node, "sysmon") {
		if err := provisionSysmon(ctx, prov, target, srv, warnLog); err != nil {
			return fmt.Errorf("provision sysmon on %q: %w", node.ID, err)
		}
	}
	return nil
}

func provisionADRole(
	ctx context.Context,
	prov ports.ProvisionerPort,
	target ports.Target,
	srv *staging.EphemeralServer,
	scriptName string,
	dcIP string,
	adDomain string,
	adAuthKind ports.AuthKind,
	waitTimeout time.Duration,
	warnLog func(format string, args ...any),
) error {
	url, err := srv.ArtifactURL(scriptName)
	if err != nil {
		warnLog("%s not staged in artifact cache; skipping AD provisioning on %q", scriptName, target.NodeID)
		return nil
	}
	expectedSHA, err := srv.ArtifactSHA256(scriptName)
	if err != nil {
		return fmt.Errorf("%s sha256 unavailable: %w", scriptName, err)
	}
	resolvedDomain := strings.TrimSpace(adDomain)
	if resolvedDomain == "" {
		resolvedDomain = "meteor.local"
	}
	args := []string{fmt.Sprintf("-DomainName '%s'", psSingleQuote(resolvedDomain))}
	if trimmedIP := strings.TrimSpace(dcIP); trimmedIP != "" {
		args = append(args, fmt.Sprintf("-DCIP '%s'", psSingleQuote(trimmedIP)))
	}
	pwSetup := ""
	if target.Auth.Password != "" {
		pwB64 := base64.StdEncoding.EncodeToString([]byte(target.Auth.Password))
		pwSetup = fmt.Sprintf("$pw = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('%s')); ", pwB64)
		args = append(args, "-AdminPassword $pw")
	}
	escapedScript := psSingleQuote(scriptName)
	remotePath := `C:\ProgramData\meteor\` + scriptName
	verifyCmd := psVerifySHA256Cmd(remotePath, expectedSHA, scriptName)
	dlCmd := psStagingDownloadCmd(srv, url, remotePath)
	cmd := fmt.Sprintf(
		"powershell -NoProfile -Command \"New-Item -ItemType Directory -Force -Path 'C:\\ProgramData\\meteor' | Out-Null; %s; %s; %s& 'C:\\ProgramData\\meteor\\%s' %s; if ($LASTEXITCODE -eq 3010) { exit 3010 } elseif (-not $?) { if ($LASTEXITCODE) { exit $LASTEXITCODE }; exit 1 }\"",
		dlCmd,
		verifyCmd,
		pwSetup,
		escapedScript,
		strings.Join(args, " "),
	)
	res, execErr := prov.Exec(ctx, target, cmd)
	if execErr != nil || (res.ExitCode != 0 && res.ExitCode != 3010) {
		return fmt.Errorf("%s failed (exit=%d stderr=%q): %v", scriptName, res.ExitCode, res.Stderr, execErr)
	}
	if adAuthKind == "" {
		adAuthKind = ports.AuthNTLM
	}
	if adAuthKind == ports.AuthKerberos {
		if krbCfg, ok := prov.(krbConfigurer); ok {
			kdcIP := strings.TrimSpace(dcIP)
			if kdcIP == "" {
				kdcIP = strings.TrimSpace(target.Host)
			}
			if kdcIP != "" {
				krbCfg.SetKrbKDC(resolvedDomain, kdcIP)
			}
		}
	}
	domainAuth := target.Auth
	domainAuth.Kind = adAuthKind
	if domainAuth.Domain == "" {
		domainAuth.Domain = resolvedDomain
	}
	if res.ExitCode == 3010 {
		if switcher, ok := prov.(postRebootAuthSwitcher); ok {
			if err := switcher.SetPostRebootAuth(target.NodeID, domainAuth); err != nil {
				return fmt.Errorf("stage post-reboot auth context on %q: %w", target.NodeID, err)
			}
		}
		if err := prov.RebootAndWait(ctx, target, waitTimeout); err != nil {
			return fmt.Errorf("reboot after %s on %q: %w", scriptName, target.NodeID, err)
		}
	}
	if err := prov.SwitchAuthContext(target.NodeID, domainAuth); err != nil {
		return fmt.Errorf("switch auth context on %q: %w", target.NodeID, err)
	}
	return nil
}

func provisionWazuhManager(
	ctx context.Context,
	prov ports.ProvisionerPort,
	target ports.Target,
	srv *staging.EphemeralServer,
	topo domain.Topology,
	mgmtBridgeIP string,
	webhookToken string,
	forceWebhookTLS bool,
	warnLog func(format string, args ...any),
) error {
	if url, err := srv.ArtifactURL("wazuh-install.sh"); err == nil {
		expectedSHA, shaErr := srv.ArtifactSHA256("wazuh-install.sh")
		if shaErr != nil {
			return fmt.Errorf("wazuh-install.sh sha256 unavailable: %w", shaErr)
		}
		verifyCmd := shVerifySHA256Cmd("/opt/meteor/wazuh-install.sh", expectedSHA)
		dlCmd := linuxStagingDownloadCmd(srv, url, "/opt/meteor/wazuh-install.sh")
		installCmd := fmt.Sprintf(
			"sudo mkdir -p /opt/meteor && %s && %s && sudo chmod 0750 /opt/meteor/wazuh-install.sh && sudo bash /opt/meteor/wazuh-install.sh -a -i",
			dlCmd, verifyCmd,
		)
		res, execErr := prov.Exec(ctx, target, installCmd)
		if execErr != nil || res.ExitCode != 0 {
			return fmt.Errorf("wazuh-install.sh failed (exit=%d stderr=%q): %v", res.ExitCode, res.Stderr, execErr)
		}
	} else {
		warnLog("wazuh-install.sh not staged in artifact cache on %q; configuring webhook integration on existing Wazuh host", target.NodeID)
	}

	whPort := topo.Telemetry.WebhookPort
	if whPort <= 0 {
		whPort = 8443
	}
	scheme := "http"
	if resolveWebhookTLS(topo, forceWebhookTLS) {
		scheme = "https"
	}
	webhookURL := fmt.Sprintf("%s://%s/api/v1/webhooks/wazuh", scheme, net.JoinHostPort(mgmtBridgeIP, strconv.Itoa(whPort)))

	scriptContent := buildWazuhWebhookIntegrationScript(webhookURL, webhookToken)
	tmpFile, err := os.CreateTemp("", "custom-meteor-webhook-*.py")
	if err != nil {
		return fmt.Errorf("create temp wazuh integration script: %w", err)
	}
	tmpPath := tmpFile.Name()
	defer func() { _ = os.Remove(tmpPath) }()
	if _, err := tmpFile.WriteString(scriptContent); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Close(); err != nil {
		return err
	}

	remoteTmp := "/tmp/custom-meteor-webhook.py"
	if err := prov.Upload(ctx, target, tmpPath, remoteTmp, 0o750); err != nil {
		return fmt.Errorf("upload wazuh webhook script: %w", err)
	}

	pyPatch := "import pathlib, sys, xml.sax.saxutils as x; p=pathlib.Path('/var/ossec/etc/ossec.conf'); txt=p.read_text(encoding='utf-8') if p.exists() else ''; hook=x.escape(sys.argv[1]); entry=f'  <integration><name>custom-meteor-webhook.py</name><hook_url>{hook}</hook_url><alert_format>json</alert_format></integration>\\n'; idx=txt.rfind('</ossec_config>'); (p.write_text(txt[:idx]+entry+txt[idx:], encoding='utf-8') if ('custom-meteor-webhook.py' not in txt and idx!=-1) else None)"
	configCmd := fmt.Sprintf(
		"WAZUH_GRP=root; if getent group wazuh >/dev/null 2>&1; then WAZUH_GRP=wazuh; elif getent group ossec >/dev/null 2>&1; then WAZUH_GRP=ossec; fi; "+
			"if [ -d /etc/meteor/certs ]; then sudo chmod 0755 /etc/meteor /etc/meteor/certs; fi; "+
			"sudo mkdir -p /var/ossec/integrations && sudo mv %s /var/ossec/integrations/custom-meteor-webhook.py && "+
			"sudo chown \"root:${WAZUH_GRP}\" /var/ossec/integrations/custom-meteor-webhook.py && sudo chmod 0750 /var/ossec/integrations/custom-meteor-webhook.py && "+
			"if [ -f /var/ossec/etc/ossec.conf ] && ! sudo grep -q 'custom-meteor-webhook.py' /var/ossec/etc/ossec.conf; then sudo python3 -c %s %s; fi && "+
			"if sudo systemctl list-unit-files wazuh-manager.service 2>/dev/null | grep -q wazuh-manager; then sudo systemctl restart wazuh-manager; fi",
		shQuote(remoteTmp), shQuote(pyPatch), shQuote(webhookURL),
	)
	res, err := prov.Exec(ctx, target, configCmd)
	if err != nil || res.ExitCode != 0 {
		return fmt.Errorf("configure wazuh integration failed (exit=%d stderr=%q): %v", res.ExitCode, res.Stderr, err)
	}
	return nil
}

func provisionWazuhAgent(
	ctx context.Context,
	prov ports.ProvisionerPort,
	target ports.Target,
	srv *staging.EphemeralServer,
	wazuhIP string,
	isWindows bool,
	waitTimeout time.Duration,
	verboseLog func(format string, args ...any),
	warnLog func(format string, args ...any),
) error {
	if strings.TrimSpace(wazuhIP) == "" {
		verboseLog("skipping wazuh-agent configuration on %q: no siem-wazuh manager IP in topology", target.NodeID)
		return nil
	}

	if isWindows {
		url, err := srv.ArtifactURL("wazuh-agent.msi")
		if err != nil {
			warnLog("wazuh-agent.msi not staged in artifact cache; skipping wazuh-agent install on %q", target.NodeID)
			return nil
		}
		expectedSHA, err := srv.ArtifactSHA256("wazuh-agent.msi")
		if err != nil {
			return fmt.Errorf("wazuh-agent.msi sha256 unavailable: %w", err)
		}
		verifyCmd := psVerifySHA256Cmd(`C:\ProgramData\meteor\wazuh-agent.msi`, expectedSHA, "wazuh-agent.msi")
		dlCmd := psStagingDownloadCmd(srv, url, `C:\ProgramData\meteor\wazuh-agent.msi`)
		cmd := fmt.Sprintf(
			"powershell -NoProfile -Command \"New-Item -ItemType Directory -Force -Path 'C:\\ProgramData\\meteor' | Out-Null; %s; %s; $p = Start-Process msiexec.exe -Wait -PassThru -ArgumentList '/i','C:\\ProgramData\\meteor\\wazuh-agent.msi','/qn',('WAZUH_MANAGER=' + '%s'),('WAZUH_AGENT_NAME=' + '%s'); if ($p.ExitCode -ne 0 -and $p.ExitCode -ne 3010) { exit $p.ExitCode }; Start-Service -Name WazuhSvc; if ($p.ExitCode -eq 3010) { exit 3010 }\"",
			dlCmd, verifyCmd, psSingleQuote(wazuhIP), psSingleQuote(target.NodeID),
		)
		res, execErr := prov.Exec(ctx, target, cmd)
		if execErr != nil || (res.ExitCode != 0 && res.ExitCode != 3010) {
			return fmt.Errorf("windows wazuh-agent install failed (exit=%d stderr=%q): %v", res.ExitCode, res.Stderr, execErr)
		}
		if res.ExitCode == 3010 {
			if err := prov.RebootAndWait(ctx, target, waitTimeout); err != nil {
				return fmt.Errorf("reboot after wazuh-agent.msi on %q: %w", target.NodeID, err)
			}
		}
		return nil
	}

	for _, pkg := range []string{"wazuh-agent.deb", "wazuh-agent.rpm"} {
		url, err := srv.ArtifactURL(pkg)
		if err != nil {
			continue
		}
		expectedSHA, shaErr := srv.ArtifactSHA256(pkg)
		if shaErr != nil {
			return fmt.Errorf("%s sha256 unavailable: %w", pkg, shaErr)
		}
		verifyCmd := shVerifySHA256Cmd("/tmp/wazuh-agent.pkg", expectedSHA)
		installLine := "sudo dpkg -i /tmp/wazuh-agent.pkg"
		if strings.HasSuffix(pkg, ".rpm") {
			installLine = "sudo rpm -Uvh /tmp/wazuh-agent.pkg"
		}
		dlCmd := linuxStagingDownloadCmd(srv, url, "/tmp/wazuh-agent.pkg")
		cmd := fmt.Sprintf(
			"%s && %s && sudo WAZUH_MANAGER=%s WAZUH_AGENT_NAME=%s %s && sudo systemctl enable --now wazuh-agent",
			dlCmd, verifyCmd, shQuote(wazuhIP), shQuote(target.NodeID), strings.TrimPrefix(installLine, "sudo "),
		)
		res, execErr := prov.Exec(ctx, target, cmd)
		if execErr != nil || res.ExitCode != 0 {
			return fmt.Errorf("linux %s install failed (exit=%d stderr=%q): %v", pkg, res.ExitCode, res.Stderr, execErr)
		}
		return nil
	}

	warnLog("wazuh-agent.deb/.rpm not staged in artifact cache; skipping wazuh-agent install on %q", target.NodeID)
	return nil
}

func nodeDataIP(node domain.Node, topo domain.Topology) string {
	mgmtName := ""
	for _, n := range topo.Networks {
		if n.Management {
			mgmtName = n.Name
			break
		}
	}
	for _, iface := range node.Interfaces {
		if iface.Network != mgmtName && strings.TrimSpace(iface.IP) != "" {
			return strings.TrimSpace(iface.IP)
		}
	}
	return nodeManagementIP(node, topo)
}

func resolveFakeInternetNodeIP(topo domain.Topology) (string, string) {
	for _, n := range topo.Nodes {
		if nodeHasRole(n, "fake-internet") {
			if ip := nodeDataIP(n, topo); ip != "" {
				return n.ID, ip
			}
		}
	}
	return "", ""
}

func provisionFakeInternet(
	ctx context.Context,
	prov ports.ProvisionerPort,
	target ports.Target,
	node domain.Node,
	topo domain.Topology,
	srv *staging.EphemeralServer,
	warnLog func(format string, args ...any),
) error {
	url, err := srv.ArtifactURL("meteor-linux-amd64")
	if err != nil {
		warnLog("meteor-linux-amd64 not staged in artifact cache; skipping remote fake-internet launch on %q (stage meteor-linux-amd64 or run `meteor load --fake-internet`)", target.NodeID)
		return nil
	}
	expectedSHA, err := srv.ArtifactSHA256("meteor-linux-amd64")
	if err != nil {
		return fmt.Errorf("meteor-linux-amd64 sha256 unavailable: %w", err)
	}

	bindIP := nodeDataIP(node, topo)
	if bindIP == "" {
		bindIP = target.Host
	}
	verifyCmd := shVerifySHA256Cmd("/usr/local/bin/meteor", expectedSHA)
	dlCmd := linuxStagingDownloadCmd(srv, url, "/usr/local/bin/meteor")
	cmd := fmt.Sprintf(
		"sudo mkdir -p /usr/local/bin /var/log/meteor && sudo chown \"$(id -u):$(id -g)\" /var/log/meteor && sudo chmod 0750 /var/log/meteor && "+
			"%s && %s && sudo chmod 0755 /usr/local/bin/meteor && "+
			"if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then "+
			"UNIT=$(printf '[Unit]\\nDescription=METEOR Fake Internet Responder\\nAfter=network-online.target\\n\\n[Service]\\nType=simple\\nUser=%%s\\nGroup=%%s\\nExecStart=/usr/local/bin/meteor fakeinet start --bind \"%%s\" --sinkhole-ip \"%%s\" --dns-port 5353 --http-port 8080 --https-port 8443 --log-file /var/log/meteor/fakeinet.jsonl\\nStandardOutput=append:/var/log/meteor/fakeinet.log\\nStandardError=append:/var/log/meteor/fakeinet.log\\nRestart=on-failure\\n\\n[Install]\\nWantedBy=multi-user.target\\n' \"$(id -un)\" \"$(id -gn)\" %s %s); "+
			"printf '%%s' \"$UNIT\" | sudo tee /etc/systemd/system/meteor-fakeinet.service >/dev/null && sudo systemctl daemon-reload && sudo systemctl enable --now meteor-fakeinet.service && sleep 0.5 && (sudo systemctl is-active --quiet meteor-fakeinet.service || { sudo tail -n 20 /var/log/meteor/fakeinet.log >&2; exit 1; }); "+
			"else nohup /usr/local/bin/meteor fakeinet start --bind %s --sinkhole-ip %s --dns-port 5353 --http-port 8080 --https-port 8443 --log-file /var/log/meteor/fakeinet.jsonl >/var/log/meteor/fakeinet.log 2>&1 </dev/null & pid=$!; sleep 0.5; kill -0 \"$pid\"; fi",
		dlCmd,
		verifyCmd,
		shQuote(bindIP),
		shQuote(bindIP),
		shQuote(bindIP),
		shQuote(bindIP),
	)
	res, execErr := prov.Exec(ctx, target, cmd)
	if execErr != nil || res.ExitCode != 0 {
		return fmt.Errorf("linux fake-internet launch failed (exit=%d stderr=%q): %v", res.ExitCode, res.Stderr, execErr)
	}
	return nil
}

func provisionSysmon(
	ctx context.Context,
	prov ports.ProvisionerPort,
	target ports.Target,
	srv *staging.EphemeralServer,
	warnLog func(format string, args ...any),
) error {
	url, err := srv.ArtifactURL("Sysmon64.exe")
	if err != nil {
		warnLog("Sysmon64.exe not staged in artifact cache; skipping Sysmon install on %q", target.NodeID)
		return nil
	}
	expectedSHA, err := srv.ArtifactSHA256("Sysmon64.exe")
	if err != nil {
		return fmt.Errorf("Sysmon64.exe sha256 unavailable: %w", err)
	}
	verifyExeCmd := psVerifySHA256Cmd(`C:\ProgramData\meteor\Sysmon64.exe`, expectedSHA, "Sysmon64.exe")
	cfgSetup := ""
	installFlag := "-accepteula -i"
	if cfgURL, cfgErr := srv.ArtifactURL("sysmonconfig.xml"); cfgErr == nil {
		cfgSHA, cfgSHAErr := srv.ArtifactSHA256("sysmonconfig.xml")
		if cfgSHAErr != nil {
			return fmt.Errorf("sysmonconfig.xml sha256 unavailable: %w", cfgSHAErr)
		}
		verifyCfgCmd := psVerifySHA256Cmd(`C:\ProgramData\meteor\sysmonconfig.xml`, cfgSHA, "sysmonconfig.xml")
		cfgSetup = fmt.Sprintf(
			"%s; %s; ",
			psStagingDownloadCmd(srv, cfgURL, `C:\ProgramData\meteor\sysmonconfig.xml`), verifyCfgCmd,
		)
		installFlag = "-accepteula -i C:\\ProgramData\\meteor\\sysmonconfig.xml"
	}
	dlCmd := psStagingDownloadCmd(srv, url, `C:\ProgramData\meteor\Sysmon64.exe`)
	cmd := fmt.Sprintf(
		"powershell -NoProfile -Command \"New-Item -ItemType Directory -Force -Path 'C:\\ProgramData\\meteor' | Out-Null; %s; %s; %s& 'C:\\ProgramData\\meteor\\Sysmon64.exe' %s; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }\"",
		dlCmd, verifyExeCmd, cfgSetup, installFlag,
	)
	res, execErr := prov.Exec(ctx, target, cmd)
	if execErr != nil || res.ExitCode != 0 {
		return fmt.Errorf("windows sysmon install failed (exit=%d stderr=%q): %v", res.ExitCode, res.Stderr, execErr)
	}
	return nil
}

func buildWazuhWebhookIntegrationScript(webhookURL, bearerToken string) string {
	return fmt.Sprintf(`#!/usr/bin/env python3
import json
import ssl
import sys
import urllib.request

WEBHOOK_URL = %q
BEARER_TOKEN = %q
CA_CERT = "/etc/meteor/certs/ca.crt"

def main():
    if len(sys.argv) < 2:
        return
    with open(sys.argv[1], "r", encoding="utf-8") as fh:
        payload = fh.read().encode("utf-8")
    req = urllib.request.Request(
        WEBHOOK_URL,
        data=payload,
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {BEARER_TOKEN}",
        },
        method="POST",
    )
    ctx = None
    if WEBHOOK_URL.startswith("https://"):
        ctx = ssl.create_default_context(cafile=CA_CERT)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    with urllib.request.urlopen(req, context=ctx, timeout=5) as resp:
        _ = resp.read()

if __name__ == "__main__":
    main()
`, filepath.ToSlash(webhookURL), bearerToken)
}

func psVerifySHA256Cmd(remotePath, expectedSHA, artifactName string) string {
	want := strings.ToLower(strings.TrimSpace(expectedSHA))
	return fmt.Sprintf(
		"$h = (Get-FileHash -Algorithm SHA256 '%s').Hash.ToLowerInvariant(); if ($h -ne '%s') { Remove-Item -Force -ErrorAction SilentlyContinue '%s'; throw ('SHA256 mismatch for %s: got ' + $h) }",
		psSingleQuote(remotePath),
		psSingleQuote(want),
		psSingleQuote(remotePath),
		psSingleQuote(artifactName),
	)
}

func shVerifySHA256Cmd(remotePath, expectedSHA string) string {
	want := strings.ToLower(strings.TrimSpace(expectedSHA))
	return fmt.Sprintf(
		"(printf '%%s  %%s\\n' %s %s | sudo sha256sum -c - || { sudo rm -f %s; exit 1; })",
		shQuote(want),
		shQuote(remotePath),
		shQuote(remotePath),
	)
}

func linuxStagingDownloadCmd(srv *staging.EphemeralServer, url, remotePath string) string {
	caFlag := ""
	if srv.IsTLS() {
		caFlag = " --cacert /etc/meteor/certs/ca.crt"
	}
	return fmt.Sprintf(
		"sudo curl -fsSL%s -H %s %s -o %s",
		caFlag,
		shQuote("Authorization: Bearer "+srv.Token()),
		shQuote(url),
		shQuote(remotePath),
	)
}

func psStagingDownloadCmd(srv *staging.EphemeralServer, url, outPath string) string {
	tlsPrefix := ""
	if srv.IsTLS() {
		tlsPrefix = "Import-Certificate -FilePath 'C:\\ProgramData\\meteor\\certs\\ca.crt' -CertStoreLocation Cert:\\LocalMachine\\Root -ErrorAction Stop | Out-Null; try { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls13 } catch { throw 'TLS 1.3 is required for HTTPS staging but is not supported by this Windows/.NET runtime' }; "
	}
	return fmt.Sprintf(
		"%sInvoke-WebRequest -UseBasicParsing -Uri '%s' -Headers @{Authorization='Bearer %s'} -OutFile '%s'",
		tlsPrefix,
		psSingleQuote(url),
		psSingleQuote(srv.Token()),
		psSingleQuote(outPath),
	)
}

func psSingleQuote(s string) string {
	return strings.ReplaceAll(s, "'", "''")
}

func shQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

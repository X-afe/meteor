// SPDX-License-Identifier: MPL-2.0

package images

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"

	"github.com/kdomanski/iso9660"

	"github.com/X-afe/meteor/orchestrator/internal/core/domain"
)

const defaultWindowsAdminPassword = "MeteorAdmin!2022"

// BuildLinuxCloudInitISO generates a NoCloud CIDATA ISO9660 image with meta-data,
// user-data, and Netplan v2 network-config for a Linux node.
func BuildLinuxCloudInitISO(outPath string, node domain.Node, networks map[string]domain.Network, sshPubKey string) error {
	metaData := fmt.Sprintf("instance-id: %s\nlocal-hostname: %s\n", node.ID, node.ID)

	var userData strings.Builder
	userData.WriteString("#cloud-config\n")
	fmt.Fprintf(&userData, "hostname: %s\n", node.ID)
	userData.WriteString("manage_etc_hosts: true\n")
	userData.WriteString("users:\n")
	userData.WriteString("  - name: meteor\n")
	userData.WriteString("    groups: sudo\n")
	userData.WriteString("    shell: /bin/bash\n")
	userData.WriteString("    sudo: ALL=(ALL) NOPASSWD:ALL\n")
	userData.WriteString("    lock_passwd: true\n")
	if key := strings.TrimSpace(sshPubKey); key != "" {
		userData.WriteString("    ssh_authorized_keys:\n")
		fmt.Fprintf(&userData, "      - %s\n", key)
	}
	userData.WriteString("packages:\n")
	userData.WriteString("  - qemu-guest-agent\n")
	userData.WriteString("runcmd:\n")
	userData.WriteString("  - systemctl enable --now qemu-guest-agent\n")

	netCfg, err := buildNetplanV2(node, networks)
	if err != nil {
		return err
	}

	return writeISOFiles(outPath, "CIDATA", map[string]string{
		"meta-data":      metaData,
		"user-data":      userData.String(),
		"network-config": netCfg,
	})
}

// BuildWindowsUnattendISO generates an OEMDRV ISO9660 image containing autounattend.xml
// targeting Windows Server 2022 (amd64) with VirtIO drivers, static IPs, and WinRM setup.
func BuildWindowsUnattendISO(outPath string, node domain.Node, networks map[string]domain.Network, adminPassword string) error {
	pw := strings.TrimSpace(adminPassword)
	if pw == "" {
		pw = defaultWindowsAdminPassword
	}

	computerName := sanitizeWindowsHostname(node.ID)

	var netCmds strings.Builder
	for idx, iface := range node.Interfaces {
		netSpec, ok := networks[iface.Network]
		if !ok {
			return fmt.Errorf("images: node %q references unknown network %q", node.ID, iface.Network)
		}
		prefix, err := netip.ParsePrefix(netSpec.CIDR)
		if err != nil {
			return fmt.Errorf("images: parse CIDR %q for network %q: %w", netSpec.CIDR, iface.Network, err)
		}
		// Match adapter by index order corresponding to libvirt PCI slot assignment.
		fmt.Fprintf(
			&netCmds,
			"$ad = (Get-NetAdapter | Sort-Object -Property InterfaceIndex)[%d]; if ($ad) { New-NetIPAddress -InterfaceIndex $ad.InterfaceIndex -IPAddress '%s' -PrefixLength %d -ErrorAction SilentlyContinue }; ",
			idx,
			iface.IP,
			prefix.Bits(),
		)
	}

	psScript := fmt.Sprintf(
		"powershell -NoProfile -ExecutionPolicy Bypass -Command \"%sEnable-PSRemoting -Force; winrm quickconfig -quiet; Set-Item -Path WSMan:\\localhost\\Service\\Auth\\Basic -Value $true; Set-Item -Path WSMan:\\localhost\\Service\\AllowUnencrypted -Value $true; netsh advfirewall firewall add rule name='WinRM-HTTP' dir=in action=allow protocol=TCP localport=5985\"",
		netCmds.String(),
	)

	unattendXML := fmt.Sprintf(`<?xml version="1.0" encoding="utf-8"?>
<unattend xmlns="urn:schemas-microsoft-com:unattend">
  <settings pass="windowsPE">
    <component name="Microsoft-Windows-PnpCustomizationsWinPE" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS" xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State">
      <DriverPaths>
        <PathAndCredentials wcm:action="add" wcm:keyValue="1"><Path>D:\viostor\2k22\amd64</Path></PathAndCredentials>
        <PathAndCredentials wcm:action="add" wcm:keyValue="2"><Path>D:\NetKVM\2k22\amd64</Path></PathAndCredentials>
        <PathAndCredentials wcm:action="add" wcm:keyValue="3"><Path>E:\viostor\2k22\amd64</Path></PathAndCredentials>
        <PathAndCredentials wcm:action="add" wcm:keyValue="4"><Path>E:\NetKVM\2k22\amd64</Path></PathAndCredentials>
      </DriverPaths>
    </component>
  </settings>
  <settings pass="specialize">
    <component name="Microsoft-Windows-Shell-Setup" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
      <ComputerName>%s</ComputerName>
      <TimeZone>UTC</TimeZone>
    </component>
  </settings>
  <settings pass="oobeSystem">
    <component name="Microsoft-Windows-Shell-Setup" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
      <UserAccounts>
        <AdministratorPassword>
          <Value>%s</Value>
          <PlainText>true</PlainText>
        </AdministratorPassword>
      </UserAccounts>
      <AutoLogon>
        <Password>
          <Value>%s</Value>
          <PlainText>true</PlainText>
        </Password>
        <Enabled>true</Enabled>
        <Username>Administrator</Username>
      </AutoLogon>
      <FirstLogonCommands>
        <SynchronousCommand wcm:action="add" xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State">
          <Order>1</Order>
          <Description>Configure static IPs and WinRM for METEOR provisioning</Description>
          <CommandLine>%s</CommandLine>
        </SynchronousCommand>
      </FirstLogonCommands>
    </component>
  </settings>
</unattend>
`, xmlEscape(computerName), xmlEscape(pw), xmlEscape(pw), xmlEscape(psScript))

	return writeISOFiles(outPath, "OEMDRV", map[string]string{
		"autounattend.xml": unattendXML,
	})
}

func buildNetplanV2(node domain.Node, networks map[string]domain.Network) (string, error) {
	var b strings.Builder
	b.WriteString("version: 2\n")
	b.WriteString("ethernets:\n")

	for idx, iface := range node.Interfaces {
		netSpec, ok := networks[iface.Network]
		if !ok {
			return "", fmt.Errorf("images: node %q references unknown network %q", node.ID, iface.Network)
		}
		prefix, err := netip.ParsePrefix(netSpec.CIDR)
		if err != nil {
			return "", fmt.Errorf("images: parse CIDR %q for network %q: %w", netSpec.CIDR, iface.Network, err)
		}

		// Q35 virtio-net devices enumerate sequentially starting at enp1s0.
		ifName := fmt.Sprintf("enp%ds0", idx+1)
		fmt.Fprintf(&b, "  %s:\n", ifName)
		b.WriteString("    dhcp4: false\n")
		b.WriteString("    addresses:\n")
		fmt.Fprintf(&b, "      - %s/%d\n", iface.IP, prefix.Bits())
		// Default-deny egress networks omit default routes so malware cannot escape.
	}

	return b.String(), nil
}

func writeISOFiles(outPath, volumeLabel string, files map[string]string) error {
	if strings.TrimSpace(outPath) == "" {
		return fmt.Errorf("images: ISO output path must not be empty")
	}
	dir := filepath.Dir(outPath)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return fmt.Errorf("images: create ISO directory %q: %w", dir, err)
		}
	}

	iw, err := iso9660.NewWriter()
	if err != nil {
		return fmt.Errorf("images: create ISO writer: %w", err)
	}
	defer func() { _ = iw.Cleanup() }()

	for name, content := range files {
		if err := iw.AddFile(strings.NewReader(content), name); err != nil {
			return fmt.Errorf("images: add %q to ISO: %w", name, err)
		}
	}

	tmpPath := outPath + ".tmp"
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o640)
	if err != nil {
		return fmt.Errorf("images: create temp ISO %q: %w", tmpPath, err)
	}

	writeErr := iw.WriteTo(f, volumeLabel)
	closeErr := f.Close()
	if writeErr != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("images: write ISO %q: %w", tmpPath, writeErr)
	}
	if closeErr != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("images: close temp ISO %q: %w", tmpPath, closeErr)
	}

	if err := os.Rename(tmpPath, outPath); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("images: finalize ISO %q: %w", outPath, err)
	}
	return nil
}

func sanitizeWindowsHostname(id string) string {
	var clean strings.Builder
	for _, r := range id {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' {
			clean.WriteRune(r)
		}
	}
	out := strings.Trim(clean.String(), "-")
	if out == "" {
		return "METEOR-WIN"
	}
	if len(out) > 15 {
		out = out[:15]
	}
	return out
}

func xmlEscape(s string) string {
	r := strings.NewReplacer(
		"&", "&amp;",
		"<", "&lt;",
		">", "&gt;",
		"\"", "&quot;",
		"'", "&apos;",
	)
	return r.Replace(s)
}

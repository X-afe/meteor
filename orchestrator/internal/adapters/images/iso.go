// SPDX-License-Identifier: MPL-2.0

package images

import (
	"crypto/rand"
	"fmt"
	"math/big"
	"net/netip"
	"os"
	"path/filepath"
	"strings"

	"github.com/kdomanski/iso9660"

	"github.com/X-afe/meteor/orchestrator/internal/core/domain"
)

// GenerateRandomPassword creates a 20-character random password meeting Windows complexity
// requirements while avoiding XML/shell-sensitive characters.
func GenerateRandomPassword() (string, error) {
	const (
		upper = "ABCDEFGHJKLMNPQRSTUVWXYZ"
		lower = "abcdefghijkmnopqrstuvwxyz"
		digit = "23456789"
		spec  = "!@#%+=-_"
		all   = upper + lower + digit + spec
	)
	classes := []string{upper, lower, digit, spec}
	buf := make([]byte, 20)
	for i, cls := range classes {
		idx, err := rand.Int(rand.Reader, big.NewInt(int64(len(cls))))
		if err != nil {
			return "", fmt.Errorf("images: generate random password: %w", err)
		}
		buf[i] = cls[idx.Int64()]
	}
	for i := len(classes); i < len(buf); i++ {
		idx, err := rand.Int(rand.Reader, big.NewInt(int64(len(all))))
		if err != nil {
			return "", fmt.Errorf("images: generate random password: %w", err)
		}
		buf[i] = all[idx.Int64()]
	}
	for i := len(buf) - 1; i > 0; i-- {
		j, err := rand.Int(rand.Reader, big.NewInt(int64(i+1)))
		if err != nil {
			return "", fmt.Errorf("images: shuffle random password: %w", err)
		}
		buf[i], buf[j.Int64()] = buf[j.Int64()], buf[i]
	}
	return string(buf), nil
}

// BuildLinuxCloudInitISO generates a NoCloud CIDATA ISO9660 image with meta-data,
// user-data, and Netplan v2 network-config for a Linux node.
func BuildLinuxCloudInitISO(outPath string, node domain.Node, networks map[string]domain.Network, sshPubKey string) error {
	return BuildLinuxCloudInitISOForRange(outPath, "", node, networks, sshPubKey)
}

// BuildLinuxCloudInitISOForRange generates a NoCloud CIDATA ISO9660 image with deterministic
// MAC-matched Netplan v2 configuration when rangeID is provided.
func BuildLinuxCloudInitISOForRange(outPath, rangeID string, node domain.Node, networks map[string]domain.Network, sshPubKey string) error {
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
	userData.WriteString("runcmd:\n")
	userData.WriteString("  - \"command -v qemu-ga >/dev/null 2>&1 && systemctl enable --now qemu-guest-agent || true\"\n")
	userData.WriteString("  - install -d -m 0755 /etc/meteor\n")
	userData.WriteString("  - install -d -o meteor -g meteor -m 0750 /etc/meteor/certs\n")

	netCfg, err := buildNetplanV2(rangeID, node, networks)
	if err != nil {
		return err
	}

	return writeISOFiles(outPath, "CIDATA", map[string]string{
		"meta-data":      metaData,
		"user-data":      userData.String(),
		"network-config": netCfg,
	})
}

// WindowsUnattendOptions configures unattended Windows Server 2022 ISO generation.
type WindowsUnattendOptions struct {
	RangeID            string
	AdminPassword      string
	ShutdownOnComplete bool
}

// BuildWindowsUnattendISO generates an OEMDRV ISO9660 image containing autounattend.xml
// targeting Windows Server 2022 (amd64) with VirtIO drivers, static IPs, and WinRM HTTPS setup.
func BuildWindowsUnattendISO(outPath string, node domain.Node, networks map[string]domain.Network, adminPassword string) error {
	return BuildWindowsUnattendISOForRange(outPath, "", node, networks, adminPassword)
}

// BuildWindowsUnattendISOForRange generates an OEMDRV ISO9660 image with deterministic
// MAC-matched static NIC setup, -SkipNetworkProfileCheck, and WinRM HTTPS (5986) listener.
func BuildWindowsUnattendISOForRange(outPath, rangeID string, node domain.Node, networks map[string]domain.Network, adminPassword string) error {
	return BuildWindowsUnattendISOWithOptions(outPath, node, networks, WindowsUnattendOptions{
		RangeID:       rangeID,
		AdminPassword: adminPassword,
	})
}

// BuildWindowsUnattendISOWithOptions generates an OEMDRV ISO9660 image with full GPT/UEFI
// windowsPE partitioning, EULA acceptance, OOBE bypass, WinRM HTTPS setup, and optional shutdown.
func BuildWindowsUnattendISOWithOptions(outPath string, node domain.Node, networks map[string]domain.Network, opts WindowsUnattendOptions) error {
	rangeID := opts.RangeID
	pw := strings.TrimSpace(opts.AdminPassword)
	if pw == "" {
		var err error
		pw, err = GenerateRandomPassword()
		if err != nil {
			return err
		}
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
		if strings.TrimSpace(rangeID) != "" {
			mac := domain.DeterministicMAC(rangeID, node.ID, idx)
			fmt.Fprintf(
				&netCmds,
				"$ad = Get-NetAdapter | Where-Object { ($_.MacAddress -replace '-',':').ToLower() -eq '%s' } | Select-Object -First 1; if ($ad) { Set-NetIPInterface -InterfaceIndex $ad.InterfaceIndex -Dhcp Disabled -ErrorAction SilentlyContinue; New-NetIPAddress -InterfaceIndex $ad.InterfaceIndex -IPAddress '%s' -PrefixLength %d -ErrorAction SilentlyContinue }; ",
				mac,
				iface.IP,
				prefix.Bits(),
			)
		} else {
			fmt.Fprintf(
				&netCmds,
				"$ad = (Get-NetAdapter | Sort-Object -Property InterfaceIndex)[%d]; if ($ad) { Set-NetIPInterface -InterfaceIndex $ad.InterfaceIndex -Dhcp Disabled -ErrorAction SilentlyContinue; New-NetIPAddress -InterfaceIndex $ad.InterfaceIndex -IPAddress '%s' -PrefixLength %d -ErrorAction SilentlyContinue }; ",
				idx,
				iface.IP,
				prefix.Bits(),
			)
		}
	}

	psScript := fmt.Sprintf(
		"powershell -NoProfile -ExecutionPolicy Bypass -Command \"%sEnable-PSRemoting -Force -SkipNetworkProfileCheck; $cert = New-SelfSignedCertificate -DnsName '%s' -CertStoreLocation Cert:\\LocalMachine\\My; New-Item -Path WSMan:\\localhost\\Listener -Transport HTTPS -Address * -CertificateThumbprint $cert.Thumbprint -Force | Out-Null; netsh advfirewall firewall add rule name='WinRM-HTTPS' dir=in action=allow protocol=TCP localport=5986\"",
		netCmds.String(),
		computerName,
	)

	shutdownCmdXML := ""
	if opts.ShutdownOnComplete {
		shutdownCmdXML = `
        <SynchronousCommand wcm:action="add" xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State">
          <Order>2</Order>
          <Description>Generalize and shut down golden image via Sysprep for Tier-2 CoW clones</Description>
          <CommandLine>C:\Windows\System32\Sysprep\sysprep.exe /generalize /oobe /shutdown /quiet</CommandLine>
        </SynchronousCommand>`
	}

	unattendXML := fmt.Sprintf(`<?xml version="1.0" encoding="utf-8"?>
<unattend xmlns="urn:schemas-microsoft-com:unattend">
  <settings pass="windowsPE">
    <component name="Microsoft-Windows-International-Core-WinPE" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS" xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State">
      <SetupUILanguage>
        <UILanguage>en-US</UILanguage>
      </SetupUILanguage>
      <InputLocale>en-US</InputLocale>
      <SystemLocale>en-US</SystemLocale>
      <UILanguage>en-US</UILanguage>
      <UserLocale>en-US</UserLocale>
    </component>
    <component name="Microsoft-Windows-PnpCustomizationsWinPE" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS" xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State">
      <DriverPaths>
        <PathAndCredentials wcm:action="add" wcm:keyValue="1"><Path>D:\viostor\2k22\amd64</Path></PathAndCredentials>
        <PathAndCredentials wcm:action="add" wcm:keyValue="2"><Path>D:\NetKVM\2k22\amd64</Path></PathAndCredentials>
        <PathAndCredentials wcm:action="add" wcm:keyValue="3"><Path>E:\viostor\2k22\amd64</Path></PathAndCredentials>
        <PathAndCredentials wcm:action="add" wcm:keyValue="4"><Path>E:\NetKVM\2k22\amd64</Path></PathAndCredentials>
      </DriverPaths>
    </component>
    <component name="Microsoft-Windows-Setup" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS" xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State">
      <DiskConfiguration>
        <Disk wcm:action="add">
          <DiskID>0</DiskID>
          <WillWipeDisk>true</WillWipeDisk>
          <CreatePartitions>
            <CreatePartition wcm:action="add">
              <Order>1</Order>
              <Size>100</Size>
              <Type>EFI</Type>
            </CreatePartition>
            <CreatePartition wcm:action="add">
              <Order>2</Order>
              <Size>16</Size>
              <Type>MSR</Type>
            </CreatePartition>
            <CreatePartition wcm:action="add">
              <Order>3</Order>
              <Extend>true</Extend>
              <Type>Primary</Type>
            </CreatePartition>
          </CreatePartitions>
          <ModifyPartitions>
            <ModifyPartition wcm:action="add">
              <Order>1</Order>
              <PartitionID>1</PartitionID>
              <Label>System</Label>
              <Format>FAT32</Format>
            </ModifyPartition>
            <ModifyPartition wcm:action="add">
              <Order>2</Order>
              <PartitionID>2</PartitionID>
            </ModifyPartition>
            <ModifyPartition wcm:action="add">
              <Order>3</Order>
              <PartitionID>3</PartitionID>
              <Label>Windows</Label>
              <Format>NTFS</Format>
              <Letter>C</Letter>
            </ModifyPartition>
          </ModifyPartitions>
        </Disk>
      </DiskConfiguration>
      <ImageInstall>
        <OSImage>
          <InstallFrom>
            <MetaData wcm:action="add">
              <Key>/IMAGE/INDEX</Key>
              <Value>2</Value>
            </MetaData>
          </InstallFrom>
          <InstallTo>
            <DiskID>0</DiskID>
            <PartitionID>3</PartitionID>
          </InstallTo>
        </OSImage>
      </ImageInstall>
      <UserData>
        <AcceptEula>true</AcceptEula>
        <FullName>METEOR Lab</FullName>
        <Organization>METEOR</Organization>
      </UserData>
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
      <OOBE>
        <HideEULAPage>true</HideEULAPage>
        <HideOEMRegistrationScreen>true</HideOEMRegistrationScreen>
        <HideOnlineAccountScreens>true</HideOnlineAccountScreens>
        <HideWirelessSetupInOOBE>true</HideWirelessSetupInOOBE>
        <NetworkLocation>Work</NetworkLocation>
        <ProtectYourPC>3</ProtectYourPC>
      </OOBE>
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
        </SynchronousCommand>%s
      </FirstLogonCommands>
    </component>
  </settings>
</unattend>
`, xmlEscape(computerName), xmlEscape(pw), xmlEscape(pw), xmlEscape(psScript), shutdownCmdXML)

	return writeISOFiles(outPath, "OEMDRV", map[string]string{
		"autounattend.xml": unattendXML,
		"unattend.xml":     unattendXML,
	})
}

func buildNetplanV2(rangeID string, node domain.Node, networks map[string]domain.Network) (string, error) {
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

		if strings.TrimSpace(rangeID) != "" {
			mac := domain.DeterministicMAC(rangeID, node.ID, idx)
			ifName := fmt.Sprintf("eth%d", idx)
			fmt.Fprintf(&b, "  %s:\n", ifName)
			b.WriteString("    match:\n")
			fmt.Fprintf(&b, "      macaddress: %q\n", mac)
			fmt.Fprintf(&b, "    set-name: %s\n", ifName)
		} else {
			ifName := fmt.Sprintf("enp%ds0", idx+1)
			fmt.Fprintf(&b, "  %s:\n", ifName)
		}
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
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("images: create ISO directory %q: %w", dir, err)
		}
		ensureTraversePerm(filepath.Dir(dir))
		ensureTraversePerm(dir)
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
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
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
	_ = os.Chmod(outPath, 0o644)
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

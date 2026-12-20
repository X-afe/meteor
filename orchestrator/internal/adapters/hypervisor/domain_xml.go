// SPDX-License-Identifier: MPL-2.0

package hypervisor

import (
	"fmt"
	"strings"

	"github.com/X-afe/meteor/orchestrator/internal/core/domain"
	"github.com/X-afe/meteor/orchestrator/internal/core/ports"
)

// DomainName returns the deterministic libvirt domain name for a range node.
func DomainName(rangeID, nodeID string) string {
	return fmt.Sprintf("meteor-%s-%s", rangeID, nodeID)
}

// isWindowsSpec returns true if spec targets a Windows guest based on explicit OS metadata or image name fallback.
func isWindowsSpec(spec ports.VMSpec) bool {
	if trimmedOS := strings.TrimSpace(spec.OS); trimmedOS != "" {
		return strings.EqualFold(trimmedOS, "windows")
	}
	return strings.Contains(strings.ToLower(spec.Node.Image), "win")
}

// BuildDomainXML renders a KVM/Q35 libvirt <domain> XML definition for ports.VMSpec.
func BuildDomainXML(spec ports.VMSpec, virtioISOPath string) (string, error) {
	if strings.TrimSpace(spec.RangeID) == "" {
		return "", fmt.Errorf("hypervisor: VMSpec.RangeID must not be empty")
	}
	if strings.TrimSpace(spec.Node.ID) == "" {
		return "", fmt.Errorf("hypervisor: VMSpec.Node.ID must not be empty")
	}
	if strings.TrimSpace(spec.OverlayQCOW2) == "" {
		return "", fmt.Errorf("hypervisor: VMSpec.OverlayQCOW2 must not be empty")
	}
	if spec.Node.VCPU < 1 {
		return "", fmt.Errorf("hypervisor: node %q vcpu must be >= 1", spec.Node.ID)
	}
	if spec.Node.RAMMB < 256 {
		return "", fmt.Errorf("hypervisor: node %q ram_mb must be >= 256", spec.Node.ID)
	}

	domName := DomainName(spec.RangeID, spec.Node.ID)
	isWindows := isWindowsSpec(spec)

	var disks strings.Builder
	fmt.Fprintf(
		&disks,
		"    <disk type='file' device='disk'>\n      <driver name='qemu' type='qcow2'/>\n      <source file='%s'/>\n      <target dev='vda' bus='virtio'/>\n    </disk>\n",
		xmlEscape(spec.OverlayQCOW2),
	)

	if strings.TrimSpace(spec.SeedISOPath) != "" {
		if isWindows {
			fmt.Fprintf(
				&disks,
				"    <disk type='file' device='cdrom'>\n      <driver name='qemu' type='raw'/>\n      <source file='%s'/>\n      <target dev='sda' bus='sata'/>\n      <readonly/>\n    </disk>\n",
				xmlEscape(spec.SeedISOPath),
			)
		} else {
			// Attach Linux cloud-init NoCloud CIDATA via virtio-blk (built-in in minimal cloud kernels)
			// so PID 1 cloud-init-generator sees LABEL=CIDATA even when ahci is a loadable module.
			fmt.Fprintf(
				&disks,
				"    <disk type='file' device='disk'>\n      <driver name='qemu' type='raw'/>\n      <source file='%s'/>\n      <target dev='vdb' bus='virtio'/>\n      <readonly/>\n    </disk>\n",
				xmlEscape(spec.SeedISOPath),
			)
		}
	}

	if isWindows {
		resolvedVirtIO := strings.TrimSpace(virtioISOPath)
		if resolvedVirtIO == "" {
			resolvedVirtIO = strings.TrimSpace(spec.VirtIOISOPath)
		}
		if resolvedVirtIO != "" {
			fmt.Fprintf(
				&disks,
				"    <disk type='file' device='cdrom'>\n      <driver name='qemu' type='raw'/>\n      <source file='%s'/>\n      <target dev='sdb' bus='sata'/>\n      <readonly/>\n    </disk>\n",
				xmlEscape(resolvedVirtIO),
			)
		}
	}

	var ifaces strings.Builder
	for idx, nic := range spec.Node.Interfaces {
		netName := NetworkName(spec.RangeID, nic.Network)
		mac := domain.DeterministicMAC(spec.RangeID, spec.Node.ID, idx)
		filterRef := ""
		if spec.EnforceNWFilter {
			filterRef = fmt.Sprintf("      <filterref filter='%s'/>\n", xmlEscape(NWFilterName(spec.RangeID, nic.Network)))
		}
		fmt.Fprintf(
			&ifaces,
			"    <interface type='network'>\n      <mac address='%s'/>\n      <source network='%s'/>\n      <model type='virtio'/>\n%s    </interface>\n",
			mac,
			xmlEscape(netName),
			filterRef,
		)
	}

	hypervXML := ""
	if isWindows {
		hypervXML = "    <hyperv mode='custom'>\n      <relaxed state='on'/>\n      <vapic state='on'/>\n      <spinlocks state='on' retries='8191'/>\n    </hyperv>\n"
	}

	osOpenXML := "<os>"
	smbiosOSXML := ""
	sysinfoXML := ""
	if isWindows {
		osOpenXML = "<os firmware='efi'>"
	} else if strings.TrimSpace(spec.SeedISOPath) != "" {
		smbiosOSXML = "\n    <smbios mode='sysinfo'/>"
		sysinfoXML = "  <sysinfo type='smbios'>\n    <system>\n      <entry name='serial'>ds=nocloud</entry>\n    </system>\n  </sysinfo>\n"
	}

	tpmXML := ""
	if spec.EnableTPM {
		tpmXML = "    <tpm model='tpm-crb'>\n      <backend type='emulator' version='2.0'/>\n    </tpm>\n"
	}

	desc := fmt.Sprintf("Project=Meteor range=%s node=%s", spec.RangeID, spec.Node.ID)

	return fmt.Sprintf(`<domain type='kvm'>
  <name>%s</name>
  <description>%s</description>
  <memory unit='MiB'>%d</memory>
  <currentMemory unit='MiB'>%d</currentMemory>
  <vcpu placement='static'>%d</vcpu>
%s  %s
    <type arch='x86_64' machine='q35'>hvm</type>
    <boot dev='hd'/>%s
  </os>
  <features>
    <acpi/>
    <apic/>
%s  </features>
  <cpu mode='host-passthrough'/>
  <devices>
%s%s%s    <serial type='pty'>
      <target port='0'/>
    </serial>
    <console type='pty'>
      <target type='serial' port='0'/>
    </console>
    <channel type='unix'>
      <target type='virtio' name='org.qemu.guest_agent.0'/>
    </channel>
  </devices>
</domain>
`,
		xmlEscape(domName),
		xmlEscape(desc),
		spec.Node.RAMMB,
		spec.Node.RAMMB,
		spec.Node.VCPU,
		sysinfoXML,
		osOpenXML,
		smbiosOSXML,
		hypervXML,
		disks.String(),
		ifaces.String(),
		tpmXML,
	), nil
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

// SPDX-License-Identifier: MPL-2.0

package hypervisor

import (
	"fmt"
	"strings"

	"github.com/X-afe/meteor/orchestrator/internal/core/ports"
)

// DomainName returns the deterministic libvirt domain name for a range node.
func DomainName(rangeID, nodeID string) string {
	return fmt.Sprintf("meteor-%s-%s", rangeID, nodeID)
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

	var disks strings.Builder
	fmt.Fprintf(
		&disks,
		"    <disk type='file' device='disk'>\n      <driver name='qemu' type='qcow2'/>\n      <source file='%s'/>\n      <target dev='vda' bus='virtio'/>\n    </disk>\n",
		xmlEscape(spec.OverlayQCOW2),
	)

	if strings.TrimSpace(spec.SeedISOPath) != "" {
		fmt.Fprintf(
			&disks,
			"    <disk type='file' device='cdrom'>\n      <driver name='qemu' type='raw'/>\n      <source file='%s'/>\n      <target dev='sda' bus='sata'/>\n      <readonly/>\n    </disk>\n",
			xmlEscape(spec.SeedISOPath),
		)
	}

	if strings.TrimSpace(virtioISOPath) != "" {
		fmt.Fprintf(
			&disks,
			"    <disk type='file' device='cdrom'>\n      <driver name='qemu' type='raw'/>\n      <source file='%s'/>\n      <target dev='sdb' bus='sata'/>\n      <readonly/>\n    </disk>\n",
			xmlEscape(virtioISOPath),
		)
	}

	var ifaces strings.Builder
	for _, nic := range spec.Node.Interfaces {
		netName := NetworkName(spec.RangeID, nic.Network)
		fmt.Fprintf(
			&ifaces,
			"    <interface type='network'>\n      <source network='%s'/>\n      <model type='virtio'/>\n    </interface>\n",
			xmlEscape(netName),
		)
	}

	return fmt.Sprintf(`<domain type='kvm'>
  <name>%s</name>
  <memory unit='MiB'>%d</memory>
  <currentMemory unit='MiB'>%d</currentMemory>
  <vcpu placement='static'>%d</vcpu>
  <os>
    <type arch='x86_64' machine='q35'>hvm</type>
    <boot dev='hd'/>
  </os>
  <features>
    <acpi/>
    <apic/>
  </features>
  <cpu mode='host-passthrough'/>
  <devices>
%s%s    <serial type='pty'>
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
		spec.Node.RAMMB,
		spec.Node.RAMMB,
		spec.Node.VCPU,
		disks.String(),
		ifaces.String(),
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

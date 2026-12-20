// SPDX-License-Identifier: MPL-2.0

package hypervisor

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"github.com/X-afe/meteor/orchestrator/internal/core/domain"
)

// DefaultHostAllowPorts lists orchestrator management ports reachable from management-segment VMs.
var DefaultHostAllowPorts = []int{50051, 8443}

// NetworkName returns the deterministic libvirt network name for a range segment.
func NetworkName(rangeID, netName string) string {
	return fmt.Sprintf("meteor-%s-%s", rangeID, netName)
}

// NWFilterName returns the deterministic libvirt nwfilter name for a range network segment.
func NWFilterName(rangeID, netName string) string {
	return fmt.Sprintf("meteor-fw-%s-%s", rangeID, netName)
}

// BridgeName returns a deterministic Linux bridge interface name within the 15-char IFNAMSIZ limit.
func BridgeName(rangeID, netName string) string {
	sum := sha256.Sum256([]byte(rangeID + "/" + netName))
	return "mbr-" + hex.EncodeToString(sum[:4])
}

// BuildNetworkXML renders a libvirt <network> XML definition for an isolated cyber range segment.
// Each segment gets its own dedicated Linux bridge (omitting <forward> for egress=deny),
// Project=Meteor metadata, and structured <metadata> VLAN/vEth tags when VLANID > 0
// (real Linux bridge 802.1Q VLAN filtering and vEth peering are enforced by LinkManager).
func BuildNetworkXML(rangeID string, net domain.Network) (string, error) {
	if rangeID == "" {
		return "", fmt.Errorf("hypervisor: rangeID must not be empty")
	}
	if net.Name == "" {
		return "", fmt.Errorf("hypervisor: network name must not be empty")
	}

	prefix, err := netip.ParsePrefix(net.CIDR)
	if err != nil {
		return "", fmt.Errorf("hypervisor: invalid CIDR %q for network %q: %w", net.CIDR, net.Name, err)
	}
	if !prefix.Addr().Is4() {
		return "", fmt.Errorf("hypervisor: network %q CIDR %q must be IPv4", net.Name, net.CIDR)
	}

	gw := prefix.Masked().Addr().Next()
	if !prefix.Contains(gw) {
		return "", fmt.Errorf("hypervisor: CIDR %q for network %q is too small for a bridge IP", net.CIDR, net.Name)
	}

	libvirtNetName := NetworkName(rangeID, net.Name)
	bridgeName := BridgeName(rangeID, net.Name)

	forwardXML := ""
	if net.Egress != "deny" && net.Egress != "" {
		forwardXML = "  <forward mode='nat'/>\n"
	}

	metadataXML := ""
	if net.VLANID > 0 {
		vethHost, vethPeer := VethPairNames(rangeID, net.Name)
		metadataXML = fmt.Sprintf(
			"  <metadata>\n    <meteor:network xmlns:meteor='https://x-afe.org/meteor/ns/network/1'>\n      <vlan><tag id='%d'/></vlan>\n      <veth host='%s' peer='%s'/>\n    </meteor:network>\n  </metadata>\n",
			net.VLANID,
			xmlEscape(vethHost),
			xmlEscape(vethPeer),
		)
	}

	desc := fmt.Sprintf("Project=Meteor range=%s segment=%s vlan=%d", rangeID, net.Name, net.VLANID)

	return fmt.Sprintf(
		"<network>\n  <name>%s</name>\n  <description>%s</description>\n%s  <bridge name='%s' stp='on' delay='0'/>\n%s  <ip address='%s' prefix='%d'/>\n</network>\n",
		xmlEscape(libvirtNetName),
		xmlEscape(desc),
		metadataXML,
		xmlEscape(bridgeName),
		forwardXML,
		gw.String(),
		prefix.Bits(),
	), nil
}

// BuildNWFilterXML renders a libvirt <filter> XML enforcing default-deny outbound and host-isolation
// SDN rules for VMs attached to net. Management networks permit only explicit orchestrator ports
// (C2, webhook, ephemeral staging, SSH, WinRM) between VMs and the bridge gateway IP.
func BuildNWFilterXML(rangeID string, net domain.Network, allowHostPorts []int) (string, error) {
	if strings.TrimSpace(rangeID) == "" {
		return "", fmt.Errorf("hypervisor: rangeID must not be empty")
	}
	if strings.TrimSpace(net.Name) == "" {
		return "", fmt.Errorf("hypervisor: network name must not be empty")
	}
	prefix, err := netip.ParsePrefix(net.CIDR)
	if err != nil {
		return "", fmt.Errorf("hypervisor: invalid CIDR %q for network %q: %w", net.CIDR, net.Name, err)
	}
	if !prefix.Addr().Is4() {
		return "", fmt.Errorf("hypervisor: network %q CIDR %q must be IPv4", net.Name, net.CIDR)
	}

	masked := prefix.Masked()
	netAddr := masked.Addr()
	gw := netAddr.Next()
	if !prefix.Contains(gw) {
		return "", fmt.Errorf("hypervisor: CIDR %q for network %q is too small for a bridge IP", net.CIDR, net.Name)
	}

	if len(allowHostPorts) == 0 {
		allowHostPorts = DefaultHostAllowPorts
	}
	allowHostPorts = dedupSortedPorts(allowHostPorts)

	var b strings.Builder
	fmt.Fprintf(&b, "<filter name='%s' chain='root'>\n", xmlEscape(NWFilterName(rangeID, net.Name)))
	b.WriteString("  <rule action='accept' direction='inout' priority='100'>\n    <arp/>\n  </rule>\n")

	if net.Management {
		for _, p := range allowHostPorts {
			fmt.Fprintf(&b, "  <rule action='accept' direction='out' priority='150'>\n    <tcp dstipaddr='%s' dstipmask='32' dstportstart='%d' dstportend='%d'/>\n  </rule>\n", gw.String(), p, p)
			fmt.Fprintf(&b, "  <rule action='accept' direction='in' priority='150'>\n    <tcp srcipaddr='%s' srcipmask='32' srcportstart='%d' srcportend='%d' state='ESTABLISHED,RELATED'/>\n  </rule>\n", gw.String(), p, p)
		}

		// Allow host-initiated SSH (22) and WinRM (5985-5986) provisioning traffic from bridge gateway.
		for _, portRange := range [][2]int{{22, 22}, {5985, 5986}} {
			fmt.Fprintf(&b, "  <rule action='accept' direction='in' priority='150'>\n    <tcp srcipaddr='%s' srcipmask='32' dstportstart='%d' dstportend='%d'/>\n  </rule>\n", gw.String(), portRange[0], portRange[1])
			fmt.Fprintf(&b, "  <rule action='accept' direction='out' priority='150'>\n    <tcp dstipaddr='%s' dstipmask='32' srcportstart='%d' srcportend='%d' state='ESTABLISHED,RELATED'/>\n  </rule>\n", gw.String(), portRange[0], portRange[1])
		}
	}

	// Block any other traffic between lab VMs and the host bridge IP.
	fmt.Fprintf(&b, "  <rule action='drop' direction='inout' priority='200'>\n    <all dstipaddr='%s' dstipmask='32'/>\n  </rule>\n", gw.String())
	fmt.Fprintf(&b, "  <rule action='drop' direction='inout' priority='200'>\n    <all srcipaddr='%s' srcipmask='32'/>\n  </rule>\n", gw.String())

	// Allow intra-segment VM-to-VM communication (statematch='false' permits both original and reply traffic).
	fmt.Fprintf(&b, "  <rule action='accept' direction='inout' priority='300' statematch='false'>\n    <all srcipaddr='%s' srcipmask='%d' dstipaddr='%s' dstipmask='%d'/>\n  </rule>\n", netAddr.String(), prefix.Bits(), netAddr.String(), prefix.Bits())

	// Default-deny all other outbound, host-LAN, or cross-range traffic when egress is denied.
	if net.Egress == "" || strings.EqualFold(net.Egress, "deny") {
		b.WriteString("  <rule action='drop' direction='inout' priority='900'>\n    <all/>\n  </rule>\n")
		b.WriteString("  <rule action='drop' direction='inout' priority='901'>\n    <all-ipv6/>\n  </rule>\n")
	}
	b.WriteString("</filter>\n")
	return b.String(), nil
}

func dedupSortedPorts(ports []int) []int {
	seen := make(map[int]struct{}, len(ports))
	out := make([]int, 0, len(ports))
	for _, p := range ports {
		if p <= 0 || p > 65535 {
			continue
		}
		if _, ok := seen[p]; !ok {
			seen[p] = struct{}{}
			out = append(out, p)
		}
	}
	sort.Ints(out)
	return out
}

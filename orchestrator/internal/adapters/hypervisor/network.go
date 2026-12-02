// SPDX-License-Identifier: MPL-2.0

package hypervisor

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/netip"

	"github.com/X-afe/meteor/orchestrator/internal/core/domain"
)

// NetworkName returns the deterministic libvirt network name for a range segment.
func NetworkName(rangeID, netName string) string {
	return fmt.Sprintf("meteor-%s-%s", rangeID, netName)
}

// BridgeName returns a deterministic Linux bridge interface name within the 15-char IFNAMSIZ limit.
func BridgeName(rangeID, netName string) string {
	sum := sha256.Sum256([]byte(rangeID + "/" + netName))
	return "mbr-" + hex.EncodeToString(sum[:4])
}

// BuildNetworkXML renders a libvirt <network> XML definition for an isolated cyber range segment.
// Networks with Egress == "deny" intentionally omit <forward> to enforce default-deny outbound isolation.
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

	vlanXML := ""
	if net.VLANID > 0 {
		vlanXML = fmt.Sprintf(
			"  <portgroup name='vlan-%d' default='yes'>\n    <vlan>\n      <tag id='%d'/>\n    </vlan>\n  </portgroup>\n",
			net.VLANID,
			net.VLANID,
		)
	}

	return fmt.Sprintf(
		"<network>\n  <name>%s</name>\n  <bridge name='%s' stp='on' delay='0'/>\n%s  <ip address='%s' prefix='%d'/>\n%s</network>\n",
		xmlEscape(libvirtNetName),
		xmlEscape(bridgeName),
		forwardXML,
		gw.String(),
		prefix.Bits(),
		vlanXML,
	), nil
}

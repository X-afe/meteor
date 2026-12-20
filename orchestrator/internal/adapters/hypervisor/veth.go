// SPDX-License-Identifier: MPL-2.0

package hypervisor

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
)

// LinkManager configures and tears down Linux bridge 802.1Q VLAN filtering and isolated vEth pairs.
type LinkManager interface {
	ConfigureBridgeVLAN(ctx context.Context, bridgeName, vethHost, vethPeer string, vlanID int) error
	TeardownBridgeVLAN(ctx context.Context, bridgeName, vethHost string, vlanID int) error
}

// VethPairNames returns deterministic Linux vEth interface names (host and peer ends)
// within the 15-character IFNAMSIZ limit for a range network segment.
func VethPairNames(rangeID, netName string) (hostEnd, peerEnd string) {
	sum := sha256.Sum256([]byte(rangeID + "/" + netName))
	prefix := "mv-" + hex.EncodeToString(sum[:4])
	return prefix + "a", prefix + "b"
}

type commandRunner func(ctx context.Context, name string, args ...string) ([]byte, error)

// LinuxLinkManager implements LinkManager using standard Linux iproute2 (ip/bridge) commands.
type LinuxLinkManager struct {
	runCmd commandRunner
}

// NewLinuxLinkManager returns a production LinuxLinkManager backed by ip and bridge commands.
func NewLinuxLinkManager() *LinuxLinkManager {
	return &LinuxLinkManager{
		runCmd: func(ctx context.Context, name string, args ...string) ([]byte, error) {
			return exec.CommandContext(ctx, name, args...).CombinedOutput()
		},
	}
}

// ConfigureBridgeVLAN enables 802.1Q VLAN filtering on bridgeName, tags the bridge self
// interface with vlanID, creates an isolated vEth pair attached to bridgeName with PVID untagged,
// and brings both vEth endpoints up.
func (m *LinuxLinkManager) ConfigureBridgeVLAN(ctx context.Context, bridgeName, vethHost, vethPeer string, vlanID int) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := validateIfName("bridge", bridgeName); err != nil {
		return err
	}
	if err := validateIfName("veth host", vethHost); err != nil {
		return err
	}
	if err := validateIfName("veth peer", vethPeer); err != nil {
		return err
	}
	if vlanID < 1 || vlanID > 4094 {
		return fmt.Errorf("hypervisor: invalid 802.1Q VLAN ID %d (must be 1-4094)", vlanID)
	}

	vid := strconv.Itoa(vlanID)

	if err := m.exec(ctx, "ip", "link", "set", "dev", bridgeName, "type", "bridge", "vlan_filtering", "1", "vlan_default_pvid", vid); err != nil {
		return fmt.Errorf("hypervisor: enable vlan_filtering (pvid %d) on bridge %q: %w", vlanID, bridgeName, err)
	}
	if err := m.exec(ctx, "bridge", "vlan", "add", "vid", vid, "dev", bridgeName, "self", "pvid", "untagged"); err != nil {
		return fmt.Errorf("hypervisor: tag bridge %q with VLAN %d: %w", bridgeName, vlanID, err)
	}

	if err := m.createVethPair(ctx, vethHost, vethPeer); err != nil {
		return fmt.Errorf("hypervisor: create veth pair %q/%q: %w", vethHost, vethPeer, err)
	}

	rollbackVeth := func() {
		_, _ = m.runCmd(ctx, "ip", "link", "del", "dev", vethHost)
	}

	if err := m.exec(ctx, "ip", "link", "set", "dev", vethHost, "master", bridgeName); err != nil {
		rollbackVeth()
		return fmt.Errorf("hypervisor: attach veth %q to bridge %q: %w", vethHost, bridgeName, err)
	}
	if err := m.exec(ctx, "bridge", "vlan", "add", "vid", vid, "dev", vethHost, "pvid", "untagged"); err != nil {
		rollbackVeth()
		return fmt.Errorf("hypervisor: set VLAN %d pvid untagged on veth %q: %w", vlanID, vethHost, err)
	}
	if err := m.exec(ctx, "ip", "link", "set", "dev", vethHost, "up"); err != nil {
		rollbackVeth()
		return fmt.Errorf("hypervisor: bring up veth %q: %w", vethHost, err)
	}
	if err := m.exec(ctx, "ip", "link", "set", "dev", vethPeer, "up"); err != nil {
		rollbackVeth()
		return fmt.Errorf("hypervisor: bring up veth peer %q: %w", vethPeer, err)
	}
	return nil
}

// TeardownBridgeVLAN removes the vEth VLAN entry, deletes the vEth pair, and removes the
// bridge self VLAN entry. Missing links or VLAN entries are ignored so teardown is idempotent.
func (m *LinuxLinkManager) TeardownBridgeVLAN(ctx context.Context, bridgeName, vethHost string, vlanID int) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	vid := strconv.Itoa(vlanID)
	var errs []error

	if strings.TrimSpace(vethHost) != "" {
		if vlanID > 0 {
			if err := m.execIgnoreAbsent(ctx, "bridge", "vlan", "del", "vid", vid, "dev", vethHost); err != nil {
				errs = append(errs, fmt.Errorf("hypervisor: remove VLAN %d from veth %q: %w", vlanID, vethHost, err))
			}
		}
		if err := m.execIgnoreAbsent(ctx, "ip", "link", "del", "dev", vethHost); err != nil {
			errs = append(errs, fmt.Errorf("hypervisor: delete veth %q: %w", vethHost, err))
		}
	}
	if strings.TrimSpace(bridgeName) != "" && vlanID > 0 {
		if err := m.execIgnoreAbsent(ctx, "bridge", "vlan", "del", "vid", vid, "dev", bridgeName, "self"); err != nil {
			errs = append(errs, fmt.Errorf("hypervisor: remove VLAN %d from bridge %q: %w", vlanID, bridgeName, err))
		}
	}
	return errors.Join(errs...)
}

func (m *LinuxLinkManager) createVethPair(ctx context.Context, vethHost, vethPeer string) error {
	out, err := m.runCmd(ctx, "ip", "link", "add", vethHost, "type", "veth", "peer", "name", vethPeer)
	if err == nil {
		return nil
	}
	if strings.Contains(strings.ToLower(string(out)+err.Error()), "file exists") {
		if delErr := m.execIgnoreAbsent(ctx, "ip", "link", "del", "dev", vethHost); delErr != nil {
			return delErr
		}
		return m.exec(ctx, "ip", "link", "add", vethHost, "type", "veth", "peer", "name", vethPeer)
	}
	return formatCmdErr("ip", []string{"link", "add", vethHost, "type", "veth", "peer", "name", vethPeer}, out, err)
}

func (m *LinuxLinkManager) exec(ctx context.Context, name string, args ...string) error {
	out, err := m.runCmd(ctx, name, args...)
	if err != nil {
		return formatCmdErr(name, args, out, err)
	}
	return nil
}

func (m *LinuxLinkManager) execIgnoreAbsent(ctx context.Context, name string, args ...string) error {
	out, err := m.runCmd(ctx, name, args...)
	if err == nil {
		return nil
	}
	msg := strings.ToLower(strings.TrimSpace(string(out)) + " " + err.Error())
	for _, marker := range []string{
		"cannot find device",
		"does not exist",
		"no such device",
		"not found",
		"no such file",
	} {
		if strings.Contains(msg, marker) {
			return nil
		}
	}
	return formatCmdErr(name, args, out, err)
}

func formatCmdErr(name string, args []string, out []byte, err error) error {
	trimmed := strings.TrimSpace(string(out))
	if trimmed != "" {
		return fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, trimmed)
	}
	return fmt.Errorf("%s %s: %w", name, strings.Join(args, " "), err)
}

func validateIfName(kind, name string) error {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return fmt.Errorf("hypervisor: %s interface name must not be empty", kind)
	}
	if len(trimmed) > 15 {
		return fmt.Errorf("hypervisor: %s interface name %q exceeds 15-character IFNAMSIZ limit", kind, trimmed)
	}
	return nil
}

type networkXMLMeta struct {
	XMLName     xml.Name `xml:"network"`
	Description string   `xml:"description"`
	Bridge      struct {
		Name string `xml:"name,attr"`
	} `xml:"bridge"`
	Metadata struct {
		Meteor *struct {
			VLAN struct {
				Tag struct {
					ID int `xml:"id,attr"`
				} `xml:"tag"`
			} `xml:"vlan"`
			Veth struct {
				Host string `xml:"host,attr"`
				Peer string `xml:"peer,attr"`
			} `xml:"veth"`
		} `xml:"network"`
	} `xml:"metadata"`
}

func parseNetworkBridgeMetadata(xmlDesc string) (bridgeName, vethHost string, vlanID int) {
	var doc networkXMLMeta
	if err := xml.Unmarshal([]byte(xmlDesc), &doc); err != nil {
		return "", "", 0
	}
	bridgeName = strings.TrimSpace(doc.Bridge.Name)
	if doc.Metadata.Meteor != nil {
		vlanID = doc.Metadata.Meteor.VLAN.Tag.ID
		vethHost = strings.TrimSpace(doc.Metadata.Meteor.Veth.Host)
	}

	var rangeID, segment string
	for _, field := range strings.Fields(doc.Description) {
		switch {
		case strings.HasPrefix(field, "range="):
			rangeID = strings.TrimPrefix(field, "range=")
		case strings.HasPrefix(field, "segment="):
			segment = strings.TrimPrefix(field, "segment=")
		case strings.HasPrefix(field, "vlan=") && vlanID == 0:
			if parsed, err := strconv.Atoi(strings.TrimPrefix(field, "vlan=")); err == nil && parsed > 0 {
				vlanID = parsed
			}
		}
	}
	if vethHost == "" && rangeID != "" && segment != "" {
		vethHost, _ = VethPairNames(rangeID, segment)
	}
	return bridgeName, vethHost, vlanID
}

//go:build darwin

package netcfg

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

const (
	// pfGuardAnchor is below "com.apple". The default main ruleset of macOS
	// evaluates all anchors there, thus the main ruleset stays unchanged.
	pfGuardAnchor = "com.apple/aws-vpn-cli"
	// pfGuardTokenPath holds the pf enable reference of the guard.
	pfGuardTokenPath = "/var/run/aws-vpn-cli/pf-token"

	pfctlPath = "/sbin/pfctl"
)

var (
	pfTokenRe   = regexp.MustCompile(`Token\s*:\s*(\d+)`)
	pfEnabledRe = regexp.MustCompile(`(?m)^Status:\s*Enabled`)
)

// darwinGuard is the macOS kill switch. macOS has one routing table, thus the
// guard cannot give the tunnel routes priority. It uses the pf packet filter
// to reject guarded traffic on each interface other than the tunnel.
type darwinGuard struct {
	anchor    string
	tokenPath string
}

func newOSGuard() Guard {
	return &darwinGuard{anchor: pfGuardAnchor, tokenPath: pfGuardTokenPath}
}

// NeedsPinnedRoute tells the Manager to keep the host route for the server.
// pf does not change routing, thus the server needs its own route.
func (g *darwinGuard) NeedsPinnedRoute() bool { return true }

func (g *darwinGuard) Engage(spec GuardSpec) error {
	rules, err := pfGuardRules(spec, darwinTrustedLocalPrefixes(spec))
	if err != nil {
		return err
	}
	if rules == "" {
		return g.flush()
	}
	// The load replaces the rules and the table in one transaction.
	if out, err := pfctl(rules, "-a", g.anchor, "-f", "-"); err != nil {
		return fmt.Errorf("netcfg: load pf anchor %s: %w: %s", g.anchor, err, out)
	}
	return g.ensureEnabled()
}

func (g *darwinGuard) Release() error {
	var errs []error
	if err := g.flush(); err != nil {
		errs = append(errs, err)
	}
	if token := g.readToken(); token != "" {
		// An old token is not valid after a restart of the system.
		_, _ = pfctl("", "-X", token)
	}
	if err := os.Remove(g.tokenPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		errs = append(errs, fmt.Errorf("netcfg: remove pf token: %w", err))
	}
	return errors.Join(errs...)
}

// flush removes the rules and the table of the anchor.
func (g *darwinGuard) flush() error {
	// A flush creates an anchor that does not exist. Do not touch pf then.
	list, err := pfctl("", "-s", "Anchors", "-v")
	if err == nil && !pfAnchorListed(list, g.anchor) {
		return nil
	}
	out, err := pfctl("", "-a", g.anchor, "-F", "all")
	if err != nil {
		return fmt.Errorf("netcfg: flush pf anchor %s: %w: %s", g.anchor, err, out)
	}
	_, _ = pfctl("", "-a", g.anchor, "-t", pfGuardTable, "-T", "kill")
	return nil
}

// ensureEnabled enables pf with a reference. The reference keeps pf enabled
// until Release, also when a different program releases its own reference.
func (g *darwinGuard) ensureEnabled() error {
	info, err := pfctl("", "-s", "info")
	if err != nil {
		return fmt.Errorf("netcfg: read pf status: %w: %s", err, info)
	}
	if pfEnabledRe.MatchString(info) && g.readToken() != "" {
		return nil
	}
	out, err := pfctl("", "-E")
	if err != nil {
		return fmt.Errorf("netcfg: enable pf: %w: %s", err, out)
	}
	m := pfTokenRe.FindStringSubmatch(out)
	if m == nil {
		return fmt.Errorf("netcfg: enable pf: no token in output: %s", out)
	}
	if old := g.readToken(); old != "" {
		_, _ = pfctl("", "-X", old)
	}
	if err := os.MkdirAll(filepath.Dir(g.tokenPath), 0o755); err != nil {
		return fmt.Errorf("netcfg: save pf token: %w", err)
	}
	if err := writeFileAtomic(g.tokenPath, []byte(m[1]+"\n"), 0o600); err != nil {
		return fmt.Errorf("netcfg: save pf token: %w", err)
	}
	return nil
}

func (g *darwinGuard) readToken() string {
	data, err := os.ReadFile(g.tokenPath)
	if err != nil {
		return ""
	}
	token := strings.TrimSpace(string(data))
	for _, c := range token {
		if c < '0' || c > '9' {
			return ""
		}
	}
	return token
}

func pfAnchorListed(list, anchor string) bool {
	for _, line := range strings.Split(list, "\n") {
		if strings.TrimSpace(line) == anchor {
			return true
		}
	}
	return false
}

func pfctl(stdin string, args ...string) (string, error) {
	cmd := exec.Command(pfctlPath, args...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	err := cmd.Run()
	return strings.TrimSpace(out.String()), err
}

// darwinTrustedLocalPrefixes returns the routes that stay reachable: routes
// on interfaces that do not carry a default route. Examples are virtual
// machine bridges and other VPN interfaces.
//
// Routes on an uplink interface are not trusted. The local network controls
// them through DHCP and router advertisements.
func darwinTrustedLocalPrefixes(spec GuardSpec) []netip.Prefix {
	untrusted := make(map[int]struct{})
	if spec.TunIface != "" {
		if ifi, err := net.InterfaceByName(spec.TunIface); err == nil {
			untrusted[ifi.Index] = struct{}{}
		}
	}

	type candidate struct {
		prefix    netip.Prefix
		linkIndex int
	}
	var candidates []candidate

	for _, af := range []int{unix.AF_INET, unix.AF_INET6} {
		rib, err := route.FetchRIB(af, route.RIBTypeRoute, 0)
		if err != nil {
			continue
		}
		msgs, err := route.ParseRIB(route.RIBTypeRoute, rib)
		if err != nil {
			continue
		}
		for _, m := range msgs {
			rm, ok := m.(*route.RouteMessage)
			if !ok || rm.Flags&unix.RTF_UP == 0 {
				continue
			}
			pfx, ok := darwinRoutePrefix(rm, af == unix.AF_INET)
			if !ok {
				continue
			}
			if pfx.Bits() == 0 {
				// A default route marks its interface as an uplink.
				untrusted[rm.Index] = struct{}{}
				continue
			}
			if rm.Index <= 0 || rm.Flags&(unix.RTF_REJECT|unix.RTF_BLACKHOLE) != 0 {
				continue
			}
			candidates = append(candidates, candidate{prefix: pfx, linkIndex: rm.Index})
		}
	}

	seen := make(map[netip.Prefix]struct{})
	var out []netip.Prefix
	for _, c := range candidates {
		if _, bad := untrusted[c.linkIndex]; bad {
			continue
		}
		addr := c.prefix.Addr().WithZone("")
		if addr.IsLinkLocalUnicast() || addr.IsMulticast() {
			continue
		}
		if _, dup := seen[c.prefix]; dup {
			continue
		}
		for _, guarded := range spec.Prefixes {
			if guarded.IsValid() && guarded.Overlaps(c.prefix) {
				seen[c.prefix] = struct{}{}
				out = append(out, c.prefix)
				break
			}
		}
	}
	return out
}

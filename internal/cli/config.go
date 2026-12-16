package cli

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// ProfileConfig stores per-profile connection defaults loaded automatically by `up`
// (including Waybar clicks) unless overridden by explicit CLI flags.
type ProfileConfig struct {
	DNSDomains []string `json:"dns_domains,omitempty"`
	NoDNS      bool     `json:"no_dns,omitempty"`
	// NoKillSwitch releases the VPN routes when the tunnel stops unexpectedly.
	NoKillSwitch bool   `json:"no_kill_switch,omitempty"`
	SAMLPort     uint16 `json:"saml_port,omitempty"`
	TimeoutSec   int    `json:"timeout_sec,omitempty"`
}

// UserConfig is the user-level JSON configuration persisted at
// ${XDG_CONFIG_HOME:-~/.config}/aws-vpn-cli/config.json.
type UserConfig struct {
	Profiles map[string]ProfileConfig `json:"profiles"`
}

// DefaultUserConfigPath returns the path to the user's aws-vpn-cli config.json.
// Honors AWS_VPN_CLI_CONFIG, then XDG_CONFIG_HOME, then ~/.config/aws-vpn-cli/config.json.
func DefaultUserConfigPath() (string, error) {
	if env := strings.TrimSpace(os.Getenv("AWS_VPN_CLI_CONFIG")); env != "" {
		return env, nil
	}
	if xdg := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME")); xdg != "" {
		return filepath.Join(xdg, "aws-vpn-cli", "config.json"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve home directory: %w", err)
	}
	return filepath.Join(home, ".config", "aws-vpn-cli", "config.json"), nil
}

// LoadUserConfig loads config.json from path. A missing file returns an empty UserConfig and nil error.
func LoadUserConfig(path string) (*UserConfig, error) {
	if path == "" {
		var err error
		path, err = DefaultUserConfigPath()
		if err != nil {
			return nil, err
		}
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return &UserConfig{Profiles: make(map[string]ProfileConfig)}, nil
		}
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}

	cfg := &UserConfig{}
	if len(strings.TrimSpace(string(raw))) > 0 {
		if err := json.Unmarshal(raw, cfg); err != nil {
			return nil, fmt.Errorf("parse config %s: %w", path, err)
		}
	}
	if cfg.Profiles == nil {
		cfg.Profiles = make(map[string]ProfileConfig)
	}
	return cfg, nil
}

// SaveUserConfig atomically writes cfg to path with mode 0600.
func SaveUserConfig(path string, cfg *UserConfig) error {
	if path == "" {
		var err error
		path, err = DefaultUserConfigPath()
		if err != nil {
			return err
		}
	}
	if cfg == nil {
		cfg = &UserConfig{Profiles: make(map[string]ProfileConfig)}
	}
	if cfg.Profiles == nil {
		cfg.Profiles = make(map[string]ProfileConfig)
	}

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create config directory %s: %w", dir, err)
	}

	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return fmt.Errorf("encode config: %w", err)
	}
	data = append(data, '\n')

	tmp, err := os.CreateTemp(dir, ".config-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp config: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func normalizeProfileDomains(domains []string) []string {
	seen := make(map[string]struct{}, len(domains))
	var out []string
	for _, raw := range domains {
		for _, part := range strings.Split(raw, ",") {
			d := strings.TrimSpace(part)
			d = strings.TrimPrefix(d, "~")
			d = strings.TrimSuffix(d, ".")
			if d == "" {
				continue
			}
			key := strings.ToLower(d)
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
			out = append(out, d)
		}
	}
	return out
}

func (e *cliEnv) runConfig(args []string) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		fmt.Fprint(e.stdout, `Usage:
  aws-vpn-cli config show [profile] [--json]
  aws-vpn-cli config set <profile> [--dns-domain <d> ...] [--clear-dns-domains] [--no-dns[=true|false]] [--no-kill-switch[=true|false]] [--saml-port <port>] [--timeout <dur>]
  aws-vpn-cli config unset <profile>
`)
		return nil
	}

	sub := args[0]
	rest := args[1:]

	switch sub {
	case "show":
		return e.runConfigShow(rest)
	case "set":
		return e.runConfigSet(rest)
	case "unset":
		return e.runConfigUnset(rest)
	default:
		return usageErrorf("unknown config action %q (expected show, set, or unset)", sub)
	}
}

func (e *cliEnv) runConfigShow(args []string) error {
	fs := e.newFlagSet("config show", "Usage: aws-vpn-cli config show [profile] [--json]")
	asJSON := fs.Bool("json", false, "output configuration as JSON")
	if err := parseInterspersedFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() > 1 {
		return usageErrorf("usage: aws-vpn-cli config show [profile] [--json]")
	}

	cfgPath, err := DefaultUserConfigPath()
	if err != nil {
		return err
	}
	cfg, err := LoadUserConfig(cfgPath)
	if err != nil {
		return err
	}

	if fs.NArg() == 1 {
		name := strings.TrimSuffix(strings.TrimSpace(fs.Arg(0)), ".ovpn")
		p, ok := cfg.Profiles[name]
		if *asJSON {
			enc := json.NewEncoder(e.stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(p)
		}
		if !ok {
			fmt.Fprintf(e.stdout, "No saved config for profile %q (%s).\n", name, cfgPath)
			return nil
		}
		printProfileConfig(e.stdout, name, p)
		return nil
	}

	if *asJSON {
		enc := json.NewEncoder(e.stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(cfg)
	}

	fmt.Fprintf(e.stdout, "Config file: %s\n", cfgPath)
	if len(cfg.Profiles) == 0 {
		fmt.Fprintln(e.stdout, "(no per-profile overrides configured)")
		return nil
	}
	names := make([]string, 0, len(cfg.Profiles))
	for name := range cfg.Profiles {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		fmt.Fprintln(e.stdout)
		printProfileConfig(e.stdout, name, cfg.Profiles[name])
	}
	return nil
}

func printProfileConfig(w interface{ Write([]byte) (int, error) }, name string, p ProfileConfig) {
	fmt.Fprintf(w, "[%s]\n", name)
	if len(p.DNSDomains) > 0 {
		fmt.Fprintf(w, "  dns_domains: %s\n", strings.Join(p.DNSDomains, ", "))
	}
	if p.NoDNS {
		fmt.Fprintf(w, "  no_dns:      true\n")
	}
	if p.NoKillSwitch {
		fmt.Fprintf(w, "  kill_switch: off\n")
	}
	if p.SAMLPort > 0 {
		fmt.Fprintf(w, "  saml_port:   %d\n", p.SAMLPort)
	}
	if p.TimeoutSec > 0 {
		fmt.Fprintf(w, "  timeout:     %ds\n", p.TimeoutSec)
	}
}

func (e *cliEnv) runConfigSet(args []string) error {
	fs := e.newFlagSet("config set", "Usage: aws-vpn-cli config set <profile> [--dns-domain <d> ...] [--clear-dns-domains] [--no-dns[=true|false]] [--saml-port <port>] [--timeout <dur>]")
	var dnsDomains stringSliceFlag
	fs.Var(&dnsDomains, "dns-domain", "split-DNS domain routed to VPN DNS (repeatable or comma-separated)")
	clearDNS := fs.Bool("clear-dns-domains", false, "clear saved split-DNS domains for this profile")
	noDNS := fs.Bool("no-dns", false, "skip applying VPN-pushed DNS servers for this profile")
	noKillSwitch := fs.Bool("no-kill-switch", false, "do not keep VPN routes blocked when the tunnel of this profile stops unexpectedly")
	samlPort := fs.Uint("saml-port", 0, "default local loopback port for AWS SAML ACS callback")
	timeout := fs.Duration("timeout", 0, "default connection/auth timeout (e.g. 120s)")

	if err := parseInterspersedFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return usageErrorf("usage: aws-vpn-cli config set <profile> [flags]")
	}

	visited := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) {
		visited[f.Name] = true
	})
	if len(visited) == 0 {
		return usageErrorf("specify at least one setting to update (--dns-domain, --clear-dns-domains, --no-dns, --no-kill-switch, --saml-port, --timeout)")
	}

	cfgPath, err := DefaultUserConfigPath()
	if err != nil {
		return err
	}
	cfg, err := LoadUserConfig(cfgPath)
	if err != nil {
		return err
	}

	name := strings.TrimSuffix(strings.TrimSpace(fs.Arg(0)), ".ovpn")
	p := cfg.Profiles[name]

	if visited["clear-dns-domains"] && *clearDNS {
		p.DNSDomains = nil
	}
	if visited["dns-domain"] {
		p.DNSDomains = normalizeProfileDomains([]string(dnsDomains))
	}
	if visited["no-dns"] {
		p.NoDNS = *noDNS
	}
	if visited["no-kill-switch"] {
		p.NoKillSwitch = *noKillSwitch
	}
	if visited["saml-port"] {
		if *samlPort > 65535 {
			return usageErrorf("invalid --saml-port %d (must be 0..65535)", *samlPort)
		}
		p.SAMLPort = uint16(*samlPort)
	}
	if visited["timeout"] {
		if *timeout < 0 {
			return usageErrorf("invalid --timeout %s (must be non-negative)", *timeout)
		}
		p.TimeoutSec = int(timeout.Seconds())
	}

	cfg.Profiles[name] = p
	if err := SaveUserConfig(cfgPath, cfg); err != nil {
		return err
	}
	fmt.Fprintf(e.stdout, "Saved config for %q in %s:\n", name, cfgPath)
	printProfileConfig(e.stdout, name, p)
	return nil
}

func (e *cliEnv) runConfigUnset(args []string) error {
	fs := e.newFlagSet("config unset", "Usage: aws-vpn-cli config unset <profile>")
	if err := parseInterspersedFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return usageErrorf("usage: aws-vpn-cli config unset <profile>")
	}

	cfgPath, err := DefaultUserConfigPath()
	if err != nil {
		return err
	}
	cfg, err := LoadUserConfig(cfgPath)
	if err != nil {
		return err
	}

	name := strings.TrimSuffix(strings.TrimSpace(fs.Arg(0)), ".ovpn")
	delete(cfg.Profiles, name)
	if err := SaveUserConfig(cfgPath, cfg); err != nil {
		return err
	}
	fmt.Fprintf(e.stdout, "Removed saved config for %q from %s.\n", name, cfgPath)
	return nil
}

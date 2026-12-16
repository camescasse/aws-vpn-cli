package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/camescasse/aws-vpn-cli/internal/ovpn"
	"github.com/camescasse/aws-vpn-cli/internal/trust"
)

const trustUsage = `Usage:
  aws-vpn-cli trust add <profile|path> [--name <name>]   Approve a profile (needs sudo)
  aws-vpn-cli trust remove <name|fingerprint>            Withdraw an approval (needs sudo)
  aws-vpn-cli trust list [--json]                        Show the approved profiles
  aws-vpn-cli trust show <profile|path>                  Show the fingerprint of a profile

The daemon runs as root and applies the routes and DNS servers that a VPN
server sends. It thus only accepts a profile from a user without root when an
administrator approved that profile. The approval covers the remotes, the CA,
the server name checks and the routing and DNS options of the profile. A
change to one of these needs a new approval.
`

func (e *cliEnv) runTrust(args []string) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		fmt.Fprint(e.stdout, trustUsage)
		return nil
	}

	sub := args[0]
	fs := e.newFlagSet("trust "+sub, strings.TrimSpace(trustUsage))
	storePath := fs.String("file", trust.DefaultPath, "approved-profile list")
	name := fs.String("name", "", "name to record for the profile (default: the profile file name)")
	jsonOut := fs.Bool("json", false, "output as JSON")
	if err := parseInterspersedFlags(fs, args[1:]); err != nil {
		return err
	}

	switch sub {
	case "add":
		if fs.NArg() != 1 {
			return usageErrorf("usage: aws-vpn-cli trust add <profile|path> [--name <name>]")
		}
		return e.trustAdd(*storePath, fs.Arg(0), *name)
	case "remove", "rm":
		if fs.NArg() != 1 {
			return usageErrorf("usage: aws-vpn-cli trust remove <name|fingerprint>")
		}
		return e.trustRemove(*storePath, fs.Arg(0))
	case "list", "ls":
		if fs.NArg() != 0 {
			return usageErrorf("usage: aws-vpn-cli trust list [--json]")
		}
		return e.trustList(*storePath, *jsonOut)
	case "show":
		if fs.NArg() != 1 {
			return usageErrorf("usage: aws-vpn-cli trust show <profile|path>")
		}
		_, cfg, err := loadProfileForTrust(fs.Arg(0))
		if err != nil {
			return err
		}
		e.printTrustSummary(cfg)
		return nil
	default:
		return usageErrorf("unknown trust action %q (expected add, remove, list, or show)", sub)
	}
}

func (e *cliEnv) trustAdd(storePath, arg, name string) error {
	profileName, cfg, err := loadProfileForTrust(arg)
	if err != nil {
		return err
	}
	if strings.TrimSpace(name) != "" {
		profileName = strings.TrimSpace(name)
	}

	store, err := trust.Load(storePath)
	if err != nil {
		return err
	}
	store.Add(trust.Entry{
		Fingerprint: cfg.TrustFingerprint(),
		Name:        profileName,
		Remotes:     trustRemotes(cfg),
		ServerName:  cfg.VerifyX509.Name,
		AddedAt:     time.Now().UTC().Truncate(time.Second),
	})
	if err := trust.Save(storePath, store); err != nil {
		if errors.Is(err, os.ErrPermission) {
			return fmt.Errorf("%w\n\nhint: the approved-profile list belongs to root; re-run with sudo", err)
		}
		return err
	}

	fmt.Fprintf(e.stdout, "Approved profile %q in %s:\n", profileName, storePath)
	e.printTrustSummary(cfg)
	return nil
}

func (e *cliEnv) trustRemove(storePath, key string) error {
	store, err := trust.Load(storePath)
	if err != nil {
		return err
	}
	key = strings.TrimSuffix(strings.TrimSpace(key), ".ovpn")
	if store.Remove(key) == 0 {
		return fmt.Errorf("no approved profile with name or fingerprint %q in %s", key, storePath)
	}
	if err := trust.Save(storePath, store); err != nil {
		if errors.Is(err, os.ErrPermission) {
			return fmt.Errorf("%w\n\nhint: the approved-profile list belongs to root; re-run with sudo", err)
		}
		return err
	}
	fmt.Fprintf(e.stdout, "Removed approval for %q from %s.\n", key, storePath)
	return nil
}

func (e *cliEnv) trustList(storePath string, jsonOut bool) error {
	store, err := trust.Load(storePath)
	if err != nil {
		return err
	}
	if jsonOut {
		if store.Profiles == nil {
			store.Profiles = []trust.Entry{}
		}
		enc := json.NewEncoder(e.stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(store.Profiles)
	}
	if len(store.Profiles) == 0 {
		fmt.Fprintf(e.stdout, "No approved profiles in %s.\n", storePath)
		return nil
	}
	tw := tabwriter.NewWriter(e.stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "NAME\tSERVER NAME\tREMOTES\tFINGERPRINT")
	for _, p := range store.Profiles {
		fp := p.Fingerprint
		if len(fp) > 16 {
			fp = fp[:16]
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", p.Name, p.ServerName, strings.Join(p.Remotes, ", "), fp)
	}
	return tw.Flush()
}

func (e *cliEnv) printTrustSummary(cfg *ovpn.Config) {
	fmt.Fprintf(e.stdout, "  Remotes:     %s\n", strings.Join(trustRemotes(cfg), ", "))
	fmt.Fprintf(e.stdout, "  Server name: %s (%s)\n", cfg.VerifyX509.Name, cfg.VerifyX509.Mode)
	if len(cfg.LocalOptions) > 0 {
		fmt.Fprintf(e.stdout, "  Local routing and DNS options: %s\n", strings.Join(cfg.LocalOptions, "; "))
	}
	fmt.Fprintf(e.stdout, "  Fingerprint: %s\n", cfg.TrustFingerprint())
}

func trustRemotes(cfg *ovpn.Config) []string {
	out := make([]string, 0, len(cfg.Remotes))
	for _, r := range cfg.Remotes {
		out = append(out, fmt.Sprintf("%s:%d/%s", r.Host, r.Port, r.Proto))
	}
	return out
}

// loadProfileForTrust loads a profile for the trust command. Under sudo, a
// short profile name refers to ~/.vpn of the user who ran sudo, not of root.
func loadProfileForTrust(arg string) (string, *ovpn.Config, error) {
	name, _, cfg, _, err := loadProfileConfigFull(sudoUserProfileArg(arg))
	if err != nil {
		return "", nil, err
	}
	return name, cfg, nil
}

func sudoUserProfileArg(arg string) string {
	raw := strings.TrimSpace(arg)
	sudoUser := os.Getenv("SUDO_USER")
	if raw == "" || sudoUser == "" || os.Geteuid() != 0 {
		return arg
	}
	if strings.ContainsAny(raw, `/\`) || strings.HasPrefix(raw, ".") || strings.HasPrefix(raw, "~") ||
		strings.HasSuffix(strings.ToLower(raw), ".ovpn") {
		return arg
	}
	u, err := user.Lookup(sudoUser)
	if err != nil || u.HomeDir == "" {
		return arg
	}
	return filepath.Join(u.HomeDir, ".vpn", raw+".ovpn")
}

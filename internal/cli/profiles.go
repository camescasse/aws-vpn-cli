package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"text/tabwriter"

	"github.com/camescasse/aws-vpn-cli/internal/ovpn"
)

// userHomeDirFn is overridable in tests.
var userHomeDirFn = os.UserHomeDir

// DefaultProfilesDir returns the default directory searched for short profile
// names (~/.vpn).
func DefaultProfilesDir() (string, error) {
	home, err := userHomeDirFn()
	if err != nil {
		return "", fmt.Errorf("determine home directory: %w", err)
	}
	return filepath.Join(home, ".vpn"), nil
}

// ResolveProfilePath resolves either a short profile name (e.g. "manta" ->
// "~/.vpn/manta.ovpn") or an explicit path (e.g. "./foo.ovpn", "~/my.ovpn",
// "/etc/vpn/corp.ovpn") into a logical profile name and absolute file path.
func ResolveProfilePath(arg string) (profileName string, absPath string, err error) {
	raw := strings.TrimSpace(arg)
	if raw == "" {
		return "", "", errors.New("profile name or path must not be empty")
	}

	isExplicitPath := strings.ContainsRune(raw, os.PathSeparator) ||
		strings.ContainsRune(raw, '/') ||
		strings.HasPrefix(raw, "~") ||
		strings.HasPrefix(raw, ".") ||
		strings.HasSuffix(strings.ToLower(raw), ".ovpn")

	if !isExplicitPath {
		dir, err := DefaultProfilesDir()
		if err != nil {
			return "", "", err
		}
		abs, err := filepath.Abs(filepath.Join(dir, raw+".ovpn"))
		if err != nil {
			return "", "", fmt.Errorf("resolve profile path: %w", err)
		}
		return raw, abs, nil
	}

	expanded := raw
	if raw == "~" || strings.HasPrefix(raw, "~/") {
		home, err := userHomeDirFn()
		if err != nil {
			return "", "", fmt.Errorf("determine home directory: %w", err)
		}
		if raw == "~" {
			expanded = home
		} else {
			expanded = filepath.Join(home, raw[2:])
		}
	}

	abs, err := filepath.Abs(expanded)
	if err != nil {
		return "", "", fmt.Errorf("resolve profile path %q: %w", arg, err)
	}

	base := filepath.Base(abs)
	name := stripOVPNExt(base)
	if name == "" || name == "." || name == string(os.PathSeparator) {
		name = base
	}
	return name, abs, nil
}

func stripOVPNExt(name string) string {
	if len(name) > 5 && strings.EqualFold(name[len(name)-5:], ".ovpn") {
		return name[:len(name)-5]
	}
	return name
}

// LoadProfileConfig resolves and reads an .ovpn profile as the unprivileged
// user, inlines any external ca/cert/key file references relative to the
// profile directory, and validates the resulting configuration via
// ovpn.ParseConfig before it is sent to the daemon.
func LoadProfileConfig(arg string) (profileName string, inlinedConfig string, err error) {
	name, inlined, _, _, err := loadProfileConfigFull(arg)
	if err != nil {
		return "", "", err
	}
	return name, inlined, nil
}

func loadProfileConfigFull(arg string) (profileName string, inlinedConfig string, parsed *ovpn.Config, absPath string, err error) {
	profileName, absPath, err = ResolveProfilePath(arg)
	if err != nil {
		return "", "", nil, "", err
	}

	rawBytes, err := os.ReadFile(absPath)
	if err != nil {
		return "", "", nil, "", fmt.Errorf("read profile %s: %w", absPath, err)
	}

	inlined, err := ovpn.InlineExternalFiles(string(rawBytes), filepath.Dir(absPath))
	if err != nil {
		return "", "", nil, "", fmt.Errorf("inline external files in %s: %w", absPath, err)
	}

	cfg, err := ovpn.ParseConfig(inlined)
	if err != nil {
		return "", "", nil, "", fmt.Errorf("invalid profile %s: %w", absPath, err)
	}
	if err := cfg.CheckServerIdentity(); err != nil {
		return "", "", nil, "", fmt.Errorf("invalid profile %s: %w", absPath, err)
	}

	return profileName, inlined, cfg, absPath, nil
}

// ProfileSummary describes a discovered .ovpn profile in the profiles directory.
type ProfileSummary struct {
	Name     string `json:"name"`
	Path     string `json:"path"`
	AuthMode string `json:"auth_mode,omitempty"`
	Remote   string `json:"remote,omitempty"`
	Proto    string `json:"proto,omitempty"`
	Error    string `json:"error,omitempty"`
}

func (e *cliEnv) runProfiles(args []string) error {
	fs := e.newFlagSet("profiles", "Usage: aws-vpn-cli profiles [--dir <path>] [--json]")
	dirFlag := fs.String("dir", "", "profiles directory (default ~/.vpn)")
	jsonOut := fs.Bool("json", false, "output profiles as JSON")
	if err := parseInterspersedFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return usageErrorf("unexpected argument %q", fs.Arg(0))
	}

	dir := strings.TrimSpace(*dirFlag)
	if dir == "" {
		var err error
		dir, err = DefaultProfilesDir()
		if err != nil {
			return err
		}
	} else if strings.HasPrefix(dir, "~/") || dir == "~" {
		home, err := userHomeDirFn()
		if err != nil {
			return fmt.Errorf("determine home directory: %w", err)
		}
		if dir == "~" {
			dir = home
		} else {
			dir = filepath.Join(home, dir[2:])
		}
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			if *jsonOut {
				fmt.Fprintln(e.stdout, "[]")
				return nil
			}
			fmt.Fprintf(e.stdout, "No profiles found (%s does not exist).\n", dir)
			return nil
		}
		return fmt.Errorf("read profiles directory %s: %w", dir, err)
	}

	var summaries []ProfileSummary
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		if !strings.HasSuffix(strings.ToLower(entry.Name()), ".ovpn") {
			continue
		}
		fullPath := filepath.Join(dir, entry.Name())
		name := stripOVPNExt(entry.Name())
		summary := ProfileSummary{
			Name: name,
			Path: fullPath,
		}
		_, _, cfg, _, loadErr := loadProfileConfigFull(fullPath)
		if loadErr != nil {
			summary.Error = loadErr.Error()
		} else {
			summary.AuthMode = string(cfg.EffectiveAuthMode())
			if len(cfg.Remotes) > 0 {
				r := cfg.Remotes[0]
				summary.Remote = fmt.Sprintf("%s:%d", r.Host, r.Port)
				summary.Proto = string(r.Proto)
			}
		}
		summaries = append(summaries, summary)
	}

	sort.Slice(summaries, func(i, j int) bool {
		return summaries[i].Name < summaries[j].Name
	})

	if *jsonOut {
		if summaries == nil {
			summaries = []ProfileSummary{}
		}
		enc := json.NewEncoder(e.stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(summaries)
	}

	if len(summaries) == 0 {
		fmt.Fprintf(e.stdout, "No .ovpn profiles found in %s.\n", dir)
		return nil
	}

	tw := tabwriter.NewWriter(e.stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "NAME\tAUTH MODE\tREMOTE\tPROTO")
	for _, s := range summaries {
		if s.Error != "" {
			fmt.Fprintf(tw, "%s\tinvalid\t%s\t-\n", s.Name, s.Error)
			continue
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", s.Name, s.AuthMode, s.Remote, s.Proto)
	}
	return tw.Flush()
}

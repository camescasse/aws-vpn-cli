package netcfg

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"time"
)

// DefaultStatePath returns the default runtime state file path used for
// crash-proof route and DNS cleanup on startup.
func DefaultStatePath() string {
	if runtime.GOOS == "darwin" {
		return "/var/run/aws-vpn-cli/state.json"
	}
	return "/run/aws-vpn-cli/state.json"
}

// PinnedRoute records the host route installed for the VPN server endpoint so it
// can be removed on clean disconnect or reaped after a crash.
type PinnedRoute struct {
	Prefix    string `json:"prefix"`
	Gateway   string `json:"gateway,omitempty"`
	LinkIndex int    `json:"link_index,omitempty"`
	Iface     string `json:"iface,omitempty"`
}

// State is persisted atomically before mutating host routes or DNS so a subsequent
// process startup can reap leftovers even after SIGKILL or power loss.
type State struct {
	TunIface         string       `json:"tun_iface"`
	PinnedRoute      *PinnedRoute `json:"pinned_route,omitempty"`
	DNSBackend       string       `json:"dns_backend,omitempty"`
	ResolvConfPath   string       `json:"resolv_conf_path,omitempty"`
	ResolvConfBackup string       `json:"resolv_conf_backup,omitempty"`
	AppliedAt        time.Time    `json:"applied_at"`
}

// LoadState reads and decodes the persisted state file.
// If the file does not exist, it returns (nil, nil).
func LoadState(path string) (*State, error) {
	if path == "" {
		path = DefaultStatePath()
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("netcfg: read state %q: %w", path, err)
	}
	var st State
	if err := json.Unmarshal(data, &st); err != nil {
		return nil, fmt.Errorf("netcfg: decode state %q: %w", path, err)
	}
	return &st, nil
}

// SaveState atomically writes st as JSON to path with mode 0600.
func SaveState(path string, st *State) error {
	if path == "" {
		path = DefaultStatePath()
	}
	if st == nil {
		return errors.New("netcfg: cannot save nil state")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return fmt.Errorf("netcfg: mkdir state dir: %w", err)
	}
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return fmt.Errorf("netcfg: encode state: %w", err)
	}
	data = append(data, '\n')
	if err := writeFileAtomic(path, data, 0o600); err != nil {
		return fmt.Errorf("netcfg: save state %q: %w", path, err)
	}
	return nil
}

// RemoveState deletes the state file if present. Missing files are ignored.
func RemoveState(path string) error {
	if path == "" {
		path = DefaultStatePath()
	}
	err := os.Remove(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("netcfg: remove state %q: %w", path, err)
	}
	return nil
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".aws-vpn-cli-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(perm); err != nil {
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

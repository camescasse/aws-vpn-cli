// Package trust keeps the list of VPN profiles that an administrator approved.
// The root daemon only connects to an approved profile when the request comes
// from a user that is not root.
package trust

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// DefaultPath is the approved-profile list. Only root can write it.
const DefaultPath = "/etc/aws-vpn-cli/trusted-profiles.json"

// Entry is one approved profile.
type Entry struct {
	// Fingerprint is ovpn.Config.TrustFingerprint of the approved profile.
	Fingerprint string    `json:"fingerprint"`
	Name        string    `json:"name"`
	Remotes     []string  `json:"remotes,omitempty"`
	ServerName  string    `json:"server_name,omitempty"`
	AddedAt     time.Time `json:"added_at"`
}

// Store is the content of the approved-profile list.
type Store struct {
	Profiles []Entry `json:"profiles"`
}

// Load reads the list at path. A missing file gives an empty list.
func Load(path string) (*Store, error) {
	if path == "" {
		path = DefaultPath
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return &Store{}, nil
		}
		return nil, fmt.Errorf("read trusted profiles %s: %w", path, err)
	}
	st := &Store{}
	if len(strings.TrimSpace(string(raw))) > 0 {
		if err := json.Unmarshal(raw, st); err != nil {
			return nil, fmt.Errorf("parse trusted profiles %s: %w", path, err)
		}
	}
	return st, nil
}

// LoadVerified does the same as Load, but it first makes sure that only root
// can change the list. The daemon uses it: a list that a normal user can write
// gives no protection.
func LoadVerified(path string) (*Store, error) {
	if path == "" {
		path = DefaultPath
	}
	for _, p := range []string{path, filepath.Dir(path)} {
		if err := checkRootOwned(p); err != nil {
			return nil, err
		}
	}
	return Load(path)
}

// Contains reports whether fingerprint is approved.
func (s *Store) Contains(fingerprint string) bool {
	for _, e := range s.Profiles {
		if e.Fingerprint == fingerprint {
			return true
		}
	}
	return false
}

// Add approves e. An entry with the same name or fingerprint is replaced, so
// that a changed profile does not keep its old approval.
func (s *Store) Add(e Entry) {
	kept := s.Profiles[:0]
	for _, old := range s.Profiles {
		if old.Fingerprint == e.Fingerprint || old.Name == e.Name {
			continue
		}
		kept = append(kept, old)
	}
	s.Profiles = append(kept, e)
	sort.Slice(s.Profiles, func(i, j int) bool { return s.Profiles[i].Name < s.Profiles[j].Name })
}

// Remove deletes the entries whose name or fingerprint is key. It returns the
// number of deleted entries.
func (s *Store) Remove(key string) int {
	kept := s.Profiles[:0]
	removed := 0
	for _, old := range s.Profiles {
		if old.Name == key || old.Fingerprint == key {
			removed++
			continue
		}
		kept = append(kept, old)
	}
	s.Profiles = kept
	return removed
}

// Save writes the list atomically with mode 0644 in a 0755 directory.
func Save(path string, s *Store) error {
	if path == "" {
		path = DefaultPath
	}
	if s == nil {
		s = &Store{}
	}
	if s.Profiles == nil {
		s.Profiles = []Entry{}
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create %s: %w", dir, err)
	}
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return fmt.Errorf("encode trusted profiles: %w", err)
	}
	data = append(data, '\n')

	tmp, err := os.CreateTemp(dir, ".trusted-profiles-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp file in %s: %w", dir, err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(0o644); err != nil {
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

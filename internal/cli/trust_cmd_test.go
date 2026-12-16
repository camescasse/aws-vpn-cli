package cli

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/camescasse/aws-vpn-cli/internal/trust"
)

func runTrustCLI(t *testing.T, args ...string) (string, error) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	err := RunWithContext(context.Background(), args, strings.NewReader(""), &stdout, &stderr)
	return stdout.String() + stderr.String(), err
}

func TestTrustCommandLifecycle(t *testing.T) {
	dir := t.TempDir()
	profile := writeTestProfile(t, dir, "corp.ovpn", "auth-federate")
	storePath := filepath.Join(dir, "etc", "trusted-profiles.json")

	out, err := runTrustCLI(t, "trust", "list", "--file", storePath)
	if err != nil || !strings.Contains(out, "No approved profiles") {
		t.Fatalf("trust list (empty) = %q, %v", out, err)
	}

	out, err = runTrustCLI(t, "trust", "add", profile, "--file", storePath)
	if err != nil {
		t.Fatalf("trust add: %v\n%s", err, out)
	}
	for _, want := range []string{`Approved profile "corp"`, "cvpn-endpoint-1234.prod.clientvpn.us-east-1.amazonaws.com:443/udp", "Fingerprint:"} {
		if !strings.Contains(out, want) {
			t.Errorf("trust add output lacks %q:\n%s", want, out)
		}
	}

	_, _, cfg, _, err := loadProfileConfigFull(profile)
	if err != nil {
		t.Fatalf("load profile: %v", err)
	}
	store, err := trust.Load(storePath)
	if err != nil {
		t.Fatalf("trust.Load: %v", err)
	}
	if !store.Contains(cfg.TrustFingerprint()) {
		t.Fatalf("the list does not contain the profile fingerprint: %+v", store.Profiles)
	}

	out, err = runTrustCLI(t, "trust", "show", profile)
	if err != nil || !strings.Contains(out, cfg.TrustFingerprint()) {
		t.Fatalf("trust show = %q, %v", out, err)
	}

	// A changed profile with the same name replaces the old approval.
	if err := os.WriteFile(profile, []byte(strings.Replace(mustRead(t, profile), "cvpn-endpoint-1234", "cvpn-endpoint-9999", 2)), 0o600); err != nil {
		t.Fatalf("rewrite profile: %v", err)
	}
	if out, err = runTrustCLI(t, "trust", "add", profile, "--file", storePath); err != nil {
		t.Fatalf("second trust add: %v\n%s", err, out)
	}
	store, _ = trust.Load(storePath)
	if len(store.Profiles) != 1 || store.Contains(cfg.TrustFingerprint()) {
		t.Fatalf("the old approval must be replaced: %+v", store.Profiles)
	}

	if out, err = runTrustCLI(t, "trust", "remove", "corp", "--file", storePath); err != nil {
		t.Fatalf("trust remove: %v\n%s", err, out)
	}
	store, _ = trust.Load(storePath)
	if len(store.Profiles) != 0 {
		t.Fatalf("the list must be empty after remove: %+v", store.Profiles)
	}
	if _, err = runTrustCLI(t, "trust", "remove", "corp", "--file", storePath); err == nil {
		t.Fatal("trust remove of an unknown profile must fail")
	}
}

func TestProfileWithoutServerNameIsRejected(t *testing.T) {
	dir := t.TempDir()
	profile := writeTestProfile(t, dir, "weak.ovpn", "auth-federate")
	raw := mustRead(t, profile)
	weak := strings.Replace(raw, "verify-x509-name cvpn-endpoint-1234.prod.clientvpn.us-east-1.amazonaws.com name\n", "", 1)
	if weak == raw {
		t.Fatal("the test profile has no verify-x509-name line")
	}
	if err := os.WriteFile(profile, []byte(weak), 0o600); err != nil {
		t.Fatalf("rewrite profile: %v", err)
	}
	if _, _, _, _, err := loadProfileConfigFull(profile); err == nil || !strings.Contains(err.Error(), "verify-x509-name") {
		t.Fatalf("loadProfileConfigFull = %v, want a verify-x509-name error", err)
	}
}

func mustRead(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(raw)
}

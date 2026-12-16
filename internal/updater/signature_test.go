package updater

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestApply_SignatureVerification(t *testing.T) {
	const archiveName = "aws-vpn-cli_0.2.0_linux_amd64.tar.gz"
	archive := buildTestTarGz(t, []tarEntry{{name: "aws-vpn-cli", body: []byte("new-binary"), mode: 0o755}})
	sum := sha256.Sum256(archive)
	checksums := []byte(fmt.Sprintf("%s  %s\n", hex.EncodeToString(sum[:]), archiveName))

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	otherPub, otherPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	sign := func(key ed25519.PrivateKey, data []byte) []byte {
		return []byte(base64.StdEncoding.EncodeToString(ed25519.Sign(key, data)) + "\n")
	}

	// An attacker who controls the release replaces the archive and makes a
	// checksums.txt that matches it.
	evilArchive := buildTestTarGz(t, []tarEntry{{name: "aws-vpn-cli", body: []byte("evil-binary"), mode: 0o755}})
	evilSum := sha256.Sum256(evilArchive)
	evilChecksums := []byte(fmt.Sprintf("%s  %s\n", hex.EncodeToString(evilSum[:]), archiveName))

	tests := []struct {
		name      string
		archive   []byte
		checksums []byte
		signature []byte // nil: the release has no signature asset
		keys      []ed25519.PublicKey
		wantErr   error
	}{
		{name: "valid signature", archive: archive, checksums: checksums, signature: sign(priv, checksums), keys: []ed25519.PublicKey{pub}},
		{name: "second trusted key (rotation)", archive: archive, checksums: checksums, signature: sign(otherPriv, checksums), keys: []ed25519.PublicKey{pub, otherPub}},
		{name: "no signature asset", archive: archive, checksums: checksums, keys: []ed25519.PublicKey{pub}, wantErr: ErrSignatureMissing},
		{name: "replaced archive and checksums, old signature", archive: evilArchive, checksums: evilChecksums, signature: sign(priv, checksums), keys: []ed25519.PublicKey{pub}, wantErr: ErrSignatureInvalid},
		{name: "replaced release signed by an unknown key", archive: evilArchive, checksums: evilChecksums, signature: sign(otherPriv, evilChecksums), keys: []ed25519.PublicKey{pub}, wantErr: ErrSignatureInvalid},
		{name: "malformed signature", archive: archive, checksums: checksums, signature: []byte("not base64!"), keys: []ed25519.PublicKey{pub}, wantErr: ErrSignatureInvalid},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/checksums.txt":
					_, _ = w.Write(tc.checksums)
				case "/checksums.txt.sig":
					_, _ = w.Write(tc.signature)
				case "/archive":
					_, _ = w.Write(tc.archive)
				default:
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()

			target := filepath.Join(t.TempDir(), "aws-vpn-cli")
			if err := os.WriteFile(target, []byte("old-binary"), 0o755); err != nil {
				t.Fatalf("write target: %v", err)
			}

			assets := []Asset{
				{Name: archiveName, BrowserDownloadURL: srv.URL + "/archive"},
				{Name: ChecksumsFilename, BrowserDownloadURL: srv.URL + "/checksums.txt"},
			}
			if tc.signature != nil {
				assets = append(assets, Asset{Name: SignatureFilename, BrowserDownloadURL: srv.URL + "/checksums.txt.sig"})
			}

			u := &Updater{
				CurrentVersion: "v0.1.0",
				HTTPClient:     srv.Client(),
				GOOS:           "linux",
				GOARCH:         "amd64",
				PublicKeys:     tc.keys,
				allowHTTP:      true,
			}
			err := u.Apply(context.Background(), &ReleaseInfo{TagName: "v0.2.0", Assets: assets}, target)

			got, readErr := os.ReadFile(target)
			if readErr != nil {
				t.Fatalf("read target: %v", readErr)
			}
			if tc.wantErr == nil {
				if err != nil {
					t.Fatalf("Apply: %v", err)
				}
				if string(got) != "new-binary" {
					t.Fatalf("target = %q, want the new binary", got)
				}
				return
			}
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("Apply error = %v, want %v", err, tc.wantErr)
			}
			if string(got) != "old-binary" {
				t.Fatalf("target = %q, the binary must not change on a signature failure", got)
			}
		})
	}
}

func TestBuiltInReleaseKeysAreValid(t *testing.T) {
	keys := (&Updater{}).publicKeys()
	if len(keys) == 0 || len(keys) != len(releasePublicKeys) {
		t.Fatalf("parsed %d of %d built-in release keys", len(keys), len(releasePublicKeys))
	}
}

func TestUpdaterRequiresHTTPS(t *testing.T) {
	u := &Updater{}
	if err := u.validateURL("https://github.com/x"); err != nil {
		t.Fatalf("HTTPS URL rejected: %v", err)
	}
	for _, raw := range []string{"http://github.com/x", "file:///etc/passwd", "ftp://example.com/x", "https://"} {
		if err := u.validateURL(raw); err == nil {
			t.Errorf("validateURL(%q) accepted an unsafe URL", raw)
		}
	}
}

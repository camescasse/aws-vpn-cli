package updater

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
)

func TestCompareVersion(t *testing.T) {
	tests := []struct {
		name string
		a    string
		b    string
		want int
	}{
		{name: "minor numeric ordering v0.1.0 vs v0.10.0", a: "v0.1.0", b: "v0.10.0", want: -1},
		{name: "minor numeric ordering reversed", a: "v0.10.0", b: "v0.1.0", want: 1},
		{name: "patch numeric ordering", a: "v0.9.9", b: "v0.9.10", want: -1},
		{name: "major bump", a: "v1.9.9", b: "v2.0.0", want: -1},
		{name: "equal with and without v prefix", a: "v1.2.3", b: "1.2.3", want: 0},
		{name: "equal with whitespace", a: " v1.2.3 ", b: "v1.2.3", want: 0},
		{name: "dev equals dev", a: "dev", b: "dev", want: 0},
		{name: "dev case insensitive", a: "DEV", b: "dev", want: 0},
		{name: "empty equals dev", a: "", b: "dev", want: 0},
		{name: "dev older than release", a: "dev", b: "v0.0.1", want: -1},
		{name: "release newer than dev", a: "v0.0.1", b: "dev", want: 1},
		{name: "dev older than prerelease", a: "dev", b: "v0.0.1-alpha.1", want: -1},
		{name: "prerelease older than release", a: "v1.0.0-rc.1", b: "v1.0.0", want: -1},
		{name: "release newer than prerelease", a: "v1.0.0", b: "v1.0.0-rc.1", want: 1},
		{name: "prerelease numeric identifiers", a: "v1.0.0-rc.2", b: "v1.0.0-rc.10", want: -1},
		{name: "prerelease numeric lower than alpha", a: "v1.0.0-alpha.1", b: "v1.0.0-alpha.beta", want: -1},
		{name: "prerelease fewer fields lower", a: "v1.0.0-alpha", b: "v1.0.0-alpha.1", want: -1},
		{name: "prerelease lexical order", a: "v1.0.0-alpha", b: "v1.0.0-beta", want: -1},
		{name: "prerelease beta vs rc", a: "v1.0.0-beta.11", b: "v1.0.0-rc.1", want: -1},
		{name: "build metadata ignored", a: "v1.2.3+build.1", b: "v1.2.3+build.999", want: 0},
		{name: "prerelease with build metadata ignored", a: "v1.2.3-rc.1+abc", b: "v1.2.3-rc.1+def", want: 0},
		{name: "non-semver older than valid semver", a: "dirty-abc123", b: "v0.1.0", want: -1},
		{name: "valid semver newer than non-semver", a: "v0.1.0", b: "dirty-abc123", want: 1},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := CompareVersion(tc.a, tc.b)
			if got != tc.want {
				t.Fatalf("CompareVersion(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
			}
			// Verify antisymmetry.
			rev := CompareVersion(tc.b, tc.a)
			if rev != -tc.want {
				t.Fatalf("CompareVersion(%q, %q) = %d, want %d (antisymmetry)", tc.b, tc.a, rev, -tc.want)
			}
		})
	}

	// Verify full SemVer 2.0.0 precedence ordering chain.
	ordered := []string{
		"dev",
		"v0.1.0",
		"v0.2.0",
		"v0.10.0",
		"v1.0.0-alpha",
		"v1.0.0-alpha.1",
		"v1.0.0-alpha.2",
		"v1.0.0-alpha.10",
		"v1.0.0-alpha.beta",
		"v1.0.0-beta",
		"v1.0.0-beta.2",
		"v1.0.0-beta.11",
		"v1.0.0-rc.1",
		"v1.0.0",
		"v1.0.1",
	}
	for i := 0; i < len(ordered); i++ {
		for j := i + 1; j < len(ordered); j++ {
			if got := CompareVersion(ordered[i], ordered[j]); got != -1 {
				t.Errorf("CompareVersion(%q, %q) = %d, want -1", ordered[i], ordered[j], got)
			}
		}
	}
}

func TestParseSemver_Invalid(t *testing.T) {
	invalid := []string{
		"",
		"v",
		"dev",
		"v1",
		"v1.2",
		"v1.2.3.4",
		"v01.2.3",
		"v1.02.3",
		"v1.2.03",
		"v-1.2.3",
		"v1.2.3-",
		"v1.2.3+",
		"v1.2.3-alpha..1",
		"v1.2.3-alpha_1",
		"v1.2.3+build..1",
	}
	for _, raw := range invalid {
		if _, err := ParseSemver(raw); !errors.Is(err, ErrInvalidVersion) {
			t.Errorf("ParseSemver(%q) error = %v, want ErrInvalidVersion", raw, err)
		}
	}
}

func TestCheck_UpToDateAndUpdateAvailable(t *testing.T) {
	var gotPath, gotAccept, gotUA string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotAccept = r.Header.Get("Accept")
		gotUA = r.Header.Get("User-Agent")
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(ReleaseInfo{
			TagName: "v0.10.0",
			Name:    "Release v0.10.0",
			HTMLURL: "https://github.com/camescasse/aws-vpn-cli/releases/tag/v0.10.0",
		})
	}))
	defer srv.Close()

	tests := []struct {
		name           string
		currentVersion string
		wantUpdate     bool
	}{
		{name: "already up to date", currentVersion: "v0.10.0", wantUpdate: false},
		{name: "already up to date without v prefix", currentVersion: "0.10.0", wantUpdate: false},
		{name: "running newer version", currentVersion: "v0.11.0", wantUpdate: false},
		{name: "update available", currentVersion: "v0.1.0", wantUpdate: true},
		{name: "dev treats release as update", currentVersion: "dev", wantUpdate: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			u := &Updater{
				CurrentVersion: tc.currentVersion,
				APIBaseURL:     srv.URL,
				HTTPClient:     srv.Client(),
				allowHTTP:      true,
				skipSignature:  true,
			}
			rel, updateAvailable, err := u.Check(context.Background())
			if err != nil {
				t.Fatalf("Check() unexpected error: %v", err)
			}
			if rel == nil || rel.TagName != "v0.10.0" {
				t.Fatalf("Check() release = %+v, want TagName v0.10.0", rel)
			}
			if updateAvailable != tc.wantUpdate {
				t.Fatalf("Check() updateAvailable = %v, want %v", updateAvailable, tc.wantUpdate)
			}
		})
	}

	if gotPath != "/repos/camescasse/aws-vpn-cli/releases/latest" {
		t.Errorf("request path = %q, want /repos/camescasse/aws-vpn-cli/releases/latest", gotPath)
	}
	if gotAccept != "application/vnd.github+json" {
		t.Errorf("Accept header = %q, want application/vnd.github+json", gotAccept)
	}
	if !strings.HasPrefix(gotUA, "aws-vpn-cli/") {
		t.Errorf("User-Agent = %q, want aws-vpn-cli/* prefix", gotUA)
	}
}

func TestCheck_Errors(t *testing.T) {
	tests := []struct {
		name       string
		statusCode int
		body       string
	}{
		{name: "404 not found", statusCode: http.StatusNotFound, body: `{"message":"Not Found"}`},
		{name: "403 rate limited", statusCode: http.StatusForbidden, body: `{"message":"API rate limit exceeded"}`},
		{name: "500 server error", statusCode: http.StatusInternalServerError, body: "internal error"},
		{name: "invalid JSON", statusCode: http.StatusOK, body: "{not json"},
		{name: "invalid semver tag", statusCode: http.StatusOK, body: `{"tag_name":"not-semver"}`},
		{name: "draft release rejected", statusCode: http.StatusOK, body: `{"tag_name":"v1.0.0","draft":true}`},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.statusCode)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()

			u := &Updater{
				CurrentVersion: "v0.1.0",
				APIBaseURL:     srv.URL,
				HTTPClient:     srv.Client(),
				allowHTTP:      true,
				skipSignature:  true,
			}
			rel, available, err := u.Check(context.Background())
			if err == nil {
				t.Fatalf("Check() expected error, got release=%+v available=%v", rel, available)
			}
		})
	}
}

func TestApply_ValidUpgrade(t *testing.T) {
	const (
		releaseTag = "v0.2.0"
		goos       = "linux"
		goarch     = "amd64"
	)
	archiveName := fmt.Sprintf("aws-vpn-cli_0.2.0_%s_%s.tar.gz", goos, goarch)
	newBinaryPayload := []byte("#!/bin/sh\necho aws-vpn-cli v0.2.0\n")

	archiveBytes := buildTestTarGz(t, []tarEntry{
		{name: "README.md", body: []byte("# aws-vpn-cli\n"), mode: 0o644},
		{name: "aws-vpn-cli", body: newBinaryPayload, mode: 0o755},
	})
	sum := sha256.Sum256(archiveBytes)
	checksumsContent := fmt.Sprintf(
		"%s  aws-vpn-cli_0.2.0_darwin_arm64.tar.gz\n%s  %s\n",
		strings.Repeat("a", 64),
		hex.EncodeToString(sum[:]),
		archiveName,
	)

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/camescasse/aws-vpn-cli/releases/latest":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(ReleaseInfo{
				TagName: releaseTag,
				Assets: []Asset{
					{
						Name:               "aws-vpn-cli_0.2.0_darwin_arm64.tar.gz",
						BrowserDownloadURL: srv.URL + "/downloads/darwin.tar.gz",
					},
					{
						Name:               archiveName,
						BrowserDownloadURL: srv.URL + "/downloads/" + archiveName,
						Size:               int64(len(archiveBytes)),
					},
					{
						Name:               ChecksumsFilename,
						BrowserDownloadURL: srv.URL + "/downloads/" + ChecksumsFilename,
						Size:               int64(len(checksumsContent)),
					},
				},
			})
		case "/downloads/" + ChecksumsFilename:
			_, _ = w.Write([]byte(checksumsContent))
		case "/downloads/" + archiveName:
			_, _ = w.Write(archiveBytes)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	dir := t.TempDir()
	targetPath := filepath.Join(dir, "aws-vpn-cli")
	oldContent := []byte("old-binary-v0.1.0")
	if err := os.WriteFile(targetPath, oldContent, 0o644); err != nil {
		t.Fatalf("write initial target binary: %v", err)
	}
	oldInfo, err := os.Stat(targetPath)
	if err != nil {
		t.Fatalf("stat initial target: %v", err)
	}

	u := &Updater{
		CurrentVersion: "v0.1.0",
		APIBaseURL:     srv.URL,
		HTTPClient:     srv.Client(),
		allowHTTP:      true,
		skipSignature:  true,
		GOOS:           goos,
		GOARCH:         goarch,
	}

	rel, updateAvailable, err := u.Check(context.Background())
	if err != nil {
		t.Fatalf("Check() error: %v", err)
	}
	if !updateAvailable {
		t.Fatalf("Check() updateAvailable = false, want true")
	}

	if err := u.Apply(context.Background(), rel, targetPath); err != nil {
		t.Fatalf("Apply() unexpected error: %v", err)
	}

	gotBytes, err := os.ReadFile(targetPath)
	if err != nil {
		t.Fatalf("read updated target binary: %v", err)
	}
	if !bytes.Equal(gotBytes, newBinaryPayload) {
		t.Fatalf("updated binary content = %q, want %q", gotBytes, newBinaryPayload)
	}

	newInfo, err := os.Stat(targetPath)
	if err != nil {
		t.Fatalf("stat updated target: %v", err)
	}
	if gotPerm := newInfo.Mode().Perm(); gotPerm != 0o755 {
		t.Fatalf("updated binary permissions = %04o, want 0755", gotPerm)
	}

	// Verify replacement happened atomically via rename (new inode on Unix).
	if runtime.GOOS != "windows" {
		oldStat, ok1 := oldInfo.Sys().(*syscall.Stat_t)
		newStat, ok2 := newInfo.Sys().(*syscall.Stat_t)
		if ok1 && ok2 && oldStat.Ino == newStat.Ino {
			t.Fatalf("expected atomic rename to replace inode, but inode %d stayed identical", newStat.Ino)
		}
	}

	// Ensure no temporary staging files were left behind.
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("readdir %s: %v", dir, err)
	}
	if len(entries) != 1 || entries[0].Name() != "aws-vpn-cli" {
		t.Fatalf("unexpected leftover files in target dir: %v", entryNames(entries))
	}
}

func TestApply_TamperedChecksumLeavesOriginalUntouched(t *testing.T) {
	const (
		releaseTag  = "v0.3.0"
		archiveName = "aws-vpn-cli_0.3.0_linux_amd64.tar.gz"
	)

	// Intentionally serve non-gzip garbage so that if extraction ran before
	// checksum verification, we'd see a gzip error instead of ErrChecksumMismatch.
	tamperedBytes := []byte("NOT-EVEN-A-GZIP-TAMPERED-PAYLOAD")
	wrongChecksum := strings.Repeat("0", 64) + "  " + archiveName + "\n"

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/checksums.txt":
			_, _ = w.Write([]byte(wrongChecksum))
		case "/archive.tar.gz":
			_, _ = w.Write(tamperedBytes)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	dir := t.TempDir()
	targetPath := filepath.Join(dir, "aws-vpn-cli")
	original := []byte("original-trusted-binary")
	if err := os.WriteFile(targetPath, original, 0o755); err != nil {
		t.Fatalf("write original binary: %v", err)
	}

	u := &Updater{
		CurrentVersion: "v0.1.0",
		HTTPClient:     srv.Client(),
		allowHTTP:      true,
		skipSignature:  true,
		GOOS:           "linux",
		GOARCH:         "amd64",
	}
	rel := &ReleaseInfo{
		TagName: releaseTag,
		Assets: []Asset{
			{Name: archiveName, BrowserDownloadURL: srv.URL + "/archive.tar.gz"},
			{Name: ChecksumsFilename, BrowserDownloadURL: srv.URL + "/checksums.txt"},
		},
	}

	err := u.Apply(context.Background(), rel, targetPath)
	if !errors.Is(err, ErrChecksumMismatch) {
		t.Fatalf("Apply() error = %v, want ErrChecksumMismatch", err)
	}

	// Verify original binary is completely intact and no staging files remain.
	got, err := os.ReadFile(targetPath)
	if err != nil {
		t.Fatalf("read original binary: %v", err)
	}
	if !bytes.Equal(got, original) {
		t.Fatalf("original binary was modified: got %q, want %q", got, original)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("readdir: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("unexpected leftover files after failed update: %v", entryNames(entries))
	}
}

func TestApply_MissingAssetsAndHTTPErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/checksums-ok":
			_, _ = w.Write([]byte(strings.Repeat("b", 64) + "  aws-vpn-cli_1.0.0_linux_amd64.tar.gz\n"))
		case "/checksums-missing-entry":
			_, _ = w.Write([]byte(strings.Repeat("b", 64) + "  aws-vpn-cli_1.0.0_darwin_arm64.tar.gz\n"))
		case "/fail-500":
			http.Error(w, "boom", http.StatusInternalServerError)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	u := &Updater{
		CurrentVersion: "v0.1.0",
		HTTPClient:     srv.Client(),
		allowHTTP:      true,
		skipSignature:  true,
		GOOS:           "linux",
		GOARCH:         "amd64",
	}

	tests := []struct {
		name    string
		release *ReleaseInfo
		wantErr error
	}{
		{
			name: "missing platform archive asset",
			release: &ReleaseInfo{
				TagName: "v1.0.0",
				Assets: []Asset{
					{Name: "aws-vpn-cli_1.0.0_darwin_arm64.tar.gz", BrowserDownloadURL: srv.URL + "/ok"},
					{Name: ChecksumsFilename, BrowserDownloadURL: srv.URL + "/checksums-ok"},
				},
			},
			wantErr: ErrAssetNotFound,
		},
		{
			name: "missing checksums.txt asset",
			release: &ReleaseInfo{
				TagName: "v1.0.0",
				Assets: []Asset{
					{Name: "aws-vpn-cli_1.0.0_linux_amd64.tar.gz", BrowserDownloadURL: srv.URL + "/ok"},
				},
			},
			wantErr: ErrAssetNotFound,
		},
		{
			name: "checksums.txt lacks entry for platform archive",
			release: &ReleaseInfo{
				TagName: "v1.0.0",
				Assets: []Asset{
					{Name: "aws-vpn-cli_1.0.0_linux_amd64.tar.gz", BrowserDownloadURL: srv.URL + "/ok"},
					{Name: ChecksumsFilename, BrowserDownloadURL: srv.URL + "/checksums-missing-entry"},
				},
			},
			wantErr: ErrChecksumNotFound,
		},
		{
			name: "HTTP 500 downloading checksums.txt",
			release: &ReleaseInfo{
				TagName: "v1.0.0",
				Assets: []Asset{
					{Name: "aws-vpn-cli_1.0.0_linux_amd64.tar.gz", BrowserDownloadURL: srv.URL + "/ok"},
					{Name: ChecksumsFilename, BrowserDownloadURL: srv.URL + "/fail-500"},
				},
			},
		},
		{
			name: "HTTP 404 downloading archive",
			release: &ReleaseInfo{
				TagName: "v1.0.0",
				Assets: []Asset{
					{Name: "aws-vpn-cli_1.0.0_linux_amd64.tar.gz", BrowserDownloadURL: srv.URL + "/missing"},
					{Name: ChecksumsFilename, BrowserDownloadURL: srv.URL + "/checksums-ok"},
				},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			targetPath := filepath.Join(dir, "aws-vpn-cli")
			original := []byte("keep-me")
			if err := os.WriteFile(targetPath, original, 0o755); err != nil {
				t.Fatal(err)
			}

			err := u.Apply(context.Background(), tc.release, targetPath)
			if err == nil {
				t.Fatalf("Apply() expected error, got nil")
			}
			if tc.wantErr != nil && !errors.Is(err, tc.wantErr) {
				t.Fatalf("Apply() error = %v, want %v", err, tc.wantErr)
			}

			got, _ := os.ReadFile(targetPath)
			if !bytes.Equal(got, original) {
				t.Fatalf("original binary altered on error: got %q, want %q", got, original)
			}
		})
	}
}

func TestApply_SecurityGuards(t *testing.T) {
	t.Run("rejects tar slip path traversal", func(t *testing.T) {
		archive := buildTestTarGz(t, []tarEntry{
			{name: "aws-vpn-cli", body: []byte("valid-binary"), mode: 0o755},
			{name: "../../etc/evil", body: []byte("pwn"), mode: 0o644},
		})
		err, preserved := runApplyWithArchive(t, archive, nil)
		if !errors.Is(err, ErrPathTraversal) {
			t.Fatalf("Apply() error = %v, want ErrPathTraversal", err)
		}
		if !preserved {
			t.Fatalf("original binary was modified on path traversal failure")
		}
	})

	t.Run("rejects absolute tar entry path", func(t *testing.T) {
		archive := buildTestTarGz(t, []tarEntry{
			{name: "/usr/local/bin/aws-vpn-cli", body: []byte("evil"), mode: 0o755},
		})
		err, preserved := runApplyWithArchive(t, archive, nil)
		if !errors.Is(err, ErrPathTraversal) {
			t.Fatalf("Apply() error = %v, want ErrPathTraversal", err)
		}
		if !preserved {
			t.Fatalf("original binary was modified on absolute path failure")
		}
	})

	t.Run("rejects symlink masquerading as binary", func(t *testing.T) {
		archive := buildTestTarGz(t, []tarEntry{
			{name: "aws-vpn-cli", typeflag: tar.TypeSymlink, linkname: "/etc/passwd"},
		})
		err, preserved := runApplyWithArchive(t, archive, nil)
		if err == nil {
			t.Fatalf("Apply() expected error for symlink binary entry")
		}
		if !preserved {
			t.Fatalf("original binary was modified on symlink failure")
		}
	})

	t.Run("rejects missing binary in archive", func(t *testing.T) {
		archive := buildTestTarGz(t, []tarEntry{
			{name: "README.md", body: []byte("no binary here"), mode: 0o644},
		})
		err, preserved := runApplyWithArchive(t, archive, nil)
		if !errors.Is(err, ErrBinaryNotFound) {
			t.Fatalf("Apply() error = %v, want ErrBinaryNotFound", err)
		}
		if !preserved {
			t.Fatalf("original binary was modified when binary missing")
		}
	})

	t.Run("rejects archive exceeding download cap", func(t *testing.T) {
		archive := buildTestTarGz(t, []tarEntry{
			{name: "aws-vpn-cli", body: bytes.Repeat([]byte("A"), 4096), mode: 0o755},
		})
		err, preserved := runApplyWithArchive(t, archive, func(u *Updater) {
			u.MaxArchiveBytes = 64
		})
		if !errors.Is(err, ErrSizeLimitExceeded) {
			t.Fatalf("Apply() error = %v, want ErrSizeLimitExceeded", err)
		}
		if !preserved {
			t.Fatalf("original binary was modified when archive size limit exceeded")
		}
	})

	t.Run("rejects decompression size bomb in binary", func(t *testing.T) {
		// 256 KiB of zeros compresses to ~300 bytes in gzip, bypassing download cap
		// but tripping the binary size limit.
		bomb := bytes.Repeat([]byte{0}, 256*1024)
		archive := buildTestTarGz(t, []tarEntry{
			{name: "aws-vpn-cli", body: bomb, mode: 0o755},
		})
		err, preserved := runApplyWithArchive(t, archive, func(u *Updater) {
			u.MaxDecompressedBytes = 16 * 1024
			u.MaxBinaryBytes = 16 * 1024
		})
		if !errors.Is(err, ErrSizeLimitExceeded) {
			t.Fatalf("Apply() error = %v, want ErrSizeLimitExceeded", err)
		}
		if !preserved {
			t.Fatalf("original binary was modified on decompression bomb failure")
		}
	})

	t.Run("rejects decompression size bomb in unrelated file", func(t *testing.T) {
		// Bomb hidden inside README.md before aws-vpn-cli must trip strictLimitReader.
		bomb := bytes.Repeat([]byte{0}, 256*1024)
		archive := buildTestTarGz(t, []tarEntry{
			{name: "README.md", body: bomb, mode: 0o644},
			{name: "aws-vpn-cli", body: []byte("small-bin"), mode: 0o755},
		})
		err, preserved := runApplyWithArchive(t, archive, func(u *Updater) {
			u.MaxDecompressedBytes = 16 * 1024
			u.MaxBinaryBytes = 16 * 1024
		})
		if !errors.Is(err, ErrSizeLimitExceeded) {
			t.Fatalf("Apply() error = %v, want ErrSizeLimitExceeded", err)
		}
		if !preserved {
			t.Fatalf("original binary was modified on non-binary decompression bomb failure")
		}
	})

	t.Run("accepts dot-slash binary path and binary-mode checksum asterisk", func(t *testing.T) {
		const archiveName = "aws-vpn-cli_1.0.0_linux_amd64.tar.gz"
		payload := []byte("dot-slash-binary-payload")
		archive := buildTestTarGz(t, []tarEntry{
			{name: "./aws-vpn-cli", body: payload, mode: 0o755},
		})
		sum := sha256.Sum256(archive)
		checksums := fmt.Sprintf("%s *%s\r\n", strings.ToUpper(hex.EncodeToString(sum[:])), archiveName)

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/checksums.txt":
				_, _ = w.Write([]byte(checksums))
			case "/archive.tar.gz":
				_, _ = w.Write(archive)
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		targetPath := filepath.Join(t.TempDir(), "aws-vpn-cli")
		u := &Updater{
			CurrentVersion: "v0.1.0",
			HTTPClient:     srv.Client(),
			allowHTTP:      true,
			skipSignature:  true,
			GOOS:           "linux",
			GOARCH:         "amd64",
		}
		rel := &ReleaseInfo{
			TagName: "v1.0.0",
			Assets: []Asset{
				{Name: archiveName, BrowserDownloadURL: srv.URL + "/archive.tar.gz"},
				{Name: ChecksumsFilename, BrowserDownloadURL: srv.URL + "/checksums.txt"},
			},
		}
		if err := u.Apply(context.Background(), rel, targetPath); err != nil {
			t.Fatalf("Apply() error = %v", err)
		}
		got, err := os.ReadFile(targetPath)
		if err != nil {
			t.Fatalf("read target: %v", err)
		}
		if !bytes.Equal(got, payload) {
			t.Fatalf("binary content = %q, want %q", got, payload)
		}
	})
}

type tarEntry struct {
	name     string
	body     []byte
	mode     int64
	typeflag byte
	linkname string
}

func buildTestTarGz(t *testing.T, entries []tarEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)

	for _, e := range entries {
		tf := e.typeflag
		if tf == 0 {
			tf = tar.TypeReg
		}
		mode := e.mode
		if mode == 0 {
			mode = 0o644
		}
		hdr := &tar.Header{
			Name:     e.name,
			Mode:     mode,
			Size:     int64(len(e.body)),
			Typeflag: tf,
			Linkname: e.linkname,
		}
		if tf != tar.TypeReg {
			hdr.Size = 0
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatalf("tar WriteHeader(%q): %v", e.name, err)
		}
		if tf == tar.TypeReg && len(e.body) > 0 {
			if _, err := tw.Write(e.body); err != nil {
				t.Fatalf("tar Write(%q): %v", e.name, err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("tar Close: %v", err)
	}
	if err := gz.Close(); err != nil {
		t.Fatalf("gzip Close: %v", err)
	}
	return buf.Bytes()
}

func runApplyWithArchive(t *testing.T, archiveBytes []byte, configure func(*Updater)) (error, bool) {
	t.Helper()
	const archiveName = "aws-vpn-cli_1.0.0_linux_amd64.tar.gz"
	sum := sha256.Sum256(archiveBytes)
	checksums := fmt.Sprintf("%s  %s\n", hex.EncodeToString(sum[:]), archiveName)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/checksums.txt":
			_, _ = w.Write([]byte(checksums))
		case "/archive.tar.gz":
			_, _ = w.Write(archiveBytes)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	dir := t.TempDir()
	targetPath := filepath.Join(dir, "aws-vpn-cli")
	original := []byte("original-safe-binary")
	if err := os.WriteFile(targetPath, original, 0o755); err != nil {
		t.Fatalf("write original binary: %v", err)
	}

	u := &Updater{
		CurrentVersion: "v0.1.0",
		HTTPClient:     srv.Client(),
		allowHTTP:      true,
		skipSignature:  true,
		GOOS:           "linux",
		GOARCH:         "amd64",
	}
	if configure != nil {
		configure(u)
	}

	rel := &ReleaseInfo{
		TagName: "v1.0.0",
		Assets: []Asset{
			{Name: archiveName, BrowserDownloadURL: srv.URL + "/archive.tar.gz"},
			{Name: ChecksumsFilename, BrowserDownloadURL: srv.URL + "/checksums.txt"},
		},
	}

	applyErr := u.Apply(context.Background(), rel, targetPath)
	got, readErr := os.ReadFile(targetPath)
	entries, dirErr := os.ReadDir(dir)
	preserved := readErr == nil && bytes.Equal(got, original) && dirErr == nil && len(entries) == 1
	return applyErr, preserved
}

func entryNames(entries []os.DirEntry) []string {
	names := make([]string, len(entries))
	for i, e := range entries {
		names[i] = e.Name()
	}
	return names
}

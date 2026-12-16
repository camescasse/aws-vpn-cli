package updater

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/camescasse/aws-vpn-cli/internal/version"
)

const (
	// DefaultAPIBaseURL is the default GitHub REST API base URL.
	DefaultAPIBaseURL = "https://api.github.com"
	// DefaultRepo is the GitHub repository slug queried for releases.
	DefaultRepo = "camescasse/aws-vpn-cli"
	// DefaultBinaryName is the executable filename inside release archives.
	DefaultBinaryName = "aws-vpn-cli"
	// ChecksumsFilename is the release asset containing SHA-256 digests.
	ChecksumsFilename = "checksums.txt"
	// SignatureFilename is the release asset with the base64 Ed25519 signature
	// of checksums.txt.
	SignatureFilename = "checksums.txt.sig"
	// MaxSignatureBytes caps the downloaded signature size.
	MaxSignatureBytes int64 = 4096

	// MaxArchiveBytes caps the downloaded .tar.gz archive size (64 MiB).
	MaxArchiveBytes int64 = 64 << 20
	// MaxChecksumsBytes caps the downloaded checksums.txt size (1 MiB).
	MaxChecksumsBytes int64 = 1 << 20
	// MaxBinaryBytes caps the extracted executable size (128 MiB).
	MaxBinaryBytes int64 = 128 << 20
	// MaxDecompressedBytes caps total decompressed bytes read from a .tar.gz archive (256 MiB).
	MaxDecompressedBytes int64 = 256 << 20
	// MaxMetadataBytes caps the GitHub release metadata JSON size (4 MiB).
	MaxMetadataBytes int64 = 4 << 20

	maxTarEntries = 4096
)

// releasePublicKeys holds the base64 Ed25519 public keys that can sign a
// release. The private key is not in the repository: it is the
// RELEASE_SIGNING_KEY secret of the release workflow. A second entry permits
// key rotation. To make a key pair:
//
//	openssl genpkey -algorithm ed25519 -out release-signing-key.pem
//	openssl pkey -in release-signing-key.pem -pubout -outform DER | tail -c 32 | base64
var releasePublicKeys = []string{
	"AH8OcAjiUDBchxu/87i1tBg7VQw39VJawvt7vjhVKK0=",
}

var (
	// ErrSignatureMissing indicates the release has no checksums.txt.sig asset.
	ErrSignatureMissing = errors.New("release is not signed")
	// ErrSignatureInvalid indicates no trusted key signed checksums.txt.
	ErrSignatureInvalid = errors.New("release signature is not valid")
	// ErrInvalidVersion indicates a version string is not valid semver.
	ErrInvalidVersion = errors.New("invalid semver version")
	// ErrAssetNotFound indicates a required release asset is missing.
	ErrAssetNotFound = errors.New("release asset not found")
	// ErrChecksumNotFound indicates checksums.txt has no entry for the archive.
	ErrChecksumNotFound = errors.New("checksum entry not found")
	// ErrChecksumMismatch indicates the downloaded archive failed SHA-256 verification.
	ErrChecksumMismatch = errors.New("checksum mismatch")
	// ErrBinaryNotFound indicates the target executable was not found in the archive.
	ErrBinaryNotFound = errors.New("binary not found in archive")
	// ErrPathTraversal indicates an archive entry contains an unsafe path.
	ErrPathTraversal = errors.New("unsafe path in archive")
	// ErrSizeLimitExceeded indicates a downloaded or decompressed payload exceeded its safety cap.
	ErrSizeLimitExceeded = errors.New("size limit exceeded")
)

var defaultHTTPClient = &http.Client{
	Timeout: 2 * time.Minute,
}

// Asset represents a single downloadable file attached to a GitHub release.
type Asset struct {
	Name               string `json:"name"`
	BrowserDownloadURL string `json:"browser_download_url"`
	Size               int64  `json:"size"`
}

// ReleaseInfo represents metadata returned by the GitHub Releases API.
type ReleaseInfo struct {
	TagName     string    `json:"tag_name"`
	Name        string    `json:"name"`
	Body        string    `json:"body"`
	HTMLURL     string    `json:"html_url"`
	Draft       bool      `json:"draft"`
	Prerelease  bool      `json:"prerelease"`
	PublishedAt time.Time `json:"published_at"`
	Assets      []Asset   `json:"assets"`
}

// Semver represents a parsed Semantic Versioning 2.0.0 version.
type Semver struct {
	Major      uint64
	Minor      uint64
	Patch      uint64
	Prerelease string
	Build      string
}

// Updater checks GitHub Releases and applies verified binary updates atomically.
type Updater struct {
	// CurrentVersion is the currently running version (defaults to version.Version).
	CurrentVersion string
	// Repo is the GitHub "owner/repo" slug (defaults to DefaultRepo).
	Repo string
	// APIBaseURL is the GitHub REST API base URL (defaults to DefaultAPIBaseURL).
	APIBaseURL string
	// HTTPClient is used for all HTTP requests (defaults to a client with a 2m timeout).
	HTTPClient *http.Client
	// GOOS overrides runtime.GOOS for platform asset selection.
	GOOS string
	// GOARCH overrides runtime.GOARCH for platform asset selection.
	GOARCH string
	// BinaryName is the executable name inside the archive (defaults to DefaultBinaryName).
	BinaryName string
	// UserAgent overrides the HTTP User-Agent header.
	UserAgent string

	// PublicKeys are the Ed25519 keys that can sign checksums.txt (defaults to
	// the keys built into the binary).
	PublicKeys []ed25519.PublicKey

	// Optional safety limits (default to package-level Max* constants when <= 0).
	MaxArchiveBytes      int64
	MaxBinaryBytes       int64
	MaxDecompressedBytes int64

	// Test-only switches. Production code never sets them.
	allowHTTP     bool // accept http:// URLs of a local test server
	skipSignature bool // tests that do not examine the signature
}

func (u *Updater) publicKeys() []ed25519.PublicKey {
	if len(u.PublicKeys) > 0 {
		return u.PublicKeys
	}
	keys := make([]ed25519.PublicKey, 0, len(releasePublicKeys))
	for _, b64 := range releasePublicKeys {
		raw, err := base64.StdEncoding.DecodeString(b64)
		if err != nil || len(raw) != ed25519.PublicKeySize {
			continue
		}
		keys = append(keys, ed25519.PublicKey(raw))
	}
	return keys
}

// verifySignature checks the base64 Ed25519 signature of data against the
// trusted release keys.
func (u *Updater) verifySignature(data, sigB64 []byte) error {
	sig, err := base64.StdEncoding.DecodeString(string(bytes.TrimSpace(sigB64)))
	if err != nil || len(sig) != ed25519.SignatureSize {
		return fmt.Errorf("%w: malformed %s", ErrSignatureInvalid, SignatureFilename)
	}
	keys := u.publicKeys()
	if len(keys) == 0 {
		return fmt.Errorf("%w: this build has no release signing key", ErrSignatureInvalid)
	}
	for _, key := range keys {
		if ed25519.Verify(key, data, sig) {
			return nil
		}
	}
	return ErrSignatureInvalid
}

// New constructs an Updater configured with sensible production defaults.
func New(currentVersion string) *Updater {
	if currentVersion == "" {
		currentVersion = version.Version
	}
	return &Updater{
		CurrentVersion: currentVersion,
		Repo:           DefaultRepo,
		APIBaseURL:     DefaultAPIBaseURL,
		HTTPClient:     defaultHTTPClient,
		GOOS:           runtime.GOOS,
		GOARCH:         runtime.GOARCH,
		BinaryName:     DefaultBinaryName,
	}
}

func (u *Updater) currentVersion() string {
	if u.CurrentVersion != "" {
		return u.CurrentVersion
	}
	return version.Version
}

func (u *Updater) repo() string {
	if u.Repo != "" {
		return strings.Trim(u.Repo, "/")
	}
	return DefaultRepo
}

func (u *Updater) apiBaseURL() string {
	if u.APIBaseURL != "" {
		return strings.TrimRight(u.APIBaseURL, "/")
	}
	return DefaultAPIBaseURL
}

func (u *Updater) httpClient() *http.Client {
	if u.HTTPClient != nil {
		return u.HTTPClient
	}
	return defaultHTTPClient
}

func (u *Updater) goos() string {
	if u.GOOS != "" {
		return u.GOOS
	}
	return runtime.GOOS
}

func (u *Updater) goarch() string {
	if u.GOARCH != "" {
		return u.GOARCH
	}
	return runtime.GOARCH
}

func (u *Updater) binaryName() string {
	if u.BinaryName != "" {
		return u.BinaryName
	}
	return DefaultBinaryName
}

func (u *Updater) userAgent() string {
	if u.UserAgent != "" {
		return u.UserAgent
	}
	return fmt.Sprintf("%s/%s", u.binaryName(), u.currentVersion())
}

func (u *Updater) maxArchiveBytes() int64 {
	if u.MaxArchiveBytes > 0 {
		return u.MaxArchiveBytes
	}
	return MaxArchiveBytes
}

func (u *Updater) maxBinaryBytes() int64 {
	if u.MaxBinaryBytes > 0 {
		return u.MaxBinaryBytes
	}
	return MaxBinaryBytes
}

func (u *Updater) maxDecompressedBytes() int64 {
	if u.MaxDecompressedBytes > 0 {
		return u.MaxDecompressedBytes
	}
	return MaxDecompressedBytes
}

// AssetName returns the expected release archive filename for a given tag
// matching GoReleaser's convention: aws-vpn-cli_<version>_<goos>_<goarch>.tar.gz.
func (u *Updater) AssetName(tag string) string {
	ver := strings.TrimPrefix(strings.TrimSpace(tag), "v")
	ver = strings.TrimPrefix(ver, "V")
	return fmt.Sprintf("%s_%s_%s_%s.tar.gz", u.binaryName(), ver, u.goos(), u.goarch())
}

// ParseSemver parses a SemVer 2.0.0 tag such as "v1.2.3", "1.2.3-rc.1", or "v1.2.3+build.1".
func ParseSemver(raw string) (Semver, error) {
	s := strings.TrimSpace(raw)
	if len(s) > 0 && (s[0] == 'v' || s[0] == 'V') {
		s = s[1:]
	}
	if s == "" {
		return Semver{}, fmt.Errorf("%w: %q", ErrInvalidVersion, raw)
	}

	var build, prerelease string
	if idx := strings.IndexByte(s, '+'); idx >= 0 {
		build = s[idx+1:]
		s = s[:idx]
		if build == "" || !validDotIdentifiers(build) {
			return Semver{}, fmt.Errorf("%w: invalid build metadata in %q", ErrInvalidVersion, raw)
		}
	}
	if idx := strings.IndexByte(s, '-'); idx >= 0 {
		prerelease = s[idx+1:]
		s = s[:idx]
		if prerelease == "" || !validDotIdentifiers(prerelease) {
			return Semver{}, fmt.Errorf("%w: invalid prerelease in %q", ErrInvalidVersion, raw)
		}
	}

	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return Semver{}, fmt.Errorf("%w: %q", ErrInvalidVersion, raw)
	}

	nums := make([]uint64, 3)
	for i, part := range parts {
		if part == "" || !isASCIIAllDigits(part) {
			return Semver{}, fmt.Errorf("%w: %q", ErrInvalidVersion, raw)
		}
		if len(part) > 1 && part[0] == '0' {
			return Semver{}, fmt.Errorf("%w: leading zero in %q", ErrInvalidVersion, raw)
		}
		v, err := strconv.ParseUint(part, 10, 64)
		if err != nil {
			return Semver{}, fmt.Errorf("%w: %q: %v", ErrInvalidVersion, raw, err)
		}
		nums[i] = v
	}

	return Semver{
		Major:      nums[0],
		Minor:      nums[1],
		Patch:      nums[2],
		Prerelease: prerelease,
		Build:      build,
	}, nil
}

// CompareVersion compares two version strings using SemVer 2.0.0 precedence.
// It returns -1 if a < b, 0 if a == b, and +1 if a > b.
// The special version "dev" (or empty string) is treated as older than any release,
// unless both a and b are "dev".
func CompareVersion(a, b string) int {
	a = strings.TrimSpace(a)
	b = strings.TrimSpace(b)

	aDev := isDevVersion(a)
	bDev := isDevVersion(b)
	if aDev && bDev {
		return 0
	}
	if aDev {
		return -1
	}
	if bDev {
		return 1
	}

	va, errA := ParseSemver(a)
	vb, errB := ParseSemver(b)
	if errA != nil && errB != nil {
		return strings.Compare(a, b)
	}
	if errA != nil {
		return -1
	}
	if errB != nil {
		return 1
	}

	return compareSemver(va, vb)
}

func isDevVersion(v string) bool {
	return v == "" || strings.EqualFold(v, "dev")
}

func compareSemver(a, b Semver) int {
	if a.Major != b.Major {
		if a.Major < b.Major {
			return -1
		}
		return 1
	}
	if a.Minor != b.Minor {
		if a.Minor < b.Minor {
			return -1
		}
		return 1
	}
	if a.Patch != b.Patch {
		if a.Patch < b.Patch {
			return -1
		}
		return 1
	}

	// Build metadata is ignored for version precedence (SemVer 2.0.0 §10).
	if a.Prerelease == b.Prerelease {
		return 0
	}
	if a.Prerelease == "" {
		return 1
	}
	if b.Prerelease == "" {
		return -1
	}

	pa := strings.Split(a.Prerelease, ".")
	pb := strings.Split(b.Prerelease, ".")
	for i := 0; i < len(pa) && i < len(pb); i++ {
		if c := comparePrereleaseIdent(pa[i], pb[i]); c != 0 {
			return c
		}
	}
	if len(pa) < len(pb) {
		return -1
	}
	if len(pa) > len(pb) {
		return 1
	}
	return 0
}

func comparePrereleaseIdent(a, b string) int {
	if a == b {
		return 0
	}
	aNum := isASCIIAllDigits(a)
	bNum := isASCIIAllDigits(b)
	switch {
	case aNum && bNum:
		return compareDecimalStrings(a, b)
	case aNum && !bNum:
		// Numeric identifiers always have lower precedence than non-numeric (SemVer §11.4.3).
		return -1
	case !aNum && bNum:
		return 1
	default:
		return strings.Compare(a, b)
	}
}

func compareDecimalStrings(a, b string) int {
	a = trimLeadingZeros(a)
	b = trimLeadingZeros(b)
	if len(a) != len(b) {
		if len(a) < len(b) {
			return -1
		}
		return 1
	}
	return strings.Compare(a, b)
}

func trimLeadingZeros(s string) string {
	s = strings.TrimLeft(s, "0")
	if s == "" {
		return "0"
	}
	return s
}

func isASCIIAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func validDotIdentifiers(s string) bool {
	for _, ident := range strings.Split(s, ".") {
		if ident == "" {
			return false
		}
		for i := 0; i < len(ident); i++ {
			c := ident[i]
			if !((c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '-') {
				return false
			}
		}
	}
	return true
}

// Check queries the GitHub Releases API for the latest release and reports
// whether a newer version than CurrentVersion is available.
func (u *Updater) Check(ctx context.Context) (*ReleaseInfo, bool, error) {
	endpoint := fmt.Sprintf("%s/repos/%s/releases/latest", u.apiBaseURL(), u.repo())
	if err := u.validateURL(endpoint); err != nil {
		return nil, false, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, false, fmt.Errorf("create release check request: %w", err)
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", u.userAgent())

	resp, err := u.httpClient().Do(req)
	if err != nil {
		return nil, false, fmt.Errorf("fetch latest release: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		snippet, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		msg := strings.TrimSpace(string(snippet))
		if msg != "" {
			return nil, false, fmt.Errorf("github releases API returned HTTP %d: %s", resp.StatusCode, msg)
		}
		return nil, false, fmt.Errorf("github releases API returned HTTP %d", resp.StatusCode)
	}

	body, err := readBounded(resp.Body, MaxMetadataBytes)
	if err != nil {
		return nil, false, fmt.Errorf("read release metadata: %w", err)
	}

	var release ReleaseInfo
	if err := json.Unmarshal(body, &release); err != nil {
		return nil, false, fmt.Errorf("decode release metadata: %w", err)
	}
	if release.Draft {
		return nil, false, errors.New("latest release is marked as draft")
	}
	if _, err := ParseSemver(release.TagName); err != nil {
		return nil, false, fmt.Errorf("parse release tag %q: %w", release.TagName, err)
	}

	updateAvailable := CompareVersion(u.currentVersion(), release.TagName) < 0
	return &release, updateAvailable, nil
}

// Apply downloads the platform archive, checksums.txt and its signature for
// release. It verifies the Ed25519 signature of checksums.txt and then the
// SHA-256 digest of the archive before it opens the archive. It extracts the
// binary safely and atomically replaces targetBinaryPath with mode 0755.
func (u *Updater) Apply(ctx context.Context, release *ReleaseInfo, targetBinaryPath string) error {
	if release == nil {
		return errors.New("release must not be nil")
	}
	if _, err := ParseSemver(release.TagName); err != nil {
		return fmt.Errorf("invalid release tag %q: %w", release.TagName, err)
	}
	if strings.TrimSpace(targetBinaryPath) == "" {
		return errors.New("target binary path must not be empty")
	}

	archiveName := u.AssetName(release.TagName)
	archiveAsset, ok := findAsset(release.Assets, archiveName)
	if !ok {
		return fmt.Errorf("%w: %s", ErrAssetNotFound, archiveName)
	}
	checksumsAsset, ok := findAsset(release.Assets, ChecksumsFilename)
	if !ok {
		return fmt.Errorf("%w: %s", ErrAssetNotFound, ChecksumsFilename)
	}

	maxArchive := u.maxArchiveBytes()
	if archiveAsset.Size > maxArchive {
		return fmt.Errorf("%w: asset %s reports %d bytes (limit %d)", ErrSizeLimitExceeded, archiveName, archiveAsset.Size, maxArchive)
	}

	// 1. Download and parse checksums.txt.
	checksumsBytes, err := u.downloadBytes(ctx, checksumsAsset.BrowserDownloadURL, MaxChecksumsBytes)
	if err != nil {
		return fmt.Errorf("download %s: %w", ChecksumsFilename, err)
	}
	// 1b. checksums.txt comes from the same release as the archive. Only the
	// signature proves that the project made it.
	if !u.skipSignature {
		sigAsset, ok := findAsset(release.Assets, SignatureFilename)
		if !ok {
			return fmt.Errorf("%w: %s not found; update with your package manager", ErrSignatureMissing, SignatureFilename)
		}
		sigBytes, err := u.downloadBytes(ctx, sigAsset.BrowserDownloadURL, MaxSignatureBytes)
		if err != nil {
			return fmt.Errorf("download %s: %w", SignatureFilename, err)
		}
		if err := u.verifySignature(checksumsBytes, sigBytes); err != nil {
			return err
		}
	}

	expectedDigest, err := parseChecksumForFile(checksumsBytes, archiveName)
	if err != nil {
		return err
	}

	// 2. Download archive to a temporary file while computing SHA-256.
	archiveFile, err := os.CreateTemp("", "aws-vpn-cli-update-*.tar.gz")
	if err != nil {
		return fmt.Errorf("create temp archive file: %w", err)
	}
	archivePath := archiveFile.Name()
	defer func() {
		_ = archiveFile.Close()
		_ = os.Remove(archivePath)
	}()

	actualDigest, err := u.downloadToWriterSHA256(ctx, archiveAsset.BrowserDownloadURL, archiveFile, maxArchive)
	if err != nil {
		return fmt.Errorf("download archive %s: %w", archiveName, err)
	}

	// 3. Strictly verify SHA-256 BEFORE opening gzip or tar.
	if subtle.ConstantTimeCompare(actualDigest, expectedDigest) != 1 {
		return fmt.Errorf("%w for %s: expected %x, got %x", ErrChecksumMismatch, archiveName, expectedDigest, actualDigest)
	}

	if _, err := archiveFile.Seek(0, io.SeekStart); err != nil {
		return fmt.Errorf("rewind verified archive: %w", err)
	}

	// 4. Safely extract the binary and atomically swap targetBinaryPath.
	return u.extractAndReplace(archiveFile, targetBinaryPath)
}

func (u *Updater) extractAndReplace(archiveReader io.Reader, targetBinaryPath string) error {
	gz, err := gzip.NewReader(archiveReader)
	if err != nil {
		return fmt.Errorf("open gzip stream: %w", err)
	}
	defer gz.Close()

	bounded := &strictLimitReader{
		r:         gz,
		remaining: u.maxDecompressedBytes(),
	}
	tr := tar.NewReader(bounded)

	binName := u.binaryName()
	maxBin := u.maxBinaryBytes()
	targetDir := filepath.Dir(targetBinaryPath)

	var (
		extracted bool
		tmpPath   string
	)
	cleanupTmp := func() {
		if tmpPath != "" {
			_ = os.Remove(tmpPath)
			tmpPath = ""
		}
	}
	defer cleanupTmp()

	entries := 0
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("read tar header: %w", err)
		}

		entries++
		if entries > maxTarEntries {
			return fmt.Errorf("%w: archive contains more than %d entries", ErrSizeLimitExceeded, maxTarEntries)
		}

		cleanName, err := validateTarPath(hdr.Name)
		if err != nil {
			return err
		}

		if cleanName != binName {
			continue
		}

		if extracted {
			return fmt.Errorf("archive contains duplicate %q entries", binName)
		}
		if hdr.Typeflag != tar.TypeReg {
			return fmt.Errorf("archive entry %q is not a regular file (type %q)", hdr.Name, hdr.Typeflag)
		}
		if hdr.Size < 0 || hdr.Size > maxBin {
			return fmt.Errorf("%w: binary %q size %d exceeds limit %d", ErrSizeLimitExceeded, binName, hdr.Size, maxBin)
		}

		tmpFile, err := os.CreateTemp(targetDir, "."+filepath.Base(targetBinaryPath)+".tmp-*")
		if err != nil {
			return fmt.Errorf("create staging file in %s: %w", targetDir, err)
		}
		tmpPath = tmpFile.Name()

		written, copyErr := copyBounded(tmpFile, tr, maxBin)
		if copyErr != nil {
			_ = tmpFile.Close()
			return fmt.Errorf("extract %q: %w", binName, copyErr)
		}
		if written == 0 {
			_ = tmpFile.Close()
			return fmt.Errorf("extracted binary %q is empty", binName)
		}
		if err := tmpFile.Chmod(0o755); err != nil {
			_ = tmpFile.Close()
			return fmt.Errorf("chmod staging file: %w", err)
		}
		if err := tmpFile.Sync(); err != nil {
			_ = tmpFile.Close()
			return fmt.Errorf("sync staging file: %w", err)
		}
		if err := tmpFile.Close(); err != nil {
			return fmt.Errorf("close staging file: %w", err)
		}

		extracted = true
	}

	if !extracted {
		return fmt.Errorf("%w: %s", ErrBinaryNotFound, binName)
	}

	// Atomically replace targetBinaryPath in the same directory.
	if err := os.Rename(tmpPath, targetBinaryPath); err != nil {
		return fmt.Errorf("atomic replace %s: %w", targetBinaryPath, err)
	}
	tmpPath = "" // Disarm deferred cleanup; file is now at targetBinaryPath.

	// Best-effort parent directory sync for durability.
	if dir, err := os.Open(targetDir); err == nil {
		_ = dir.Sync()
		_ = dir.Close()
	}

	return nil
}

func (u *Updater) downloadBytes(ctx context.Context, rawURL string, maxBytes int64) ([]byte, error) {
	if err := u.validateURL(rawURL); err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, fmt.Errorf("create request: %w", err)
	}
	req.Header.Set("User-Agent", u.userAgent())

	resp, err := u.httpClient().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected HTTP %d downloading %s", resp.StatusCode, rawURL)
	}
	if resp.ContentLength > maxBytes {
		return nil, fmt.Errorf("%w: content length %d exceeds %d bytes", ErrSizeLimitExceeded, resp.ContentLength, maxBytes)
	}

	return readBounded(resp.Body, maxBytes)
}

func (u *Updater) downloadToWriterSHA256(ctx context.Context, rawURL string, dst io.Writer, maxBytes int64) ([]byte, error) {
	if err := u.validateURL(rawURL); err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, fmt.Errorf("create request: %w", err)
	}
	req.Header.Set("User-Agent", u.userAgent())

	resp, err := u.httpClient().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected HTTP %d downloading %s", resp.StatusCode, rawURL)
	}
	if resp.ContentLength > maxBytes {
		return nil, fmt.Errorf("%w: content length %d exceeds %d bytes", ErrSizeLimitExceeded, resp.ContentLength, maxBytes)
	}

	hasher := sha256.New()
	if _, err := copyBounded(io.MultiWriter(dst, hasher), resp.Body, maxBytes); err != nil {
		return nil, err
	}
	return hasher.Sum(nil), nil
}

func findAsset(assets []Asset, name string) (Asset, bool) {
	for _, a := range assets {
		if a.Name == name && strings.TrimSpace(a.BrowserDownloadURL) != "" {
			return a, true
		}
	}
	return Asset{}, false
}

func parseChecksumForFile(data []byte, filename string) ([]byte, error) {
	var found []byte
	for _, rawLine := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}

		hexDigest := fields[0]
		entryName := strings.TrimPrefix(fields[1], "*")
		entryName = strings.TrimPrefix(entryName, "./")
		if entryName != filename {
			continue
		}

		if len(hexDigest) != sha256.Size*2 {
			return nil, fmt.Errorf("invalid SHA-256 digest length for %q in %s", filename, ChecksumsFilename)
		}
		digest, err := hex.DecodeString(hexDigest)
		if err != nil || len(digest) != sha256.Size {
			return nil, fmt.Errorf("invalid SHA-256 hex digest for %q in %s", filename, ChecksumsFilename)
		}
		if found != nil && subtle.ConstantTimeCompare(found, digest) != 1 {
			return nil, fmt.Errorf("conflicting checksum entries for %q in %s", filename, ChecksumsFilename)
		}
		found = digest
	}

	if found == nil {
		return nil, fmt.Errorf("%w: %s not listed in %s", ErrChecksumNotFound, filename, ChecksumsFilename)
	}
	return found, nil
}

func validateTarPath(name string) (string, error) {
	if name == "" {
		return "", fmt.Errorf("%w: empty entry name", ErrPathTraversal)
	}
	if strings.ContainsRune(name, '\x00') {
		return "", fmt.Errorf("%w: NUL byte in %q", ErrPathTraversal, name)
	}
	if strings.ContainsRune(name, '\\') {
		return "", fmt.Errorf("%w: backslash in %q", ErrPathTraversal, name)
	}
	if strings.HasPrefix(name, "/") {
		return "", fmt.Errorf("%w: absolute path %q", ErrPathTraversal, name)
	}
	for _, seg := range strings.Split(name, "/") {
		if seg == ".." {
			return "", fmt.Errorf("%w: parent traversal in %q", ErrPathTraversal, name)
		}
	}
	clean := path.Clean(name)
	if clean == ".." || strings.HasPrefix(clean, "../") || strings.HasPrefix(clean, "/") {
		return "", fmt.Errorf("%w: unsafe cleaned path %q from %q", ErrPathTraversal, clean, name)
	}
	return clean, nil
}

// validateURL accepts HTTPS URLs only.
func (u *Updater) validateURL(rawURL string) error {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("invalid URL %q: %w", rawURL, err)
	}
	if parsed.Host == "" || (parsed.Scheme != "https" && !(u.allowHTTP && parsed.Scheme == "http")) {
		return fmt.Errorf("unsupported URL %q (HTTPS is required)", rawURL)
	}
	return nil
}

func readBounded(r io.Reader, maxBytes int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("%w: payload exceeds %d bytes", ErrSizeLimitExceeded, maxBytes)
	}
	return data, nil
}

func copyBounded(dst io.Writer, src io.Reader, maxBytes int64) (int64, error) {
	n, err := io.Copy(dst, io.LimitReader(src, maxBytes+1))
	if err != nil {
		return n, err
	}
	if n > maxBytes {
		return n, fmt.Errorf("%w: payload exceeds %d bytes", ErrSizeLimitExceeded, maxBytes)
	}
	return n, nil
}

type strictLimitReader struct {
	r         io.Reader
	remaining int64
}

func (l *strictLimitReader) Read(p []byte) (int, error) {
	if l.remaining <= 0 {
		var probe [1]byte
		for range 16 {
			n, err := l.r.Read(probe[:])
			if n > 0 {
				return 0, fmt.Errorf("%w: decompressed archive exceeds limit", ErrSizeLimitExceeded)
			}
			if err != nil {
				return 0, err
			}
		}
		return 0, nil
	}
	if int64(len(p)) > l.remaining {
		p = p[:l.remaining]
	}
	n, err := l.r.Read(p)
	l.remaining -= int64(n)
	return n, err
}

package trust

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestStoreRoundTripAndReplace(t *testing.T) {
	path := filepath.Join(t.TempDir(), "etc", "trusted-profiles.json")

	st, err := Load(path)
	if err != nil {
		t.Fatalf("Load(missing): %v", err)
	}
	if st.Contains("aaa") {
		t.Fatal("an empty list must not contain a fingerprint")
	}

	st.Add(Entry{Fingerprint: "aaa", Name: "corp", AddedAt: time.Unix(1, 0).UTC()})
	st.Add(Entry{Fingerprint: "bbb", Name: "lab", AddedAt: time.Unix(2, 0).UTC()})
	// The corp profile changed: the old fingerprint must lose its approval.
	st.Add(Entry{Fingerprint: "ccc", Name: "corp", AddedAt: time.Unix(3, 0).UTC()})
	if err := Save(path, st); err != nil {
		t.Fatalf("Save: %v", err)
	}

	got, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got.Contains("aaa") || !got.Contains("bbb") || !got.Contains("ccc") {
		t.Fatalf("unexpected list: %+v", got.Profiles)
	}
	if len(got.Profiles) != 2 {
		t.Fatalf("len = %d, want 2", len(got.Profiles))
	}

	fi, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if fi.Mode().Perm() != 0o644 {
		t.Fatalf("mode = %#o, want 0644", fi.Mode().Perm())
	}

	if n := got.Remove("lab"); n != 1 {
		t.Fatalf("Remove(lab) = %d, want 1", n)
	}
	if n := got.Remove("ccc"); n != 1 {
		t.Fatalf("Remove(ccc) = %d, want 1", n)
	}
	if n := got.Remove("missing"); n != 0 {
		t.Fatalf("Remove(missing) = %d, want 0", n)
	}
}

func TestLoadVerifiedRejectsListThatUsersCanWrite(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("the test needs a user that is not root")
	}
	path := filepath.Join(t.TempDir(), "trusted-profiles.json")
	if err := Save(path, &Store{Profiles: []Entry{{Fingerprint: "aaa", Name: "corp"}}}); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if _, err := LoadVerified(path); err == nil {
		t.Fatal("LoadVerified must reject a list that is not owned by root")
	}
	if _, err := LoadVerified(filepath.Join(t.TempDir(), "sub", "missing.json")); err != nil {
		t.Fatalf("LoadVerified(missing) = %v, want an empty list", err)
	}
}

package mirrorguard

import (
	"strings"
	"testing"
)

func validTestLockfile() *Lockfile {
	return &Lockfile{
		Version: LockfileVersion,
		Mirrors: []Mirror{
			{ID: "primary", BaseURL: "https://mirror.example/primary/"},
			{ID: "fallback", BaseURL: "https://backup.example/"},
		},
		Artifacts: []Artifact{
			{
				Key:    "registry-blob",
				Path:   "v2/example/blobs/sha256/0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
				Digest: "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
				Size:   128,
			},
		},
	}
}

func TestLockfileValidateAcceptsPolicy(t *testing.T) {
	t.Parallel()
	if err := validTestLockfile().Validate(); err != nil {
		t.Fatalf("Validate() returned unexpected error: %v", err)
	}
}

func TestLockfileValidateRejectsInvalidPolicy(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		mutate func(*Lockfile)
		want   string
	}{
		{name: "unsupported version", mutate: func(l *Lockfile) { l.Version = 2 }, want: "unsupported"},
		{name: "no mirrors", mutate: func(l *Lockfile) { l.Mirrors = nil }, want: "at least one mirror"},
		{name: "no artifacts", mutate: func(l *Lockfile) { l.Artifacts = nil }, want: "at least one artifact"},
		{name: "duplicate mirror", mutate: func(l *Lockfile) { l.Mirrors[1].ID = l.Mirrors[0].ID }, want: "duplicate mirror"},
		{name: "embedded credentials", mutate: func(l *Lockfile) { l.Mirrors[0].BaseURL = "https://user:pass@mirror.example" }, want: "credentials"},
		{name: "non-http scheme", mutate: func(l *Lockfile) { l.Mirrors[0].BaseURL = "file:///var/mirror" }, want: "http or https"},
		{name: "mirror query", mutate: func(l *Lockfile) { l.Mirrors[0].BaseURL = "https://mirror.example/?x=1" }, want: "query or fragment"},
		{name: "bad key", mutate: func(l *Lockfile) { l.Artifacts[0].Key = "bad key" }, want: "key"},
		{name: "duplicate artifact", mutate: func(l *Lockfile) { l.Artifacts[1] = l.Artifacts[0]; l.Artifacts = append(l.Artifacts, l.Artifacts[0]) }, want: "duplicate artifact"},
		{name: "absolute path", mutate: func(l *Lockfile) { l.Artifacts[0].Path = "/v2/blob" }, want: "relative"},
		{name: "parent traversal", mutate: func(l *Lockfile) { l.Artifacts[0].Path = "../etc/passwd" }, want: "parent traversal"},
		{name: "bad digest", mutate: func(l *Lockfile) { l.Artifacts[0].Digest = "sha256:short" }, want: "digest"},
		{name: "wrong digest algorithm", mutate: func(l *Lockfile) {
			l.Artifacts[0].Digest = "sha512:" + strings.Repeat("0", 128)
		}, want: "sha256"},
		{name: "negative size", mutate: func(l *Lockfile) { l.Artifacts[0].Size = -1 }, want: "negative"},
		{name: "unknown source", mutate: func(l *Lockfile) { l.Artifacts[0].Sources = []string{"missing"} }, want: "unknown mirror"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			lockfile := validTestLockfile()
			if test.name == "duplicate artifact" {
				lockfile.Artifacts = append(lockfile.Artifacts, lockfile.Artifacts[0])
			} else {
				test.mutate(lockfile)
			}
			err := lockfile.Validate()
			if err == nil {
				t.Fatal("Validate() expected error, got nil")
			}
			if !strings.Contains(err.Error(), test.want) {
				t.Fatalf("Validate() error = %q, want containing %q", err.Error(), test.want)
			}
		})
	}
}

func TestMirrorURLResolvesReplacedSourceWithoutChangingObjectPath(t *testing.T) {
	t.Parallel()
	artifactPath := "v2/example/blobs/sha256/0123456789abcdef"

	tests := []struct {
		name    string
		baseURL string
		want    string
	}{
		{name: "root", baseURL: "https://mirror-replaced.example", want: "https://mirror-replaced.example/v2/example/blobs/sha256/0123456789abcdef"},
		{name: "root slash", baseURL: "https://mirror-replaced.example/", want: "https://mirror-replaced.example/v2/example/blobs/sha256/0123456789abcdef"},
		{name: "prefix without slash", baseURL: "https://mirror-replaced.example/internal", want: "https://mirror-replaced.example/internal/v2/example/blobs/sha256/0123456789abcdef"},
		{name: "prefix with slash", baseURL: "https://mirror-replaced.example/internal/", want: "https://mirror-replaced.example/internal/v2/example/blobs/sha256/0123456789abcdef"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			got, err := MirrorURL(test.baseURL, artifactPath)
			if err != nil {
				t.Fatalf("MirrorURL() error: %v", err)
			}
			if got != test.want {
				t.Fatalf("MirrorURL() = %q, want %q", got, test.want)
			}
		})
	}
}

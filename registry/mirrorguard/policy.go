package mirrorguard

import (
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"path"
	"regexp"
	"strings"

	"github.com/opencontainers/go-digest"
)

const LockfileVersion = 1

var artifactKeyPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:@/-]{0,255}$`)

// Mirror identifies one ordered source for the same immutable artifact policy.
type Mirror struct {
	ID      string `json:"id"`
	BaseURL string `json:"base_url"`
}

// Artifact is the trusted identity of one pullable object. The digest and size
// are pinned in the repository lockfile and remain valid when mirror URLs change.
type Artifact struct {
	Key     string   `json:"key"`
	Path    string   `json:"path"`
	Digest  string   `json:"digest"`
	Size    int64    `json:"size"`
	Sources []string `json:"sources,omitempty"`
}

// Lockfile is the integrity policy consumed by Fetcher.
type Lockfile struct {
	Version   int        `json:"version"`
	Mirrors   []Mirror   `json:"mirrors"`
	Artifacts []Artifact `json:"artifacts"`
}

// LoadLockfile decodes and validates a lockfile from r.
func LoadLockfile(r io.Reader) (*Lockfile, error) {
	var lockfile Lockfile
	decoder := json.NewDecoder(r)
	if err := decoder.Decode(&lockfile); err != nil {
		return nil, fmt.Errorf("decode mirror lockfile: %w", err)
	}
	if err := lockfile.Validate(); err != nil {
		return nil, err
	}
	return &lockfile, nil
}

// ReadLockfile reads and validates a lockfile from disk.
func ReadLockfile(filename string) (*Lockfile, error) {
	file, err := os.Open(filename)
	if err != nil {
		return nil, fmt.Errorf("open mirror lockfile %q: %w", filename, err)
	}
	defer file.Close()
	return LoadLockfile(file)
}

// Validate checks the policy before any network access.
func (l *Lockfile) Validate() error {
	if l.Version != LockfileVersion {
		return fmt.Errorf("unsupported mirror lockfile version %d: expected %d", l.Version, LockfileVersion)
	}
	if len(l.Mirrors) == 0 {
		return fmt.Errorf("mirror lockfile must contain at least one mirror")
	}
	if len(l.Artifacts) == 0 {
		return fmt.Errorf("mirror lockfile must contain at least one artifact")
	}

	mirrorIDs := make(map[string]struct{}, len(l.Mirrors))
	for index, mirror := range l.Mirrors {
		if strings.TrimSpace(mirror.ID) == "" {
			return fmt.Errorf("mirrors[%d].id must not be empty", index)
		}
		if _, exists := mirrorIDs[mirror.ID]; exists {
			return fmt.Errorf("duplicate mirror id %q", mirror.ID)
		}
		mirrorIDs[mirror.ID] = struct{}{}
		if err := validateMirrorBaseURL(mirror.BaseURL); err != nil {
			return fmt.Errorf("mirrors[%d] %q: %w", index, mirror.ID, err)
		}
	}

	keys := make(map[string]struct{}, len(l.Artifacts))
	for index, artifact := range l.Artifacts {
		if !artifactKeyPattern.MatchString(artifact.Key) {
			return fmt.Errorf("artifacts[%d].key %q is invalid", index, artifact.Key)
		}
		if _, exists := keys[artifact.Key]; exists {
			return fmt.Errorf("duplicate artifact key %q", artifact.Key)
		}
		keys[artifact.Key] = struct{}{}

		if err := validateArtifactPath(artifact.Path); err != nil {
			return fmt.Errorf("artifact %q path: %w", artifact.Key, err)
		}
		parsedDigest, err := digest.Parse(artifact.Digest)
		if err != nil {
			return fmt.Errorf("artifact %q digest: %w", artifact.Key, err)
		}
		if parsedDigest.Algorithm() != digest.SHA256 {
			return fmt.Errorf("artifact %q digest must use sha256, got %q", artifact.Key, parsedDigest.Algorithm())
		}
		if artifact.Size < 0 {
			return fmt.Errorf("artifact %q size must not be negative", artifact.Key)
		}
		for _, sourceID := range artifact.Sources {
			if _, exists := mirrorIDs[sourceID]; !exists {
				return fmt.Errorf("artifact %q references unknown mirror %q", artifact.Key, sourceID)
			}
		}
	}

	return nil
}

// Mirror returns the mirror with the requested ID.
func (l *Lockfile) Mirror(id string) (Mirror, bool) {
	for _, mirror := range l.Mirrors {
		if mirror.ID == id {
			return mirror, true
		}
	}
	return Mirror{}, false
}

// Artifact returns the artifact with the requested key.
func (l *Lockfile) Artifact(key string) (Artifact, bool) {
	for _, artifact := range l.Artifacts {
		if artifact.Key == key {
			return artifact, true
		}
	}
	return Artifact{}, false
}

// SourcesFor returns the artifact-specific source order, or the global order.
func (l *Lockfile) SourcesFor(artifact Artifact) []Mirror {
	if len(artifact.Sources) == 0 {
		return append([]Mirror(nil), l.Mirrors...)
	}
	sources := make([]Mirror, 0, len(artifact.Sources))
	for _, sourceID := range artifact.Sources {
		if mirror, ok := l.Mirror(sourceID); ok {
			sources = append(sources, mirror)
		}
	}
	return sources
}

func validateMirrorBaseURL(rawURL string) error {
	parsed, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return fmt.Errorf("invalid URL %q: %w", rawURL, err)
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return fmt.Errorf("base_url scheme must be http or https")
	}
	if parsed.Host == "" {
		return fmt.Errorf("base_url must include a host")
	}
	if parsed.User != nil {
		return fmt.Errorf("base_url must not embed credentials")
	}
	if parsed.RawQuery != "" || parsed.Fragment != "" {
		return fmt.Errorf("base_url must not contain a query or fragment")
	}
	return nil
}

func validateArtifactPath(artifactPath string) error {
	if artifactPath == "" {
		return fmt.Errorf("path must not be empty")
	}
	if strings.HasPrefix(artifactPath, "/") {
		return fmt.Errorf("path must be relative to the mirror base")
	}
	if strings.ContainsAny(artifactPath, `\?#`) {
		return fmt.Errorf("path must not contain backslashes, query strings, or fragments")
	}
	cleaned := path.Clean(artifactPath)
	if cleaned != artifactPath || cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return fmt.Errorf("path must be a clean relative path without parent traversal")
	}
	return nil
}

// MirrorURL resolves an artifact path against a mirror base without allowing
// the pinned object identity to depend on the replaced source host.
func MirrorURL(baseURL string, artifactPath string) (string, error) {
	base, err := url.Parse(strings.TrimSpace(baseURL))
	if err != nil {
		return "", fmt.Errorf("invalid mirror base URL %q: %w", baseURL, err)
	}
	if base.Path != "" && !strings.HasSuffix(base.Path, "/") {
		base.Path += "/"
	}
	reference := &url.URL{Path: artifactPath}
	return base.ResolveReference(reference).String(), nil
}

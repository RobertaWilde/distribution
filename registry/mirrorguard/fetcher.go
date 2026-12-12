package mirrorguard

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/opencontainers/go-digest"
)

const (
	ReasonChecksumMismatch = "checksum_mismatch"
	ReasonSizeMismatch     = "size_mismatch"
	ReasonNetworkError     = "network_error"
	ReasonTimeout          = "timeout"
	ReasonCanceled         = "canceled"
	ReasonHTTPPrefix       = "http_status_"
	ReasonCacheWrite       = "cache_write_error"
	ReasonDownload         = "download_error"
	ReasonPublish          = "publish_error"
	ReasonInvalidURL       = "invalid_mirror_url"
)

// AttemptRecord describes one ordered mirror attempt.
type AttemptRecord struct {
	MirrorID   string `json:"mirror_id"`
	URL        string `json:"url"`
	StatusCode int    `json:"status_code,omitempty"`
	OK         bool   `json:"ok"`
	Reason     string `json:"reason,omitempty"`
	DurationMS int64  `json:"duration_ms"`
}

// Result is a verified object published in the content-addressed cache.
type Result struct {
	Artifact Artifact        `json:"artifact"`
	Path     string          `json:"path"`
	Digest   string          `json:"digest"`
	Size     int64           `json:"size"`
	Source   Mirror          `json:"source"`
	Cached   bool            `json:"cached"`
	Fallback bool            `json:"fallback"`
	Attempts []AttemptRecord `json:"attempts"`
	Duration time.Duration   `json:"duration"`
}

// PolicyError indicates an invalid requested key or lockfile policy.
type PolicyError struct {
	Key    string
	Reason string
	Err    error
}

func (e *PolicyError) Error() string {
	if e.Err != nil {
		return fmt.Sprintf("mirrorguard policy error for %q (%s): %v", e.Key, e.Reason, e.Err)
	}
	return fmt.Sprintf("mirrorguard policy error for %q: %s", e.Key, e.Reason)
}

func (e *PolicyError) Unwrap() error { return e.Err }

// VerificationError means downloaded bytes did not match the pinned policy.
type VerificationError struct {
	MirrorID     string
	URL          string
	Reason       string
	Expected     string
	Actual       string
	ExpectedSize int64
	ActualSize   int64
}

func (e *VerificationError) Error() string {
	return fmt.Sprintf("integrity verification failed from mirror %q: %s", e.MirrorID, e.Reason)
}

// FetchError contains every attempted source when no verified copy could be published.
type FetchError struct {
	Key      string
	Attempts []AttemptRecord
}

func (e *FetchError) Error() string {
	if len(e.Attempts) == 0 {
		return fmt.Sprintf("mirrorguard fetch failed for %q: no mirror attempts", e.Key)
	}
	last := e.Attempts[len(e.Attempts)-1]
	return fmt.Sprintf("mirrorguard fetch failed for %q after %d attempt(s): last reason %s", e.Key, len(e.Attempts), last.Reason)
}

// Option configures a Fetcher.
type Option func(*Fetcher)

// WithHTTPClient sets the HTTP client used for mirror requests.
func WithHTTPClient(client *http.Client) Option {
	return func(f *Fetcher) {
		if client != nil {
			f.client = client
		}
	}
}

// WithCacheDir sets the content-addressed verification cache directory.
func WithCacheDir(cacheDir string) Option {
	return func(f *Fetcher) {
		if cacheDir != "" {
			f.cacheDir = cacheDir
		}
	}
}

// WithAudit sets the decision audit sink.
func WithAudit(audit AuditSink) Option {
	return func(f *Fetcher) {
		if audit != nil {
			f.audit = audit
		}
	}
}

// WithNow overrides the clock used for audit and timing.
func WithNow(now func() time.Time) Option {
	return func(f *Fetcher) {
		if now != nil {
			f.now = now
		}
	}
}

// WithRequestTimeout sets the per-Fetch context timeout.
func WithRequestTimeout(timeout time.Duration) Option {
	return func(f *Fetcher) {
		f.requestTimeout = timeout
	}
}

// Fetcher downloads mirror artifacts, verifies pinned digests, falls back across
// ordered mirrors, and publishes only verified content to an atomic cache.
type Fetcher struct {
	policy         *Lockfile
	client         *http.Client
	cacheDir       string
	audit          AuditSink
	now            func() time.Time
	requestTimeout time.Duration
	locks          keyedLocks
}

type keyedLocks struct {
	stripes [256]sync.Mutex
}

func (l *keyedLocks) Lock(key string) func() {
	var hash uint32 = 2166136261
	for index := 0; index < len(key); index++ {
		hash ^= uint32(key[index])
		hash *= 16777619
	}
	stripe := &l.stripes[hash%uint32(len(l.stripes))]
	stripe.Lock()
	return stripe.Unlock
}

// NewFetcher creates a Fetcher for a validated lockfile.
func NewFetcher(policy *Lockfile, options ...Option) (*Fetcher, error) {
	if policy == nil {
		return nil, &PolicyError{Reason: "nil_lockfile"}
	}
	if err := policy.Validate(); err != nil {
		return nil, &PolicyError{Reason: "invalid_lockfile", Err: err}
	}
	cacheDir, err := os.UserCacheDir()
	if err != nil || cacheDir == "" {
		cacheDir = filepath.Join(os.TempDir(), "mirrorguard-cache")
	} else {
		cacheDir = filepath.Join(cacheDir, "mirrorguard")
	}
	fetcher := &Fetcher{
		policy:         policy,
		client:         http.DefaultClient,
		cacheDir:       cacheDir,
		audit:          NewAuditLog(io.Discard),
		now:            time.Now,
		requestTimeout: 5 * time.Minute,
	}
	for _, option := range options {
		option(fetcher)
	}
	objectRoot := filepath.Join(fetcher.cacheDir, "objects")
	if err := os.MkdirAll(objectRoot, 0o700); err != nil {
		return nil, fmt.Errorf("create mirror cache %q: %w", objectRoot, err)
	}
	if err := os.MkdirAll(filepath.Join(fetcher.cacheDir, "tmp"), 0o700); err != nil {
		return nil, fmt.Errorf("create mirror temp cache %q: %w", filepath.Join(fetcher.cacheDir, "tmp"), err)
	}
	if err := os.MkdirAll(filepath.Join(objectRoot, digest.SHA256.String()), 0o700); err != nil {
		return nil, fmt.Errorf("create sha256 object cache %q: %w", filepath.Join(objectRoot, digest.SHA256.String()), err)
	}
	return fetcher, nil
}

// Fetch verifies and returns one artifact. Concurrent calls with the same key
// are serialized and share the first verified cache publication.
func (f *Fetcher) Fetch(ctx context.Context, key string) (*Result, error) {
	startedAt := f.now()
	artifact, ok := f.policy.Artifact(key)
	if !ok {
		return nil, &PolicyError{Key: key, Reason: "unknown_artifact"}
	}

	unlock := f.locks.Lock(key)
	defer unlock()

	if cachePath, valid := f.cachedObject(artifact); valid {
		f.audit.Record(Event{
			Type:           EventCacheVerified,
			Key:            key,
			URL:            cachePath,
			ExpectedDigest: artifact.Digest,
			ActualDigest:   artifact.Digest,
			ExpectedSize:   artifact.Size,
			ActualSize:     artifact.Size,
		})
		return &Result{
			Artifact: artifact,
			Path:     cachePath,
			Digest:   artifact.Digest,
			Size:     artifact.Size,
			Cached:   true,
			Duration: f.now().Sub(startedAt),
		}, nil
	}

	if f.requestTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, f.requestTimeout)
		defer cancel()
	}

	sources := f.policy.SourcesFor(artifact)
	records := make([]AttemptRecord, 0, len(sources))
	for index, mirror := range sources {
		attemptStarted := f.now()
		requestURL, urlErr := MirrorURL(mirror.BaseURL, artifact.Path)
		if urlErr != nil {
			record := AttemptRecord{MirrorID: mirror.ID, Reason: ReasonInvalidURL}
			record.DurationMS = f.now().Sub(attemptStarted).Milliseconds()
			records = append(records, record)
			f.audit.Record(Event{Type: EventFetchFailed, Key: key, MirrorID: mirror.ID, Reason: ReasonInvalidURL, Attempt: index + 1})
			if index+1 < len(sources) {
				f.audit.Record(Event{Type: EventMirrorFallback, Key: key, MirrorID: mirror.ID, FallbackTo: sources[index+1].ID, Reason: ReasonInvalidURL, Attempt: index + 1})
			}
			continue
		}
		path, record, err := f.fetchFromMirror(ctx, artifact, mirror, requestURL)
		record.DurationMS = f.now().Sub(attemptStarted).Milliseconds()
		records = append(records, record)

		if err == nil {
			f.audit.Record(Event{
				Type:           EventIntegrityVerified,
				Key:            key,
				MirrorID:       mirror.ID,
				URL:            record.URL,
				ExpectedDigest: artifact.Digest,
				ActualDigest:   artifact.Digest,
				ExpectedSize:   artifact.Size,
				ActualSize:     artifact.Size,
				Attempt:        index + 1,
				DurationMS:     record.DurationMS,
			})
			return &Result{
				Artifact: artifact,
				Path:     path,
				Digest:   artifact.Digest,
				Size:     artifact.Size,
				Source:   mirror,
				Fallback: index > 0,
				Attempts: records,
				Duration: f.now().Sub(startedAt),
			}, nil
		}

		var verificationErr *VerificationError
		if errors.As(err, &verificationErr) {
			f.audit.Record(Event{
				Type:           EventIntegrityRejected,
				Key:            key,
				MirrorID:       mirror.ID,
				URL:            record.URL,
				ExpectedDigest: verificationErr.Expected,
				ActualDigest:   verificationErr.Actual,
				ExpectedSize:   verificationErr.ExpectedSize,
				ActualSize:     verificationErr.ActualSize,
				Attempt:        index + 1,
				Reason:         verificationErr.Reason,
				DurationMS:     record.DurationMS,
			})
		} else {
			f.audit.Record(Event{
				Type:       EventFetchFailed,
				Key:        key,
				MirrorID:   mirror.ID,
				URL:        record.URL,
				Attempt:    index + 1,
				Reason:     record.Reason,
				DurationMS: record.DurationMS,
			})
		}

		if index+1 < len(sources) {
			f.audit.Record(Event{
				Type:       EventMirrorFallback,
				Key:        key,
				MirrorID:   mirror.ID,
				FallbackTo: sources[index+1].ID,
				Reason:     record.Reason,
				Attempt:    index + 1,
			})
		}
	}

	return nil, &FetchError{Key: key, Attempts: records}
}

// FetchAll verifies every artifact in the lockfile.
func (f *Fetcher) FetchAll(ctx context.Context) ([]*Result, error) {
	results := make([]*Result, 0, len(f.policy.Artifacts))
	var failures []error
	for _, artifact := range f.policy.Artifacts {
		result, err := f.Fetch(ctx, artifact.Key)
		if err != nil {
			failures = append(failures, err)
			continue
		}
		results = append(results, result)
	}
	return results, errors.Join(failures...)
}

func (f *Fetcher) fetchFromMirror(ctx context.Context, artifact Artifact, mirror Mirror, requestURL string) (string, AttemptRecord, error) {
	record := AttemptRecord{MirrorID: mirror.ID}
	record.URL = requestURL

	request, err := http.NewRequestWithContext(ctx, http.MethodGet, requestURL, nil)
	if err != nil {
		record.Reason = ReasonInvalidURL
		return "", record, err
	}
	request.Header.Set("User-Agent", "distribution-mirrorguard/1")

	response, err := f.client.Do(request)
	if err != nil {
		record.Reason = classifyRequestError(ctx, err)
		return "", record, err
	}
	defer response.Body.Close()
	record.StatusCode = response.StatusCode

	if response.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
		record.Reason = fmt.Sprintf("%s%d", ReasonHTTPPrefix, response.StatusCode)
		return "", record, fmt.Errorf("mirror %q returned HTTP %d", mirror.ID, response.StatusCode)
	}

	tempFile, err := os.CreateTemp(filepath.Join(f.cacheDir, "tmp"), ".mirrorguard-*")
	if err != nil {
		record.Reason = ReasonCacheWrite
		return "", record, err
	}
	tempName := tempFile.Name()
	defer os.Remove(tempName)

	hasher := sha256.New()
	limitedReader := io.LimitReader(response.Body, artifact.Size+1)
	written, copyErr := io.Copy(io.MultiWriter(tempFile, hasher), limitedReader)
	if copyErr != nil {
		_ = tempFile.Close()
		record.Reason = ReasonDownload
		return "", record, copyErr
	}
	if err := tempFile.Close(); err != nil {
		record.Reason = ReasonCacheWrite
		return "", record, err
	}

	actualDigest := digest.NewDigest(digest.SHA256, hasher)
	if written != artifact.Size {
		verificationErr := &VerificationError{
			MirrorID:     mirror.ID,
			URL:          requestURL,
			Reason:       ReasonSizeMismatch,
			Expected:     artifact.Digest,
			Actual:       actualDigest.String(),
			ExpectedSize: artifact.Size,
			ActualSize:   written,
		}
		record.Reason = ReasonSizeMismatch
		return "", record, verificationErr
	}
	if actualDigest.String() != artifact.Digest {
		verificationErr := &VerificationError{
			MirrorID:     mirror.ID,
			URL:          requestURL,
			Reason:       ReasonChecksumMismatch,
			Expected:     artifact.Digest,
			Actual:       actualDigest.String(),
			ExpectedSize: artifact.Size,
			ActualSize:   written,
		}
		record.Reason = ReasonChecksumMismatch
		return "", record, verificationErr
	}

	finalPath := f.objectPath(artifact)
	if err := os.Rename(tempName, finalPath); err != nil {
		record.Reason = ReasonPublish
		return "", record, err
	}

	record.OK = true
	return finalPath, record, nil
}

func (f *Fetcher) cachedObject(artifact Artifact) (string, bool) {
	cachePath := f.objectPath(artifact)
	file, err := os.Open(cachePath)
	if errors.Is(err, os.ErrNotExist) {
		return "", false
	}
	if err != nil {
		return "", false
	}
	defer file.Close()

	hasher := sha256.New()
	written, err := io.Copy(hasher, file)
	if err != nil {
		return "", false
	}
	actualDigest := digest.NewDigest(digest.SHA256, hasher)
	if written == artifact.Size && actualDigest.String() == artifact.Digest {
		return cachePath, true
	}

	_ = os.Remove(cachePath)
	f.audit.Record(Event{
		Type:           EventCacheCorrupt,
		Key:            artifact.Key,
		URL:            cachePath,
		ExpectedDigest: artifact.Digest,
		ActualDigest:   actualDigest.String(),
		ExpectedSize:   artifact.Size,
		ActualSize:     written,
		Reason:         ReasonChecksumMismatch,
	})
	return "", false
}

func (f *Fetcher) objectPath(artifact Artifact) string {
	parsed, err := digest.Parse(artifact.Digest)
	if err != nil {
		parsed = digest.Digest(artifact.Digest)
	}
	return filepath.Join(f.cacheDir, "objects", string(parsed.Algorithm()), parsed.Encoded())
}

func classifyRequestError(ctx context.Context, err error) string {
	if ctx.Err() == context.DeadlineExceeded || errors.Is(err, context.DeadlineExceeded) {
		return ReasonTimeout
	}
	if ctx.Err() == context.Canceled || errors.Is(err, context.Canceled) {
		return ReasonCanceled
	}
	return ReasonNetworkError
}

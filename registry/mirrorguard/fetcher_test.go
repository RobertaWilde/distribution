package mirrorguard

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type testMirrorServer struct {
	server   *httptest.Server
	requests atomic.Int64
	payload  []byte
}

func newTestMirrorServer(t *testing.T, payload []byte) *testMirrorServer {
	t.Helper()
	mirror := &testMirrorServer{payload: payload}
	mirror.server = httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		mirror.requests.Add(1)
		if request.URL.Path != "/artifact" {
			http.NotFound(response, request)
			return
		}
		response.Header().Set("Content-Type", "application/octet-stream")
		_, _ = response.Write(mirror.payload)
	}))
	t.Cleanup(mirror.server.Close)
	return mirror
}

func digestForTest(payload []byte) string {
	sum := sha256.Sum256(payload)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func testArtifact(payload []byte, path string) Artifact {
	return Artifact{
		Key:    "artifact",
		Path:   path,
		Digest: digestForTest(payload),
		Size:   int64(len(payload)),
	}
}

func newTestFetcher(t *testing.T, lockfile *Lockfile, audit AuditSink) (*Fetcher, string) {
	t.Helper()
	cacheDir := t.TempDir()
	options := []Option{
		WithCacheDir(cacheDir),
		WithRequestTimeout(10 * time.Second),
	}
	if audit != nil {
		options = append(options, WithAudit(audit))
	}
	fetcher, err := NewFetcher(lockfile, options...)
	if err != nil {
		t.Fatalf("NewFetcher() error: %v", err)
	}
	return fetcher, cacheDir
}

func auditBuffer() (*AuditLog, *bytes.Buffer) {
	var buffer bytes.Buffer
	return NewAuditLog(&buffer), &buffer
}

func eventsFromBuffer(t *testing.T, buffer *bytes.Buffer) []Event {
	t.Helper()
	events, err := ReadAuditEvents(buffer)
	if err != nil {
		t.Fatalf("ReadAuditEvents() error: %v", err)
	}
	return events
}

func findEvent(events []Event, eventType string) (Event, bool) {
	for _, event := range events {
		if event.Type == eventType {
			return event, true
		}
	}
	return Event{}, false
}

func objectCachePath(cacheDir string, artifact Artifact) string {
	encoded := strings.TrimPrefix(artifact.Digest, "sha256:")
	return filepath.Join(cacheDir, "objects", "sha256", encoded)
}

func TestFetchFromReplacedMirrorRemainsVerifiable(t *testing.T) {
	t.Parallel()
	payload := []byte("same trusted artifact after mirror replacement\n")
	replaced := newTestMirrorServer(t, payload)
	baseline := newTestMirrorServer(t, payload)
	artifact := testArtifact(payload, "artifact")
	lockfile := &Lockfile{
		Version: LockfileVersion,
		Mirrors: []Mirror{
			{ID: "replaced", BaseURL: replaced.server.URL},
			{ID: "baseline", BaseURL: baseline.server.URL},
		},
		Artifacts: []Artifact{artifact},
	}
	audit, buffer := auditBuffer()
	fetcher, cacheDir := newTestFetcher(t, lockfile, audit)

	result, err := fetcher.Fetch(context.Background(), artifact.Key)
	if err != nil {
		t.Fatalf("Fetch() error: %v", err)
	}
	if result.Source.ID != "replaced" {
		t.Fatalf("Source.ID = %q, want replaced", result.Source.ID)
	}
	if result.Cached || result.Fallback {
		t.Fatalf("unexpected cache/fallback state: cached=%v fallback=%v", result.Cached, result.Fallback)
	}
	if replaced.requests.Load() != 1 || baseline.requests.Load() != 0 {
		t.Fatalf("requests replaced=%d baseline=%d, want 1 and 0", replaced.requests.Load(), baseline.requests.Load())
	}
	actual, err := os.ReadFile(result.Path)
	if err != nil {
		t.Fatalf("read verified object: %v", err)
	}
	if !bytes.Equal(actual, payload) {
		t.Fatal("cached object bytes do not match trusted payload")
	}
	if _, err := os.Stat(objectCachePath(cacheDir, artifact)); err != nil {
		t.Fatalf("content-addressed object missing: %v", err)
	}
	events := eventsFromBuffer(t, buffer)
	verified, ok := findEvent(events, EventIntegrityVerified)
	if !ok {
		t.Fatal("missing integrity_verified audit event")
	}
	if verified.MirrorID != "replaced" || verified.ActualDigest != artifact.Digest {
		t.Fatalf("unexpected verified event: %+v", verified)
	}
}

func TestChecksumFailureFallsBackToTrustedMirror(t *testing.T) {
	t.Parallel()
	goodPayload := []byte("trusted release artifact\n")
	injectedPayload := bytes.Clone(goodPayload)
	injectedPayload[0] ^= 0xff
	replaced := newTestMirrorServer(t, injectedPayload)
	baseline := newTestMirrorServer(t, goodPayload)
	artifact := testArtifact(goodPayload, "artifact")
	lockfile := &Lockfile{
		Version: LockfileVersion,
		Mirrors: []Mirror{
			{ID: "replaced", BaseURL: replaced.server.URL},
			{ID: "baseline", BaseURL: baseline.server.URL},
		},
		Artifacts: []Artifact{artifact},
	}
	audit, buffer := auditBuffer()
	fetcher, cacheDir := newTestFetcher(t, lockfile, audit)

	result, err := fetcher.Fetch(context.Background(), artifact.Key)
	if err != nil {
		t.Fatalf("Fetch() after fallback error: %v", err)
	}
	if result.Source.ID != "baseline" || !result.Fallback {
		t.Fatalf("result source=%q fallback=%v, want baseline and fallback", result.Source.ID, result.Fallback)
	}
	if len(result.Attempts) != 2 {
		t.Fatalf("attempts = %d, want 2: %+v", len(result.Attempts), result.Attempts)
	}
	if result.Attempts[0].OK || result.Attempts[0].Reason != ReasonChecksumMismatch {
		t.Fatalf("first attempt = %+v, want checksum mismatch", result.Attempts[0])
	}
	if !result.Attempts[1].OK {
		t.Fatalf("second attempt = %+v, want success", result.Attempts[1])
	}
	if replaced.requests.Load() != 1 || baseline.requests.Load() != 1 {
		t.Fatalf("requests replaced=%d baseline=%d, want 1 each", replaced.requests.Load(), baseline.requests.Load())
	}
	actual, err := os.ReadFile(result.Path)
	if err != nil {
		t.Fatalf("read fallback object: %v", err)
	}
	if !bytes.Equal(actual, goodPayload) {
		t.Fatal("fallback published injected bytes")
	}
	tempEntries, err := os.ReadDir(filepath.Join(cacheDir, "tmp"))
	if err != nil {
		t.Fatalf("read temp cache directory: %v", err)
	}
	if len(tempEntries) != 0 {
		t.Fatalf("temporary files left behind: %d", len(tempEntries))
	}

	events := eventsFromBuffer(t, buffer)
	rejected, ok := findEvent(events, EventIntegrityRejected)
	if !ok {
		t.Fatal("missing integrity_rejected event")
	}
	if rejected.Reason != ReasonChecksumMismatch || rejected.ActualDigest == artifact.Digest {
		t.Fatalf("unexpected rejection event: %+v", rejected)
	}
	fallback, ok := findEvent(events, EventMirrorFallback)
	if !ok || fallback.FallbackTo != "baseline" {
		t.Fatalf("missing fallback event to baseline: events=%+v", events)
	}
	if _, ok := findEvent(events, EventIntegrityVerified); !ok {
		t.Fatal("missing verified event after fallback")
	}
}

func TestAllMirrorsFailDoesNotPublishUnverifiedObject(t *testing.T) {
	t.Parallel()
	payload := []byte("trusted artifact\n")
	injected := []byte("injected artifact\n")
	evilOne := newTestMirrorServer(t, injected)
	evilTwo := newTestMirrorServer(t, injected)
	artifact := testArtifact(payload, "artifact")
	lockfile := &Lockfile{
		Version: LockfileVersion,
		Mirrors: []Mirror{
			{ID: "evil-one", BaseURL: evilOne.server.URL},
			{ID: "evil-two", BaseURL: evilTwo.server.URL},
		},
		Artifacts: []Artifact{artifact},
	}
	audit, buffer := auditBuffer()
	fetcher, cacheDir := newTestFetcher(t, lockfile, audit)

	_, err := fetcher.Fetch(context.Background(), artifact.Key)
	var fetchErr *FetchError
	if !errors.As(err, &fetchErr) {
		t.Fatalf("Fetch() error = %v, want *FetchError", err)
	}
	if len(fetchErr.Attempts) != 2 {
		t.Fatalf("attempts = %d, want 2", len(fetchErr.Attempts))
	}
	if _, err := os.Stat(objectCachePath(cacheDir, artifact)); !os.IsNotExist(err) {
		t.Fatalf("unverified object was published; stat error=%v", err)
	}
	events := eventsFromBuffer(t, buffer)
	rejections := 0
	for _, event := range events {
		if event.Type == EventIntegrityRejected {
			rejections++
		}
		if event.Type == EventIntegrityVerified {
			t.Fatal("verified event emitted despite all mirrors failing")
		}
	}
	if rejections != 2 {
		t.Fatalf("rejections = %d, want 2", rejections)
	}
}

func TestHTTPErrorFallsBack(t *testing.T) {
	t.Parallel()
	var errorRequests atomic.Int64
	errorServer := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) {
		errorRequests.Add(1)
		response.WriteHeader(http.StatusInternalServerError)
	}))
	t.Cleanup(errorServer.Close)

	payload := []byte("healthy mirror artifact\n")
	good := newTestMirrorServer(t, payload)
	artifact := testArtifact(payload, "artifact")
	lockfile := &Lockfile{
		Version: LockfileVersion,
		Mirrors: []Mirror{
			{ID: "failing", BaseURL: errorServer.URL},
			{ID: "healthy", BaseURL: good.server.URL},
		},
		Artifacts: []Artifact{artifact},
	}
	fetcher, _ := newTestFetcher(t, lockfile, NewAuditLog(io.Discard))

	result, err := fetcher.Fetch(context.Background(), artifact.Key)
	if err != nil {
		t.Fatalf("Fetch() error: %v", err)
	}
	if result.Source.ID != "healthy" || !result.Fallback {
		t.Fatalf("result = source %q fallback %v, want healthy fallback", result.Source.ID, result.Fallback)
	}
	if result.Attempts[0].StatusCode != http.StatusInternalServerError || result.Attempts[0].Reason != "http_status_500" {
		t.Fatalf("unexpected first attempt: %+v", result.Attempts[0])
	}
}

func TestConcurrentSameKeyPullsOneVerifiedFetch(t *testing.T) {
	t.Parallel()
	payload := bytes.Repeat([]byte("concurrent-same-key-payload-0123456789\n"), 64)
	var requests atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		requests.Add(1)
		time.Sleep(25 * time.Millisecond)
		response.Header().Set("Content-Type", "application/octet-stream")
		_, _ = response.Write(payload)
	}))
	t.Cleanup(server.Close)

	artifact := testArtifact(payload, "artifact")
	lockfile := &Lockfile{
		Version:   LockfileVersion,
		Mirrors:   []Mirror{{ID: "only", BaseURL: server.URL}},
		Artifacts: []Artifact{artifact},
	}
	fetcher, _ := newTestFetcher(t, lockfile, NewAuditLog(io.Discard))

	const goroutines = 100
	var wg sync.WaitGroup
	errCh := make(chan error, goroutines)
	var cacheHits atomic.Int64
	for range goroutines {
		wg.Add(1)
		go func() {
			defer wg.Done()
			result, err := fetcher.Fetch(context.Background(), artifact.Key)
			if err != nil {
				errCh <- err
				return
			}
			if result.Cached {
				cacheHits.Add(1)
			}
			if result.Digest != artifact.Digest {
				errCh <- fmt.Errorf("digest = %q", result.Digest)
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		if err != nil {
			t.Fatalf("concurrent Fetch failed: %v", err)
		}
	}
	if requests.Load() != 1 {
		t.Fatalf("server requests = %d, want exactly 1", requests.Load())
	}
	if cacheHits.Load() != goroutines-1 {
		t.Fatalf("cache hits = %d, want %d", cacheHits.Load(), goroutines-1)
	}
}

func TestConcurrentDistinctKeysNoRaceOrLostWrites(t *testing.T) {
	t.Parallel()
	const count = 100
	var requests atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		requests.Add(1)
		index := strings.TrimPrefix(request.URL.Path, "/objects/")
		payload := []byte("payload-for-" + index)
		response.Header().Set("Content-Type", "application/octet-stream")
		_, _ = response.Write(payload)
	}))
	t.Cleanup(server.Close)

	artifacts := make([]Artifact, 0, count)
	for index := range count {
		name := fmt.Sprintf("%03d", index)
		payload := []byte("payload-for-" + name)
		artifacts = append(artifacts, Artifact{
			Key:    "artifact-" + name,
			Path:   "objects/" + name,
			Digest: digestForTest(payload),
			Size:   int64(len(payload)),
		})
	}
	lockfile := &Lockfile{Version: LockfileVersion, Mirrors: []Mirror{{ID: "all", BaseURL: server.URL}}, Artifacts: artifacts}
	fetcher, cacheDir := newTestFetcher(t, lockfile, NewAuditLog(io.Discard))

	var wg sync.WaitGroup
	errCh := make(chan error, count)
	for _, artifact := range artifacts {
		wg.Add(1)
		go func(artifact Artifact) {
			defer wg.Done()
			result, err := fetcher.Fetch(context.Background(), artifact.Key)
			if err != nil {
				errCh <- err
				return
			}
			actual, err := os.ReadFile(result.Path)
			if err != nil {
				errCh <- err
				return
			}
			want := []byte("payload-for-" + strings.TrimPrefix(artifact.Path, "objects/"))
			if !bytes.Equal(actual, want) {
				errCh <- fmt.Errorf("artifact %s bytes mismatch", artifact.Key)
			}
		}(artifact)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		if err != nil {
			t.Fatalf("concurrent distinct Fetch failed: %v", err)
		}
	}
	if requests.Load() != count {
		t.Fatalf("server requests = %d, want %d", requests.Load(), count)
	}
	for _, artifact := range artifacts {
		if _, err := os.Stat(objectCachePath(cacheDir, artifact)); err != nil {
			t.Fatalf("object for %s missing: %v", artifact.Key, err)
		}
	}
}

func TestCorruptCacheEntryIsReverified(t *testing.T) {
	t.Parallel()
	payload := []byte("cache corruption recovery payload\n")
	mirror := newTestMirrorServer(t, payload)
	artifact := testArtifact(payload, "artifact")
	lockfile := &Lockfile{Version: LockfileVersion, Mirrors: []Mirror{{ID: "mirror", BaseURL: mirror.server.URL}}, Artifacts: []Artifact{artifact}}
	audit, buffer := auditBuffer()
	fetcher, _ := newTestFetcher(t, lockfile, audit)

	first, err := fetcher.Fetch(context.Background(), artifact.Key)
	if err != nil {
		t.Fatalf("first Fetch() error: %v", err)
	}
	if err := os.WriteFile(first.Path, []byte("corrupt cache bytes"), 0o600); err != nil {
		t.Fatalf("corrupt cache: %v", err)
	}

	second, err := fetcher.Fetch(context.Background(), artifact.Key)
	if err != nil {
		t.Fatalf("reverify Fetch() error: %v", err)
	}
	if second.Cached {
		t.Fatal("corrupt cache should not be returned as cached")
	}
	if mirror.requests.Load() != 2 {
		t.Fatalf("requests = %d, want 2", mirror.requests.Load())
	}
	events := eventsFromBuffer(t, buffer)
	if _, ok := findEvent(events, EventCacheCorrupt); !ok {
		t.Fatal("missing cache_corrupt event")
	}
}

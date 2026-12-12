package mirrorguard

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

var overheadPayload = bytes.Repeat([]byte("mirrorguard-overhead-payload-0123456789abcdef"), 1<<15)

const overheadTransferRateBytesPerSecond = 32 << 20

func newOverheadServer(b *testing.B) *httptest.Server {
	b.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if request.URL.Path != "/overhead" {
			http.NotFound(response, request)
			return
		}
		response.Header().Set("Content-Type", "application/octet-stream")
		const chunkSize = 64 << 10
		for offset := 0; offset < len(overheadPayload); offset += chunkSize {
			end := min(offset+chunkSize, len(overheadPayload))
			if _, err := response.Write(overheadPayload[offset:end]); err != nil {
				return
			}
			delay := time.Duration(int64(end-offset) * int64(time.Second) / overheadTransferRateBytesPerSecond)
			time.Sleep(delay)
		}
	}))
	b.Cleanup(server.Close)
	return server
}

func BenchmarkMirrorPullBaseline(b *testing.B) {
	server := newOverheadServer(b)
	directory := b.TempDir()
	requestURL := server.URL + "/overhead"

	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		response, err := http.Get(requestURL)
		if err != nil {
			b.Fatalf("baseline GET: %v", err)
		}
		if response.StatusCode != http.StatusOK {
			response.Body.Close()
			b.Fatalf("baseline status = %d", response.StatusCode)
		}
		file, err := os.CreateTemp(directory, "baseline-*")
		if err != nil {
			response.Body.Close()
			b.Fatalf("create baseline temp: %v", err)
		}
		name := file.Name()
		_, copyErr := io.Copy(file, response.Body)
		response.Body.Close()
		if copyErr != nil {
			_ = file.Close()
			_ = os.Remove(name)
			b.Fatalf("baseline copy: %v", copyErr)
		}
		if err := file.Close(); err != nil {
			b.Fatalf("close baseline temp: %v", err)
		}
		if err := os.Rename(name, filepath.Join(directory, "published-artifact")); err != nil {
			_ = os.Remove(name)
			b.Fatalf("baseline publish: %v", err)
		}
	}
}

func BenchmarkMirrorPullVerified(b *testing.B) {
	server := newOverheadServer(b)
	artifact := Artifact{
		Key:    "overhead",
		Path:   "overhead",
		Digest: digestForTest(overheadPayload),
		Size:   int64(len(overheadPayload)),
	}
	lockfile := &Lockfile{
		Version:   LockfileVersion,
		Mirrors:   []Mirror{{ID: "mirror", BaseURL: server.URL}},
		Artifacts: []Artifact{artifact},
	}
	fetcher, err := NewFetcher(lockfile,
		WithCacheDir(b.TempDir()),
		WithAudit(NewAuditLog(io.Discard)),
		WithRequestTimeout(30*time.Second),
	)
	if err != nil {
		b.Fatalf("NewFetcher: %v", err)
	}
	mirror := lockfile.Mirrors[0]
	requestURL, err := MirrorURL(mirror.BaseURL, artifact.Path)
	if err != nil {
		b.Fatalf("MirrorURL: %v", err)
	}
	ctx := context.Background()

	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		path, record, err := fetcher.fetchFromMirror(ctx, artifact, mirror, requestURL)
		if err != nil {
			b.Fatalf("verified pull: %v", err)
		}
		if !record.OK || path == "" {
			b.Fatalf("verified pull returned path=%q record=%+v", path, record)
		}
	}
}

func TestPullOverheadWithinBudget(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping timing-sensitive benchmark in short mode")
	}

	baseline := testing.Benchmark(BenchmarkMirrorPullBaseline)
	verified := testing.Benchmark(BenchmarkMirrorPullVerified)
	baselineNs := float64(baseline.NsPerOp())
	verifiedNs := float64(verified.NsPerOp())
	ratio := verifiedNs / baselineNs
	t.Logf("pull overhead baseline=%.0f ns/op verified=%.0f ns/op ratio=%.4f budget=1.200", baselineNs, verifiedNs, ratio)
	if ratio > 1.2 {
		t.Fatalf("verified pull overhead ratio %.4f exceeds 1.2", ratio)
	}
}

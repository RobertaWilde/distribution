package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

func writeCLIThrowableLockfile(t *testing.T, lockfilePath, serverURL string, payload []byte) {
	t.Helper()
	sum := sha256.Sum256(payload)
	digest := "sha256:" + hex.EncodeToString(sum[:])
	lockfile := `{
  "version": 1,
  "mirrors": [{"id": "local", "base_url": "` + serverURL + `"}],
  "artifacts": [{
    "key": "cli-artifact",
    "path": "artifact",
    "digest": "` + digest + `",
    "size": ` + strconv.Itoa(len(payload)) + `
  }]
}`
	if err := os.WriteFile(lockfilePath, []byte(lockfile), 0o600); err != nil {
		t.Fatalf("write lockfile: %v", err)
	}
}

func newCLITestServer(payload []byte) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if request.URL.Path != "/artifact" {
			http.NotFound(response, request)
			return
		}
		response.Header().Set("Content-Type", "application/octet-stream")
		_, _ = response.Write(payload)
	}))
}

func TestVerifyLockCommand(t *testing.T) {
	t.Parallel()
	lockfilePath := filepath.Join(t.TempDir(), "lock.json")
	payload := []byte("cli payload")
	writeCLIThrowableLockfile(t, lockfilePath, "http://127.0.0.1:1", payload)

	var stdout, stderr bytes.Buffer
	code := run([]string{"verify-lock", "--lockfile", lockfilePath}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("verify-lock code=%d stderr=%s", code, stderr.String())
	}
	if !bytes.Contains(stdout.Bytes(), []byte(`"valid": true`)) {
		t.Fatalf("stdout = %s", stdout.String())
	}

	badPath := filepath.Join(t.TempDir(), "bad.json")
	if err := os.WriteFile(badPath, []byte(`{"version":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"verify-lock", "--lockfile", badPath}, &stdout, &stderr); code != 1 {
		t.Fatalf("invalid lock code = %d, want 1; stderr=%s", code, stderr.String())
	}
}

func TestFetchAndWeeklyCommands(t *testing.T) {
	t.Parallel()
	payload := []byte("command-line verified artifact\n")
	server := newCLITestServer(payload)
	defer server.Close()

	workDir := t.TempDir()
	lockfilePath := filepath.Join(workDir, "lock.json")
	cacheDir := filepath.Join(workDir, "cache")
	auditPath := filepath.Join(workDir, "audit.jsonl")
	writeCLIThrowableLockfile(t, lockfilePath, server.URL, payload)

	var stdout, stderr bytes.Buffer
	code := run([]string{
		"fetch",
		"--lockfile", lockfilePath,
		"--key", "cli-artifact",
		"--cache-dir", cacheDir,
		"--audit-log", auditPath,
		"--timeout", "10s",
	}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("fetch code=%d stderr=%s stdout=%s", code, stderr.String(), stdout.String())
	}
	if !bytes.Contains(stdout.Bytes(), []byte(`"digest": "sha256:`)) {
		t.Fatalf("fetch output missing digest: %s", stdout.String())
	}
	if _, err := os.Stat(auditPath); err != nil {
		t.Fatalf("audit log not created: %v", err)
	}

	now := time.Now().UTC().Format(time.RFC3339)
	stdout.Reset()
	stderr.Reset()
	code = run([]string{"weekly", "--audit-log", auditPath, "--now", now}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("weekly code=%d stderr=%s stdout=%s", code, stderr.String(), stdout.String())
	}
	if !bytes.Contains(stdout.Bytes(), []byte(`"clean": true`)) {
		t.Fatalf("weekly report not clean: %s", stdout.String())
	}
}

func TestUnknownCommandReturnsUsageCode(t *testing.T) {
	t.Parallel()
	var stdout, stderr bytes.Buffer
	if code := run([]string{"nope"}, &stdout, &stderr); code != 2 {
		t.Fatalf("code = %d, want 2", code)
	}
	if !bytes.Contains(stderr.Bytes(), []byte("unknown command")) {
		t.Fatalf("stderr = %s", stderr.String())
	}
}

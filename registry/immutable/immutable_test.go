package immutable

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"sync"
	"testing"

	"github.com/opencontainers/go-digest"
)

// fakeStore is an in-memory tag store standing in for the registry's
// TagService. It is mutex-protected so the race detector can validate the
// validator's concurrency behavior.
type fakeStore struct {
	mu   sync.Mutex
	tags map[string]digest.Digest
}

func newFakeStore() *fakeStore {
	return &fakeStore{tags: make(map[string]digest.Digest)}
}

func (s *fakeStore) lookup(repo, tag string) LookupFunc {
	return func(ctx context.Context) (digest.Digest, error) {
		s.mu.Lock()
		defer s.mu.Unlock()
		dgst, ok := s.tags[repo+":"+tag]
		if !ok {
			return "", ErrTagUnknown
		}
		return dgst, nil
	}
}

func (s *fakeStore) commit(repo, tag string, dgst digest.Digest) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tags[repo+":"+tag] = dgst
}

func (s *fakeStore) get(repo, tag string) (digest.Digest, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	dgst, ok := s.tags[repo+":"+tag]
	return dgst, ok
}

// push simulates the full handler flow: validate, then commit to storage,
// releasing the reservation on failure.
func push(t *testing.T, v *Validator, s *fakeStore, repo, tag string, dgst digest.Digest) error {
	t.Helper()
	if err := v.CheckTag(context.Background(), repo, tag, dgst, s.lookup(repo, tag)); err != nil {
		return err
	}
	s.commit(repo, tag, dgst)
	return nil
}

func digestOf(content string) digest.Digest {
	return digest.FromString(content)
}

func requireRejection(t *testing.T, err error, reason Reason) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected rejection with reason %q, got nil error", reason)
	}
	var rej *Rejection
	if !errors.As(err, &rej) {
		t.Fatalf("expected *Rejection, got %T: %v", err, err)
	}
	if rej.Reason != reason {
		t.Fatalf("expected reason %q, got %q (%v)", reason, rej.Reason, rej)
	}
}

func TestFirstPushAllowed(t *testing.T) {
	v := New(100, 0)
	s := newFakeStore()
	if err := push(t, v, s, "repo", "latest", digestOf("v1")); err != nil {
		t.Fatalf("first push must be allowed: %v", err)
	}
}

func TestRepeatPushSameDigestAllowed(t *testing.T) {
	v := New(100, 0)
	s := newFakeStore()
	dgst := digestOf("v1")
	if err := push(t, v, s, "repo", "latest", dgst); err != nil {
		t.Fatalf("first push: %v", err)
	}
	// Repeat push of identical content must remain allowed (idempotent).
	if err := push(t, v, s, "repo", "latest", dgst); err != nil {
		t.Fatalf("repeat push of same digest must be allowed: %v", err)
	}
	// Repeat push after cache invalidation hits the store lookup path.
	v.Invalidate("repo", "latest")
	if err := push(t, v, s, "repo", "latest", dgst); err != nil {
		t.Fatalf("repeat push via store lookup must be allowed: %v", err)
	}
}

func TestTagReuseRejected(t *testing.T) {
	v := New(100, 0)
	s := newFakeStore()
	if err := push(t, v, s, "repo", "latest", digestOf("v1")); err != nil {
		t.Fatalf("first push: %v", err)
	}
	// Attacker overwrites the signed tag with different (old) content.
	err := push(t, v, s, "repo", "latest", digestOf("v0-old"))
	requireRejection(t, err, ReasonTagConflict)
	// The store must still point at the original digest.
	if cur, _ := s.get("repo", "latest"); cur != digestOf("v1") {
		t.Fatalf("store mutated despite rejection: %s", cur)
	}
	// Rejection must be cached: retrying the attack stays rejected even if
	// the store lookup would say otherwise.
	err = push(t, v, s, "repo", "latest", digestOf("v0-old"))
	requireRejection(t, err, ReasonTagConflict)
}

func TestTagReuseRejectedViaStoreLookup(t *testing.T) {
	v := New(100, 0)
	s := newFakeStore()
	// Tag exists in storage but not in the validator cache (e.g. after a
	// registry restart).
	s.commit("repo", "latest", digestOf("v1"))
	err := push(t, v, s, "repo", "latest", digestOf("v2"))
	requireRejection(t, err, ReasonTagConflict)
}

func TestDigestConflictRejected(t *testing.T) {
	v := New(100, 0)
	payload := []byte(`{"schemaVersion":2,"real":"content"}`)
	// Claim a digest that does not match the payload.
	forged := digestOf("different content")
	if rej := v.VerifyPayload("repo", forged, payload); rej == nil {
		t.Fatal("digest conflict must be rejected")
	} else if rej.Reason != ReasonDigestConflict {
		t.Fatalf("expected %q, got %q", ReasonDigestConflict, rej.Reason)
	}
	// Honest digest passes.
	if rej := v.VerifyPayload("repo", digest.FromBytes(payload), payload); rej != nil {
		t.Fatalf("honest digest must pass: %v", rej)
	}
}

func TestForgedDigestRejected(t *testing.T) {
	v := New(100, 0)
	payload := []byte("manifest")
	cases := []digest.Digest{
		"",
		"not-a-digest",
		"sha256:",
		"sha256:xyz-not-hex",
		"sha256:abcd",                          // too short
		"md5:d41d8cd98f00b204e9800998ecf8427e", // unavailable algorithm
		"sha512:",                              // empty hex
		"../etc/passwd",
		digest.Digest("sha256:" + string(make([]byte, 64))), // NUL bytes, not hex
	}
	for _, c := range cases {
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("VerifyPayload panicked on forged digest %q: %v", string(c), r)
				}
			}()
			if rej := v.VerifyPayload("repo", c, payload); rej == nil {
				t.Fatalf("forged digest %q must be rejected", string(c))
			}
		}()
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("CheckTag panicked on forged digest %q: %v", string(c), r)
				}
			}()
			err := v.CheckTag(context.Background(), "repo", "latest", c, newFakeStore().lookup("repo", "latest"))
			requireRejection(t, err, ReasonInvalidDigest)
		}()
	}
}

func TestOversizedManifestRejected(t *testing.T) {
	v := New(100, 1024)
	big := make([]byte, 1025)
	_, _ = rand.Read(big)
	rej := v.VerifyPayload("repo", digest.FromBytes(big), big)
	if rej == nil {
		t.Fatal("oversized manifest must be rejected")
	}
	if rej.Reason != ReasonManifestTooLarge {
		t.Fatalf("expected %q, got %q", ReasonManifestTooLarge, rej.Reason)
	}
	// Exactly at the cap passes.
	ok := make([]byte, 1024)
	if rej := v.VerifyPayload("repo", digest.FromBytes(ok), ok); rej != nil {
		t.Fatalf("manifest at size cap must pass: %v", rej)
	}
}

func TestCacheHardCap(t *testing.T) {
	const cap = 64
	v := New(cap, 0)
	s := newFakeStore()
	// Push far more tags than the cap; state must never exceed it.
	for i := 0; i < cap*10; i++ {
		tag := fmt.Sprintf("tag-%d", i)
		if err := push(t, v, s, "repo", tag, digestOf(tag)); err != nil {
			t.Fatalf("push %s: %v", tag, err)
		}
		if v.Len() > cap {
			t.Fatalf("cache exceeded hard cap: %d > %d", v.Len(), cap)
		}
	}
	if v.Len() != cap {
		t.Fatalf("expected cache to be at cap %d, got %d", cap, v.Len())
	}
	// Evicted entries fall back to the store and still decide correctly:
	// tag-0 was evicted but exists in the store, so reuse is still rejected.
	err := push(t, v, s, "repo", "tag-0", digestOf("evil"))
	requireRejection(t, err, ReasonTagConflict)
}

func TestReleaseRollsBackReservation(t *testing.T) {
	v := New(100, 0)
	s := newFakeStore()
	dgst := digestOf("v1")
	if err := v.CheckTag(context.Background(), "repo", "latest", dgst, s.lookup("repo", "latest")); err != nil {
		t.Fatalf("first push check: %v", err)
	}
	// Storage write fails: reservation is rolled back...
	v.Release("repo", "latest", dgst)
	// ...so a different digest may be pushed afterwards.
	if err := push(t, v, s, "repo", "latest", digestOf("v2")); err != nil {
		t.Fatalf("push after release must be allowed: %v", err)
	}
}

func TestLookupErrorFailsClosed(t *testing.T) {
	v := New(100, 0)
	boom := errors.New("storage unavailable")
	err := v.CheckTag(context.Background(), "repo", "latest", digestOf("v1"),
		func(ctx context.Context) (digest.Digest, error) { return "", boom })
	if err == nil {
		t.Fatal("lookup failure must fail closed")
	}
	var rej *Rejection
	if errors.As(err, &rej) {
		t.Fatalf("lookup failure must not be a policy rejection, got %v", rej)
	}
	// Nothing was recorded: a later healthy lookup decides from the store.
	if v.Len() != 0 {
		t.Fatalf("failed lookup must not record state, len=%d", v.Len())
	}
}

// TestConcurrentPushes launches 100 goroutines racing to push the same tag
// with 100 different digests. Exactly one digest may win; every later push
// of a different digest must be rejected, and no push may be falsely
// allowed once a different digest has been committed. Run with -race.
func TestConcurrentPushes(t *testing.T) {
	v := New(1000, 0)
	s := newFakeStore()
	const n = 100

	var wg sync.WaitGroup
	allowed := make([]digest.Digest, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			dgst := digestOf(fmt.Sprintf("content-%d", i))
			if err := v.CheckTag(context.Background(), "repo", "latest", dgst, s.lookup("repo", "latest")); err == nil {
				s.commit("repo", "latest", dgst)
				allowed[i] = dgst
			}
		}(i)
	}
	wg.Wait()

	// Collect all digests that were allowed through.
	seen := map[digest.Digest]bool{}
	var first digest.Digest
	for _, d := range allowed {
		if d == "" {
			continue
		}
		seen[d] = true
		if first == "" {
			first = d
		}
	}
	if len(seen) == 0 {
		t.Fatal("no push was allowed; validator must allow the first push")
	}
	// Every allowed push must carry the same digest: allowing two different
	// digests for one tag is a false allow.
	if len(seen) != 1 {
		t.Fatalf("false allow: %d different digests were allowed for the same tag", len(seen))
	}
	// A follow-up push with yet another digest must be rejected.
	err := push(t, v, s, "repo", "latest", digestOf("attacker"))
	requireRejection(t, err, ReasonTagConflict)
	// And a repeat push of the winning digest is still allowed.
	if err := push(t, v, s, "repo", "latest", first); err != nil {
		t.Fatalf("repeat push of winning digest must be allowed: %v", err)
	}
}

// TestConcurrentDistinctTags hammers the validator with 100 goroutines
// pushing distinct tags to verify there are no data races on shared state
// and the hard cap holds under concurrency. Run with -race.
func TestConcurrentDistinctTags(t *testing.T) {
	const cap = 50
	v := New(cap, 0)
	s := newFakeStore()
	const n = 100

	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			repo := fmt.Sprintf("repo-%d", i%10)
			tag := fmt.Sprintf("tag-%d", i)
			dgst := digestOf(fmt.Sprintf("content-%d", i))
			if err := v.CheckTag(context.Background(), repo, tag, dgst, s.lookup(repo, tag)); err == nil {
				s.commit(repo, tag, dgst)
			}
			// Interleave invalidations and releases to race with checks.
			v.Invalidate(repo, tag)
			v.Release(repo, tag, dgst)
		}(i)
	}
	wg.Wait()
	if v.Len() > cap {
		t.Fatalf("cache exceeded hard cap under concurrency: %d > %d", v.Len(), cap)
	}
}

// Package immutable provides a push-time validation component that enforces
// tag immutability for manifest pushes: once a tag is associated with a
// manifest digest, it must never be re-associated with a different digest.
//
// The Validator is designed to be called directly by the registry service
// (see registry/handlers) before a manifest is stored. It keeps a bounded
// in-memory view of tag -> digest associations so that the common repeat-push
// path adds negligible overhead, while remaining safe under heavy
// concurrency: all decisions for the same repository tag are serialized
// through striped locks, so concurrent first pushes of the same tag cannot
// race past the check (no TOCTOU window).
//
// State is hard-bounded: the association cache is an LRU capped at a
// configured number of entries; memory usage never grows beyond that cap.
//
// All decisions are observable through Prometheus metrics
// (registry_immutability_decisions_total) and through the returned typed
// errors, which the caller is expected to log.
package immutable

import (
	"container/list"
	"context"
	"errors"
	"fmt"
	"hash/fnv"
	"sync"

	registrymetrics "github.com/distribution/distribution/v3/metrics"
	"github.com/docker/go-metrics"
	"github.com/opencontainers/go-digest"
)

// DefaultMaxEntries is the default hard cap on the number of cached
// tag -> digest associations when the configured value is not positive.
const DefaultMaxEntries = 10000

// numLocks is the number of striped locks used to serialize decisions per
// repository tag. It is fixed so lock memory is constant.
const numLocks = 256

// ErrTagUnknown is returned by a LookupFunc when the tag does not exist in
// the backing store. Any other error fails the check closed.
var ErrTagUnknown = errors.New("immutable: tag not found")

// Reason identifies why a push was rejected.
type Reason string

const (
	// ReasonTagConflict means the tag already points to a different digest.
	ReasonTagConflict Reason = "tag_conflict"
	// ReasonDigestConflict means the claimed digest does not match the
	// recomputed digest of the payload.
	ReasonDigestConflict Reason = "digest_conflict"
	// ReasonInvalidDigest means the claimed digest is malformed or uses an
	// unavailable algorithm (forged digest).
	ReasonInvalidDigest Reason = "invalid_digest"
	// ReasonManifestTooLarge means the payload exceeds the configured size
	// cap and was rejected before hashing.
	ReasonManifestTooLarge Reason = "manifest_too_large"
)

// Rejection describes a refused push. It is a typed error so callers can
// map it to an API error and log it with full context.
type Rejection struct {
	Reason Reason
	Repo   string
	Tag    string
	Detail string
}

func (r *Rejection) Error() string {
	if r.Tag != "" {
		return fmt.Sprintf("immutable: push of %s:%s rejected (%s): %s", r.Repo, r.Tag, r.Reason, r.Detail)
	}
	return fmt.Sprintf("immutable: push to %s rejected (%s): %s", r.Repo, r.Reason, r.Detail)
}

// LookupFunc returns the digest the tag currently points to in the backing
// store. It must return ErrTagUnknown when the tag does not exist.
type LookupFunc func(ctx context.Context) (digest.Digest, error)

var (
	namespace  = metrics.NewNamespace(registrymetrics.NamespacePrefix, "immutability", nil)
	decisions  = namespace.NewLabeledCounter("decisions", "Immutability validation decisions.", "decision", "reason")
	cacheSize  = namespace.NewGauge("cache_entries", "Tag association cache entries.", metrics.Total)
	evictions  = namespace.NewCounter("cache_evictions", "Tag association cache evictions.")
	registerMu sync.Once
)

type entry struct {
	key  string
	dgst digest.Digest
}

// Validator enforces tag immutability. The zero value is not usable; create
// one with New. A Validator is safe for concurrent use.
type Validator struct {
	maxEntries int
	maxPayload int64

	mu    sync.Mutex // guards lru list + items
	lru   *list.List // front = most recently used; values are entry
	items map[string]*list.Element
	locks [numLocks]sync.Mutex
}

// New returns a Validator whose association cache is hard-capped at
// maxEntries entries (values <= 0 select DefaultMaxEntries) and which
// rejects payloads larger than maxPayload bytes (<= 0 disables the cap).
func New(maxEntries int, maxPayload int64) *Validator {
	if maxEntries <= 0 {
		maxEntries = DefaultMaxEntries
	}
	registerMu.Do(func() { metrics.Register(namespace) })
	return &Validator{
		maxEntries: maxEntries,
		maxPayload: maxPayload,
		lru:        list.New(),
		items:      make(map[string]*list.Element, maxEntries),
	}
}

// VerifyPayload checks that claimed is a well-formed digest whose algorithm
// is available, that payload is within the size cap, and that the payload
// actually hashes to claimed. It never panics on forged input; any problem
// is reported as a *Rejection.
func (v *Validator) VerifyPayload(repo string, claimed digest.Digest, payload []byte) *Rejection {
	if err := claimed.Validate(); err != nil {
		return v.reject(&Rejection{
			Reason: ReasonInvalidDigest,
			Repo:   repo,
			Detail: fmt.Sprintf("claimed digest %q is not valid: %v", string(claimed), err),
		})
	}
	if v.maxPayload > 0 && int64(len(payload)) > v.maxPayload {
		return v.reject(&Rejection{
			Reason: ReasonManifestTooLarge,
			Repo:   repo,
			Detail: fmt.Sprintf("manifest of %d bytes exceeds limit of %d bytes", len(payload), v.maxPayload),
		})
	}
	// claimed.Validate above guarantees the algorithm is available, so
	// FromBytes cannot panic.
	if actual := claimed.Algorithm().FromBytes(payload); actual != claimed {
		return v.reject(&Rejection{
			Reason: ReasonDigestConflict,
			Repo:   repo,
			Detail: fmt.Sprintf("payload hashes to %s, not claimed digest %s", actual, claimed),
		})
	}
	decisions.WithValues("allowed", "digest_verified").Inc()
	return nil
}

// CheckTag decides whether a push of repo:tag pointing at dgst may proceed.
//
//   - First push (tag unknown): allowed and the association is reserved, so
//     concurrent pushes of the same tag with a different digest are rejected.
//   - Repeat push (tag already points at dgst): allowed.
//   - Tag reuse (tag points at a different digest): rejected with
//     ReasonTagConflict.
//
// If the push subsequently fails to reach storage, the caller must call
// Release to roll back the reservation. If the tag is removed, the caller
// must call Invalidate.
func (v *Validator) CheckTag(ctx context.Context, repo, tag string, dgst digest.Digest, lookup LookupFunc) error {
	if err := dgst.Validate(); err != nil {
		return v.reject(&Rejection{
			Reason: ReasonInvalidDigest,
			Repo:   repo,
			Tag:    tag,
			Detail: fmt.Sprintf("digest %q is not valid: %v", string(dgst), err),
		})
	}
	key := repo + "\x00" + tag

	lock := v.lockFor(key)
	lock.Lock()
	defer lock.Unlock()

	if cur, ok := v.get(key); ok {
		if cur == dgst {
			decisions.WithValues("allowed", "repeat_push").Inc()
			return nil
		}
		return v.reject(&Rejection{
			Reason: ReasonTagConflict,
			Repo:   repo,
			Tag:    tag,
			Detail: fmt.Sprintf("tag already points to %s, refusing overwrite with %s", cur, dgst),
		})
	}

	cur, err := lookup(ctx)
	switch {
	case err == nil:
		v.put(key, cur)
		if cur == dgst {
			decisions.WithValues("allowed", "repeat_push").Inc()
			return nil
		}
		return v.reject(&Rejection{
			Reason: ReasonTagConflict,
			Repo:   repo,
			Tag:    tag,
			Detail: fmt.Sprintf("tag already points to %s, refusing overwrite with %s", cur, dgst),
		})
	case errors.Is(err, ErrTagUnknown):
		// First push: reserve the association so concurrent pushes of the
		// same tag serialize against this decision.
		v.put(key, dgst)
		decisions.WithValues("allowed", "first_push").Inc()
		return nil
	default:
		// Storage failure: fail closed, record nothing.
		decisions.WithValues("rejected", "lookup_error").Inc()
		return fmt.Errorf("immutable: cannot verify tag %s:%s: %w", repo, tag, err)
	}
}

// Release rolls back a first-push reservation for repo:tag made by CheckTag
// when the subsequent storage write failed. It only removes the association
// if it still maps to dgst, so it never disturbs a newer decision.
func (v *Validator) Release(repo, tag string, dgst digest.Digest) {
	key := repo + "\x00" + tag
	lock := v.lockFor(key)
	lock.Lock()
	defer lock.Unlock()

	v.mu.Lock()
	defer v.mu.Unlock()
	if el, ok := v.items[key]; ok && el.Value.(entry).dgst == dgst {
		v.removeLocked(el)
	}
}

// Invalidate drops any cached association for repo:tag. Callers must invoke
// it after untagging or deleting a manifest so a later first push is
// re-validated against the backing store.
func (v *Validator) Invalidate(repo, tag string) {
	key := repo + "\x00" + tag
	lock := v.lockFor(key)
	lock.Lock()
	defer lock.Unlock()

	v.mu.Lock()
	defer v.mu.Unlock()
	if el, ok := v.items[key]; ok {
		v.removeLocked(el)
	}
}

// Len returns the current number of cached associations. It never exceeds
// the configured cap.
func (v *Validator) Len() int {
	v.mu.Lock()
	defer v.mu.Unlock()
	return len(v.items)
}

// Cap returns the hard cap on cached associations.
func (v *Validator) Cap() int {
	return v.maxEntries
}

func (v *Validator) reject(r *Rejection) *Rejection {
	decisions.WithValues("rejected", string(r.Reason)).Inc()
	return r
}

func (v *Validator) lockFor(key string) *sync.Mutex {
	h := fnv.New32a()
	_, _ = h.Write([]byte(key))
	return &v.locks[h.Sum32()%numLocks]
}

func (v *Validator) get(key string) (digest.Digest, bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	el, ok := v.items[key]
	if !ok {
		return "", false
	}
	v.lru.MoveToFront(el)
	return el.Value.(entry).dgst, true
}

func (v *Validator) put(key string, dgst digest.Digest) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if el, ok := v.items[key]; ok {
		el.Value = entry{key: key, dgst: dgst}
		v.lru.MoveToFront(el)
		return
	}
	for len(v.items) >= v.maxEntries {
		back := v.lru.Back()
		if back == nil {
			break
		}
		v.removeLocked(back)
		evictions.Inc()
	}
	el := v.lru.PushFront(entry{key: key, dgst: dgst})
	v.items[key] = el
	cacheSize.Set(float64(len(v.items)))
}

// removeLocked removes el from the LRU. Callers must hold v.mu.
func (v *Validator) removeLocked(el *list.Element) {
	delete(v.items, el.Value.(entry).key)
	v.lru.Remove(el)
	cacheSize.Set(float64(len(v.items)))
}

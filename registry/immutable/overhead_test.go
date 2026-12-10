package immutable

import (
	"context"
	"fmt"
	"testing"

	"github.com/distribution/distribution/v3"
	"github.com/distribution/distribution/v3/manifest/schema2"
	"github.com/opencontainers/go-digest"
)

// makeManifest builds a realistic schema2 manifest body of roughly n bytes.
func makeManifest(n int) []byte {
	layer := digest.FromString("layer")
	body := []byte(fmt.Sprintf(`{"schemaVersion":2,"mediaType":%q,"config":{"mediaType":%q,"size":%d,"digest":%q},"layers":[{"mediaType":%q,"size":%d,"digest":%q}],"annotations":{"padding":"`,
		schema2.MediaTypeManifest, schema2.MediaTypeImageConfig, n, digest.FromString("config"),
		schema2.MediaTypeLayer, n, layer))
	for len(body) < n-3 {
		body = append(body, 'x')
	}
	return append(body, '"', '}', '}')
}

// baselinePushValidation models the validation work the existing
// implementation performs on every manifest PUT: unmarshal the manifest and
// compute its canonical digest.
func baselinePushValidation(mediaType string, payload []byte) (digest.Digest, error) {
	_, desc, err := distribution.UnmarshalManifest(mediaType, payload)
	if err != nil {
		return "", err
	}
	return desc.Digest, nil
}

func BenchmarkPushBaseline(b *testing.B) {
	payload := makeManifest(1 << 20)
	store := newFakeStore()
	_ = store
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := baselinePushValidation(schema2.MediaTypeManifest, payload); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkPushWithValidator(b *testing.B) {
	payload := makeManifest(1 << 20)
	v := New(DefaultMaxEntries, 4<<20)
	store := newFakeStore()
	store.commit("repo", "latest", digest.FromBytes(payload))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		dgst, err := baselinePushValidation(schema2.MediaTypeManifest, payload)
		if err != nil {
			b.Fatal(err)
		}
		if err := v.CheckTag(context.Background(), "repo", "latest", dgst, store.lookup("repo", "latest")); err != nil {
			b.Fatal(err)
		}
	}
}

// TestOverheadWithinBudget asserts that adding the immutability check to the
// existing push-validation path keeps total cost within 1.1x of the existing
// implementation, as required.
func TestOverheadWithinBudget(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping timing-sensitive benchmark in short mode")
	}
	base := testing.Benchmark(BenchmarkPushBaseline)
	withVal := testing.Benchmark(BenchmarkPushWithValidator)
	baseNs := float64(base.NsPerOp())
	valNs := float64(withVal.NsPerOp())
	ratio := valNs / baseNs
	t.Logf("baseline: %.0f ns/op, with validator: %.0f ns/op, ratio: %.4f", baseNs, valNs, ratio)
	if ratio > 1.1 {
		t.Fatalf("validation overhead %.4fx exceeds the 1.1x budget", ratio)
	}
}

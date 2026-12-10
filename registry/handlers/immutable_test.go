package handlers

import (
	"bytes"
	"io"
	"net/http"
	"testing"

	"github.com/distribution/distribution/v3/configuration"
	"github.com/distribution/distribution/v3/manifest/schema2"
	"github.com/distribution/distribution/v3/testutil"
	"github.com/distribution/reference"
	"github.com/opencontainers/go-digest"
	"github.com/opencontainers/image-spec/specs-go"
	v1 "github.com/opencontainers/image-spec/specs-go/v1"
)

func newTestEnvImmutable(t *testing.T, deleteEnabled bool) *testEnv {
	config := configuration.Configuration{
		Storage: configuration.Storage{
			"inmemory": configuration.Parameters{},
			"delete":   configuration.Parameters{"enabled": deleteEnabled},
			"maintenance": configuration.Parameters{"uploadpurging": map[any]any{
				"enabled": false,
			}},
		},
		Validation: configuration.Validation{
			ImmutableTags: configuration.ImmutableTags{
				Enabled:    true,
				MaxEntries: 128,
			},
		},
	}
	config.HTTP.Headers = headerConfig
	return newTestEnvWithConfig(t, &config)
}

// pushRandomManifest builds a manifest with a fresh random layer and PUTs it
// to the tag URL, returning the raw response and the manifest digest.
func pushRandomManifest(t *testing.T, env *testEnv, imageName, tag string) (*http.Response, digest.Digest) {
	t.Helper()

	imageNameRef, err := reference.WithName(imageName)
	if err != nil {
		t.Fatalf("unable to parse reference: %v", err)
	}
	tagRef, _ := reference.WithTag(imageNameRef, tag)
	manifestURL, err := env.builder.BuildManifestURL(tagRef)
	if err != nil {
		t.Fatalf("unexpected error getting manifest url: %v", err)
	}

	sampleConfig := []byte(`{"architecture":"amd64","rootfs":{"type":"layers","diff_ids":[]}}`)
	sampleConfigDigest := digest.FromBytes(sampleConfig)
	uploadURLBase, _ := startPushLayer(t, env, imageNameRef)
	pushLayer(t, env.builder, imageNameRef, sampleConfigDigest, uploadURLBase, bytes.NewReader(sampleConfig))

	rs, layerDigest, err := testutil.CreateRandomTarFile()
	if err != nil {
		t.Fatalf("error creating random layer: %v", err)
	}
	uploadURLBase, _ = startPushLayer(t, env, imageNameRef)
	pushLayer(t, env.builder, imageNameRef, layerDigest, uploadURLBase, rs)

	manifest := &schema2.Manifest{
		Versioned: specs.Versioned{SchemaVersion: 2},
		MediaType: schema2.MediaTypeManifest,
		Config: v1.Descriptor{
			Digest:    sampleConfigDigest,
			Size:      int64(len(sampleConfig)),
			MediaType: schema2.MediaTypeImageConfig,
		},
		Layers: []v1.Descriptor{
			{
				Digest:    layerDigest,
				Size:      6323,
				MediaType: schema2.MediaTypeLayer,
			},
		},
	}
	deserializedManifest, err := schema2.FromStruct(*manifest)
	if err != nil {
		t.Fatalf("could not create DeserializedManifest: %v", err)
	}
	_, canonical, err := deserializedManifest.Payload()
	if err != nil {
		t.Fatalf("could not get manifest payload: %v", err)
	}

	resp := putManifest(t, "putting manifest", manifestURL, schema2.MediaTypeManifest, manifest)
	return resp, digest.FromBytes(canonical)
}

// TestManifestAPI_ImmutableTags exercises the immutability validator through
// the registry HTTP API: first push, repeat push, tag reuse, and repush
// after deletion.
func TestManifestAPI_ImmutableTags(t *testing.T) {
	env := newTestEnvImmutable(t, true)
	defer env.Shutdown()

	imageName := "foo/immutable"
	tag := "latest"

	// First push of the tag is allowed.
	resp, dgst1 := pushRandomManifest(t, env, imageName, tag)
	resp.Body.Close()
	checkResponse(t, "first push", resp, http.StatusCreated)

	imageNameRef, err := reference.WithName(imageName)
	checkErr(t, err, "building image name")
	tagRef, _ := reference.WithTag(imageNameRef, tag)
	tagURL, err := env.builder.BuildManifestURL(tagRef)
	checkErr(t, err, "building tag url")

	// Repeat push of the exact same content is allowed (idempotent).
	req, err := http.NewRequest(http.MethodGet, tagURL, nil)
	checkErr(t, err, "building get request")
	req.Header.Set("Accept", schema2.MediaTypeManifest)
	getResp, err := http.DefaultClient.Do(req)
	checkErr(t, err, "getting manifest")
	body, err := io.ReadAll(getResp.Body)
	getResp.Body.Close()
	checkErr(t, err, "reading manifest body")

	putReq, err := http.NewRequest(http.MethodPut, tagURL, bytes.NewReader(body))
	checkErr(t, err, "building repeat put request")
	putReq.Header.Set("Content-Type", schema2.MediaTypeManifest)
	repeatResp, err := http.DefaultClient.Do(putReq)
	checkErr(t, err, "repeating push")
	repeatResp.Body.Close()
	checkResponse(t, "repeat push of same content", repeatResp, http.StatusCreated)

	// Tag reuse: pushing different content under the same tag is denied.
	resp, _ = pushRandomManifest(t, env, imageName, tag)
	resp.Body.Close()
	checkResponse(t, "tag overwrite with different content", resp, http.StatusForbidden)

	// The tag still serves the original signed manifest.
	req, err = http.NewRequest(http.MethodGet, tagURL, nil)
	checkErr(t, err, "building get request")
	req.Header.Set("Accept", schema2.MediaTypeManifest)
	getResp, err = http.DefaultClient.Do(req)
	checkErr(t, err, "getting manifest after rejected overwrite")
	getResp.Body.Close()
	if got := getResp.Header.Get("Docker-Content-Digest"); got != dgst1.String() {
		t.Fatalf("tag moved despite rejection: got %s, want %s", got, dgst1)
	}

	// Deleting the tag invalidates the validator state; a fresh push of
	// different content under the same tag is allowed again.
	delResp, err := httpDelete(tagURL)
	checkErr(t, err, "deleting tag")
	delResp.Body.Close()
	checkResponse(t, "deleting tag", delResp, http.StatusAccepted)

	resp, _ = pushRandomManifest(t, env, imageName, tag)
	resp.Body.Close()
	checkResponse(t, "push after tag deletion", resp, http.StatusCreated)
}

// TestManifestAPI_ImmutableTagsDisabled verifies the default configuration
// keeps the legacy mutable-tag behavior.
func TestManifestAPI_ImmutableTagsDisabled(t *testing.T) {
	env := newTestEnv(t, false)
	defer env.Shutdown()

	resp, _ := pushRandomManifest(t, env, "foo/mutable", "latest")
	resp.Body.Close()
	checkResponse(t, "first push", resp, http.StatusCreated)

	resp, _ = pushRandomManifest(t, env, "foo/mutable", "latest")
	resp.Body.Close()
	checkResponse(t, "overwrite allowed when disabled", resp, http.StatusCreated)
}

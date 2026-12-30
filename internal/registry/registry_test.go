package registry

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/captainmo1/hull/internal/image"
)

// fakeRegistry is an HTTPS server that speaks enough of the OCI
// distribution API, including the anonymous token dance.
type fakeRegistry struct {
	srv       *httptest.Server
	mu        sync.Mutex
	blobs     map[string][]byte
	manifests map[string]served // by tag or digest
	tokens    int               // token requests
	blobGets  map[string]int    // GETs per blob digest
}

type served struct {
	body      []byte
	mediaType string
}

func newFakeRegistry(t *testing.T) *fakeRegistry {
	f := &fakeRegistry{blobs: map[string][]byte{}, manifests: map[string]served{}, blobGets: map[string]int{}}
	mux := http.NewServeMux()
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.tokens++
		f.mu.Unlock()
		if r.URL.Query().Get("service") != "fake" || !strings.HasPrefix(r.URL.Query().Get("scope"), "repository:") {
			http.Error(w, "bad token request", http.StatusBadRequest)
			return
		}
		fmt.Fprint(w, `{"token":"secret-token"}`)
	})
	mux.HandleFunc("/v2/", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer secret-token" {
			w.Header().Set("WWW-Authenticate",
				fmt.Sprintf(`Bearer realm="https://%s/token",service="fake",scope="repository:test/app:pull"`, r.Host))
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		path := r.URL.Path
		if i := strings.LastIndex(path, "/manifests/"); i >= 0 {
			m, ok := f.manifests[path[i+len("/manifests/"):]]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				fmt.Fprint(w, `{"errors":[{"code":"MANIFEST_UNKNOWN","message":"manifest unknown"}]}`)
				return
			}
			w.Header().Set("Content-Type", m.mediaType)
			w.Write(m.body)
			return
		}
		if i := strings.LastIndex(path, "/blobs/"); i >= 0 {
			d := path[i+len("/blobs/"):]
			b, ok := f.blobs[d]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				fmt.Fprint(w, `{"errors":[{"code":"BLOB_UNKNOWN","message":"blob unknown"}]}`)
				return
			}
			f.blobGets[d]++
			w.Write(b)
			return
		}
		http.NotFound(w, r)
	})
	f.srv = httptest.NewTLSServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeRegistry) host() string { return f.srv.Listener.Addr().String() }

func (f *fakeRegistry) addBlob(b []byte) string {
	d := sha256Digest(b)
	f.blobs[d] = b
	return d
}

func (f *fakeRegistry) addManifest(tag, mediaType string, v any) string {
	body, _ := json.Marshal(v)
	d := sha256Digest(body)
	f.manifests[d] = served{body, mediaType}
	if tag != "" {
		f.manifests[tag] = served{body, mediaType}
	}
	return d
}

// layer returns a gzipped tar holding the given files, and its diff ID.
func layer(t *testing.T, files map[string]string) (blob []byte, diffID string) {
	t.Helper()
	var raw bytes.Buffer
	tw := tar.NewWriter(&raw)
	for name, body := range files {
		tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg})
		tw.Write([]byte(body))
	}
	tw.Close()
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	zw.Write(raw.Bytes())
	zw.Close()
	return gz.Bytes(), sha256Digest(raw.Bytes())
}

type imageOpts struct {
	layerType   string // default gzip
	diffIDs     []string
	tamperLayer bool // serve different bytes under the layer's digest
}

// publish adds a two-layer image for one architecture and returns its
// manifest descriptor.
func (f *fakeRegistry) publish(t *testing.T, arch string, o imageOpts) descriptor {
	t.Helper()
	l1, id1 := layer(t, map[string]string{"etc/os-release": "NAME=fake-" + arch + "\n"})
	l2, id2 := layer(t, map[string]string{"app/run.sh": "echo hi\n"})
	d1, d2 := f.addBlob(l1), f.addBlob(l2)
	if o.tamperLayer {
		evil, _ := layer(t, map[string]string{"etc/os-release": "NAME=evil\n"})
		f.blobs[d2] = evil
	}
	diffIDs := []string{id1, id2}
	if o.diffIDs != nil {
		diffIDs = o.diffIDs
	}
	cfg, _ := json.Marshal(map[string]any{
		"os": "linux", "architecture": arch,
		"config": map[string]any{
			"Env":        []string{"PATH=/app:/usr/bin:/bin", "APP_MODE=test"},
			"Cmd":        []string{"/app/run.sh"},
			"WorkingDir": "/app",
		},
		"rootfs": map[string]any{"type": "layers", "diff_ids": diffIDs},
	})
	cfgDigest := f.addBlob(cfg)
	lt := "application/vnd.oci.image.layer.v1.tar+gzip"
	if o.layerType != "" {
		lt = o.layerType
	}
	md := f.addManifest("", mtOCIManifest, map[string]any{
		"schemaVersion": 2, "mediaType": mtOCIManifest,
		"config": map[string]any{"mediaType": "application/vnd.oci.image.config.v1+json", "digest": cfgDigest, "size": len(cfg)},
		"layers": []map[string]any{
			{"mediaType": lt, "digest": d1, "size": len(l1)},
			{"mediaType": lt, "digest": d2, "size": len(l2)},
		},
	})
	return descriptor{MediaType: mtOCIManifest, Digest: md}
}

// publishIndex publishes an index with an image per architecture, plus
// an attestation entry, the way Docker Hub serves official images.
func (f *fakeRegistry) publishIndex(t *testing.T, tag string, archs []string, o imageOpts) {
	t.Helper()
	var ms []map[string]any
	for _, arch := range archs {
		d := f.publish(t, arch, o)
		ms = append(ms, map[string]any{"mediaType": d.MediaType, "digest": d.Digest, "size": 1,
			"platform": map[string]string{"os": "linux", "architecture": arch}})
	}
	ms = append(ms, map[string]any{"mediaType": mtOCIManifest, "digest": "sha256:" + strings.Repeat("a", 64), "size": 1,
		"platform": map[string]string{"os": "unknown", "architecture": "unknown"}})
	f.addManifest(tag, mtOCIIndex, map[string]any{"schemaVersion": 2, "mediaType": mtOCIIndex, "manifests": ms})
}

func newPuller(t *testing.T, f *fakeRegistry) *Puller {
	return &Puller{
		Client: &Client{HTTP: f.srv.Client()},
		Store:  &image.Store{Root: t.TempDir()},
		Arch:   "amd64",
	}
}

func TestPull(t *testing.T) {
	f := newFakeRegistry(t)
	f.publishIndex(t, "v1", []string{"arm64", "amd64"}, imageOpts{})
	p := newPuller(t, f)
	var log strings.Builder
	p.Out = &log

	img, err := p.Pull(context.Background(), f.host()+"/test/app:v1")
	if err != nil {
		t.Fatalf("pull: %v\n%s", err, log.String())
	}
	t.Logf("progress:\n%s", log.String())
	if img.Name != f.host()+"/test/app" || img.Tag != "v1" || len(img.Layers) != 2 {
		t.Errorf("image = %+v", img)
	}
	want := &image.Config{Env: []string{"PATH=/app:/usr/bin:/bin", "APP_MODE=test"}, Cmd: []string{"/app/run.sh"}, WorkingDir: "/app"}
	if !reflect.DeepEqual(img.Config, want) {
		t.Errorf("config = %+v, want %+v", img.Config, want)
	}

	// It picked the amd64 image, not the first one in the index.
	stored, err := p.Store.Lookup(img.Ref())
	if err != nil {
		t.Fatal(err)
	}
	dirs := p.Store.LayerDirs(stored)
	if b, _ := os.ReadFile(filepath.Join(dirs[0], "etc/os-release")); string(b) != "NAME=fake-amd64\n" {
		t.Errorf("bottom layer has %q", b)
	}
	if f.tokens != 1 {
		t.Errorf("fetched %d tokens, want 1 (the token is reused)", f.tokens)
	}

	// Pulling again downloads the config, but not the layers.
	before := len(f.blobGets)
	gets := map[string]int{}
	for d, n := range f.blobGets {
		gets[d] = n
	}
	if _, err := p.Pull(context.Background(), f.host()+"/test/app:v1"); err != nil {
		t.Fatal(err)
	}
	for _, d := range img.Layers {
		if f.blobGets[d] != gets[d] {
			t.Errorf("layer %s downloaded again", short(d))
		}
	}
	if len(f.blobGets) != before || !strings.Contains(log.String(), "already exists") {
		t.Errorf("second pull should only refetch the config; log:\n%s", log.String())
	}
}

func TestPullByDigest(t *testing.T) {
	f := newFakeRegistry(t)
	d := f.publish(t, "amd64", imageOpts{})
	p := newPuller(t, f)
	img, err := p.Pull(context.Background(), f.host()+"/test/app@"+d.Digest)
	if err != nil {
		t.Fatal(err)
	}
	if img.Digest != d.Digest {
		t.Errorf("digest = %s, want %s", img.Digest, d.Digest)
	}

	// A registry that answers a digest request with other content is caught.
	other := f.publish(t, "arm64", imageOpts{})
	fake := "sha256:" + strings.Repeat("b", 64)
	f.manifests[fake] = f.manifests[other.Digest]
	if _, err := p.Pull(context.Background(), f.host()+"/test/app@"+fake); err == nil || !strings.Contains(err.Error(), "manifest digest mismatch") {
		t.Errorf("err = %v", err)
	}
}

func TestPullRejects(t *testing.T) {
	wrongDiffID := []string{"sha256:" + strings.Repeat("c", 64), "sha256:" + strings.Repeat("d", 64)}
	tests := []struct {
		name    string
		archs   []string
		opts    imageOpts
		ref     string
		wantErr string
	}{
		{"tampered layer", []string{"amd64"}, imageOpts{tamperLayer: true}, "v1", "layer digest mismatch"},
		{"diff ID mismatch", []string{"amd64"}, imageOpts{diffIDs: wrongDiffID}, "v1", "diff ID"},
		{"no image for our platform", []string{"arm64", "s390x"}, imageOpts{}, "v1", "no linux/amd64 image (it has: linux/arm64, linux/s390x)"},
		{"zstd layers", []string{"amd64"}, imageOpts{layerType: "application/vnd.oci.image.layer.v1.tar+zstd"}, "v1", "unsupported media type"},
		{"unknown tag", []string{"amd64"}, imageOpts{}, "v2", "MANIFEST_UNKNOWN"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFakeRegistry(t)
			f.publishIndex(t, "v1", tt.archs, tt.opts)
			p := newPuller(t, f)
			_, err := p.Pull(context.Background(), f.host()+"/test/app:"+tt.ref)
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("err = %v, want it to mention %q", err, tt.wantErr)
			}
			t.Logf("refused: %v", err)
			if imgs, _ := p.Store.List(); len(imgs) != 0 {
				t.Errorf("an image was saved: %v", imgs)
			}
		})
	}
}

func TestParseReference(t *testing.T) {
	d := "sha256:" + strings.Repeat("e", 64)
	tests := map[string]Reference{
		"alpine":                                {Registry: "registry-1.docker.io", Repository: "library/alpine", Tag: "latest", Local: "alpine"},
		"busybox:1.37":                          {Registry: "registry-1.docker.io", Repository: "library/busybox", Tag: "1.37", Local: "busybox"},
		"docker.io/library/alpine:3.25":         {Registry: "registry-1.docker.io", Repository: "library/alpine", Tag: "3.25", Local: "alpine"},
		"grafana/loki:3.0":                      {Registry: "registry-1.docker.io", Repository: "grafana/loki", Tag: "3.0", Local: "grafana/loki"},
		"ghcr.io/owner/app:v2":                  {Registry: "ghcr.io", Repository: "owner/app", Tag: "v2", Local: "ghcr.io/owner/app"},
		"public.ecr.aws/docker/library/busybox": {Registry: "public.ecr.aws", Repository: "docker/library/busybox", Tag: "latest", Local: "public.ecr.aws/docker/library/busybox"},
		"localhost:5000/x":                      {Registry: "localhost:5000", Repository: "x", Tag: "latest", Local: "localhost:5000/x"},
		"alpine@" + d:                           {Registry: "registry-1.docker.io", Repository: "library/alpine", Tag: "latest", Digest: d, Local: "alpine"},
	}
	for in, want := range tests {
		got, err := ParseReference(in)
		if err != nil || got != want {
			t.Errorf("ParseReference(%q) = %+v, %v\n want %+v", in, got, err, want)
		}
	}
	if got, _ := ParseReference("alpine"); got.String() != "docker.io/library/alpine:latest" {
		t.Errorf("String() = %q", got.String())
	}
	for _, in := range []string{"", "Alpine", "alpine@sha256:short", "alpine@md5:abc", "ghcr.io/../etc", "a//b"} {
		if _, err := ParseReference(in); err == nil {
			t.Errorf("ParseReference(%q) succeeded", in)
		}
	}
}

func TestParseChallenge(t *testing.T) {
	scheme, p := parseChallenge(`Bearer realm="https://auth.docker.io/token",service="registry.docker.io",scope="repository:library/alpine:pull,push"`)
	want := map[string]string{"realm": "https://auth.docker.io/token", "service": "registry.docker.io", "scope": "repository:library/alpine:pull,push"}
	if scheme != "Bearer" || !reflect.DeepEqual(p, want) {
		t.Errorf("got %q %v", scheme, p)
	}
	if _, err := (&Client{HTTP: http.DefaultClient}).fetchToken(context.Background(), `Bearer realm="http://insecure/token"`); err == nil {
		t.Error("a plain-http token realm was accepted")
	}
	if _, err := (&Client{HTTP: http.DefaultClient}).fetchToken(context.Background(), `Basic realm="x"`); err == nil {
		t.Error("Basic auth was accepted for anonymous pulls")
	}
}

package registry

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"runtime"
	"strings"
	"time"

	"github.com/captainmo1/hull/internal/image"
)

// Media types. Docker's v2 formats and the OCI formats are nearly the same
// JSON under different names; registries serve both.
const (
	mtOCIIndex       = "application/vnd.oci.image.index.v1+json"
	mtDockerList     = "application/vnd.docker.distribution.manifest.list.v2+json"
	mtOCIManifest    = "application/vnd.oci.image.manifest.v1+json"
	mtDockerManifest = "application/vnd.docker.distribution.manifest.v2+json"
)

// acceptManifests is sent with every manifest request. Without it, some
// registries fall back to ancient formats.
var acceptManifests = []string{mtOCIIndex, mtDockerList, mtOCIManifest, mtDockerManifest}

// Layer media types hull can unpack. zstd layers need a decompressor the
// standard library doesn't have.
var layerTypes = map[string]bool{
	"application/vnd.oci.image.layer.v1.tar+gzip":       true,
	"application/vnd.oci.image.layer.v1.tar":            true,
	"application/vnd.docker.image.rootfs.diff.tar.gzip": true,
}

// descriptor points at a blob or manifest by digest.
type descriptor struct {
	MediaType string `json:"mediaType"`
	Digest    string `json:"digest"`
	Size      int64  `json:"size"`
	Platform  *struct {
		OS           string `json:"os"`
		Architecture string `json:"architecture"`
		Variant      string `json:"variant"`
	} `json:"platform,omitempty"`
}

// manifest covers both an image manifest (Config, Layers) and an index
// or manifest list (Manifests): the mediaType says which it is.
type manifest struct {
	SchemaVersion int          `json:"schemaVersion"`
	MediaType     string       `json:"mediaType"`
	Config        descriptor   `json:"config"`
	Layers        []descriptor `json:"layers"`
	Manifests     []descriptor `json:"manifests"`
}

// configFile is the part of the OCI image config hull reads.
type configFile struct {
	OS           string `json:"os"`
	Architecture string `json:"architecture"`
	Config       struct {
		Env        []string `json:"Env"`
		Entrypoint []string `json:"Entrypoint"`
		Cmd        []string `json:"Cmd"`
		WorkingDir string   `json:"WorkingDir"`
		User       string   `json:"User"`
	} `json:"config"`
	RootFS struct {
		DiffIDs []string `json:"diff_ids"`
	} `json:"rootfs"`
}

// Puller pulls images into a store.
type Puller struct {
	Client *Client
	Store  *image.Store
	OS     string    // default "linux"
	Arch   string    // default runtime.GOARCH
	Out    io.Writer // progress messages
}

func (p *Puller) logf(format string, args ...any) {
	if p.Out != nil {
		fmt.Fprintf(p.Out, format+"\n", args...)
	}
}

// Pull fetches an image and stores it under ref.Local:ref.Tag.
//
// Trust flows down a chain of digests: the tag gives a manifest (or an
// index that points to one by digest), the manifest names the config
// and every layer by digest, and the config names each layer's
// uncompressed content by diff ID. hull checks every link. The only
// thing taken on trust is which manifest the tag points to right now;
// pull by digest (name@sha256:...) to pin that too.
func (p *Puller) Pull(ctx context.Context, s string) (*image.Image, error) {
	ref, err := ParseReference(s)
	if err != nil {
		return nil, err
	}
	osName, arch := p.OS, p.Arch
	if osName == "" {
		osName = "linux"
	}
	if arch == "" {
		arch = runtime.GOARCH
	}
	p.logf("pulling %s", ref)

	want := ref.Tag
	if ref.Digest != "" {
		want = ref.Digest
	}
	m, digest, err := p.fetchManifest(ctx, ref, want, ref.Digest)
	if err != nil {
		return nil, err
	}

	// An index (manifest list) is one manifest per platform. Pick ours.
	if m.MediaType == mtOCIIndex || m.MediaType == mtDockerList {
		var pick *descriptor
		var seen []string
		for i, d := range m.Manifests {
			if d.Platform == nil || d.Platform.OS == "unknown" {
				continue // attestations and signatures, not runnable images
			}
			seen = append(seen, d.Platform.OS+"/"+d.Platform.Architecture)
			if d.Platform.OS == osName && d.Platform.Architecture == arch && pick == nil {
				pick = &m.Manifests[i]
			}
		}
		if pick == nil {
			return nil, fmt.Errorf("%s has no %s/%s image (it has: %s)", ref, osName, arch, strings.Join(seen, ", "))
		}
		p.logf("  index: picked %s/%s %s", osName, arch, short(pick.Digest))
		if m, digest, err = p.fetchManifest(ctx, ref, pick.Digest, pick.Digest); err != nil {
			return nil, err
		}
	}
	if m.MediaType != mtOCIManifest && m.MediaType != mtDockerManifest {
		return nil, fmt.Errorf("%s: unsupported manifest type %q", ref, m.MediaType)
	}

	// The config: defaults for `hull run`, and the diff IDs of the layers.
	cfgBytes, err := p.fetchBlob(ctx, ref, m.Config.Digest)
	if err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	var cfg configFile
	if err := json.Unmarshal(cfgBytes, &cfg); err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	if len(cfg.RootFS.DiffIDs) != len(m.Layers) {
		return nil, fmt.Errorf("%s: manifest lists %d layers but the config has %d diff IDs", ref, len(m.Layers), len(cfg.RootFS.DiffIDs))
	}

	layers := make([]string, len(m.Layers))
	for i, l := range m.Layers {
		if !layerTypes[l.MediaType] {
			return nil, fmt.Errorf("layer %s: unsupported media type %q", short(l.Digest), l.MediaType)
		}
		if !digestRe.MatchString(l.Digest) {
			return nil, fmt.Errorf("layer digest %q is not a sha256 digest", l.Digest)
		}
		layers[i] = l.Digest
		if p.Store.HasLayer(l.Digest) {
			p.logf("  %s already exists", short(l.Digest))
			continue
		}
		start := time.Now()
		resp, err := p.Client.get(ctx, ref, "/blobs/"+l.Digest)
		if err != nil {
			return nil, err
		}
		// The layer streams straight from the network into the unpacker:
		// it's never stored compressed, and it's hashed on the way through.
		_, err = p.Store.ImportLayerVerified(resp.Body, l.Digest, cfg.RootFS.DiffIDs[i])
		resp.Body.Close()
		if err != nil {
			return nil, err
		}
		p.logf("  %s %.1f MB in %s", short(l.Digest), float64(l.Size)/1e6, time.Since(start).Round(time.Millisecond))
	}

	img := image.Image{
		Name:    ref.Local,
		Tag:     ref.Tag,
		Layers:  layers,
		Created: time.Now().UTC(),
		Source:  "pull " + ref.String(),
		Digest:  digest,
		Config: &image.Config{
			Env:        cfg.Config.Env,
			Entrypoint: cfg.Config.Entrypoint,
			Cmd:        cfg.Config.Cmd,
			WorkingDir: cfg.Config.WorkingDir,
			User:       cfg.Config.User,
		},
	}
	if err := p.Store.Save(img); err != nil {
		return nil, err
	}
	p.logf("pulled %s (manifest %s)", img.Ref(), digest)
	return &img, nil
}

// fetchManifest gets a manifest by tag or digest. If wantDigest is set,
// the bytes must hash to it: that's what makes "pinned by digest" mean
// something. It returns the manifest's own digest either way.
func (p *Puller) fetchManifest(ctx context.Context, ref Reference, reference, wantDigest string) (*manifest, string, error) {
	resp, err := p.Client.get(ctx, ref, "/manifests/"+reference, acceptManifests...)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()
	body, err := readLimited(resp.Body)
	if err != nil {
		return nil, "", err
	}
	digest := sha256Digest(body)
	if wantDigest != "" && digest != wantDigest {
		return nil, "", fmt.Errorf("manifest digest mismatch: asked for %s, got %s", wantDigest, digest)
	}
	var m manifest
	if err := json.Unmarshal(body, &m); err != nil {
		return nil, "", fmt.Errorf("manifest: %w", err)
	}
	if m.MediaType == "" {
		// Older OCI manifests may leave the type to the Content-Type header.
		m.MediaType, _, _ = mime.ParseMediaType(resp.Header.Get("Content-Type"))
	}
	if m.SchemaVersion != 2 {
		return nil, "", fmt.Errorf("manifest schema version %d is not supported (only 2)", m.SchemaVersion)
	}
	return &m, digest, nil
}

// fetchBlob gets a small blob (the config) and checks its digest.
func (p *Puller) fetchBlob(ctx context.Context, ref Reference, digest string) ([]byte, error) {
	if !digestRe.MatchString(digest) {
		return nil, fmt.Errorf("blob digest %q is not a sha256 digest", digest)
	}
	resp, err := p.Client.get(ctx, ref, "/blobs/"+digest)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := readLimited(resp.Body)
	if err != nil {
		return nil, err
	}
	if got := sha256Digest(body); got != digest {
		return nil, fmt.Errorf("blob digest mismatch: expected %s, got %s", digest, got)
	}
	return body, nil
}

func readLimited(r io.Reader) ([]byte, error) {
	var buf bytes.Buffer
	n, err := io.Copy(&buf, io.LimitReader(r, maxManifest+1))
	if err != nil {
		return nil, err
	}
	if n > maxManifest {
		return nil, fmt.Errorf("response is larger than %d bytes", maxManifest)
	}
	return buf.Bytes(), nil
}

func sha256Digest(b []byte) string {
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// short abbreviates a digest for progress output, like Docker does.
func short(digest string) string {
	d := strings.TrimPrefix(digest, "sha256:")
	if len(d) > 12 {
		d = d[:12]
	}
	return d
}

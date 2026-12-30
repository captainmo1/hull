// Package image stores container images on disk as unpacked layers, the
// way Docker's overlay2 driver does, and stacks them with overlayfs at
// run time. Start with docs/WALKTHROUGH.md, chapter 5.
//
//	/var/lib/hull/
//	├── layers/sha256/<digest>/   one unpacked layer, never modified
//	├── images/<name>/<tag>.json  which layers make up an image, bottom first
//	└── containers/<name>/        upper/, work/, merged/ for one running container
package image

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// DefaultRoot is where hull keeps images and container layers.
const DefaultRoot = "/var/lib/hull"

// Store is an image store rooted at a directory.
type Store struct {
	Root string
}

// Image is one stored image.
type Image struct {
	Name    string    `json:"name"`
	Tag     string    `json:"tag"`
	Layers  []string  `json:"layers"` // digests, bottom layer first
	Created time.Time `json:"created"`
	Source  string    `json:"source,omitempty"` // where it came from, for humans
	// Digest is the manifest digest of a pulled image: the one name that
	// pins exactly this content, unlike a tag, which can move.
	Digest string `json:"digest,omitempty"`
	// Config holds the defaults from the image's config, if it has one.
	Config *Config `json:"config,omitempty"`
}

// Config is the part of an OCI image config that `hull run` uses.
type Config struct {
	Env        []string `json:"env,omitempty"`
	Entrypoint []string `json:"entrypoint,omitempty"`
	Cmd        []string `json:"cmd,omitempty"`
	WorkingDir string   `json:"working_dir,omitempty"`
	User       string   `json:"user,omitempty"`
}

// Ref returns "name:tag".
func (i Image) Ref() string { return i.Name + ":" + i.Tag }

// Image names follow Docker's rules, simplified: an optional registry
// host (with an optional port), then lowercase components separated by
// "/"; tags of up to 128 word characters, dots and dashes. Every part
// must start with a letter or digit, so no part can be "." or "..":
// names are also used as paths in the store.
var (
	nameRe = regexp.MustCompile(`^(?:[a-z0-9][a-z0-9.-]*(?::[0-9]+)?/)?[a-z0-9]+(?:[._-][a-z0-9]+)*(?:/[a-z0-9]+(?:[._-][a-z0-9]+)*)*$`)
	tagRe  = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$`)
)

// ParseRef splits "name[:tag]" and defaults the tag to "latest".
func ParseRef(ref string) (name, tag string, err error) {
	name, tag = ref, "latest"
	if i := strings.LastIndex(ref, ":"); i >= 0 && !strings.Contains(ref[i:], "/") {
		name, tag = ref[:i], ref[i+1:]
	}
	if !nameRe.MatchString(name) {
		return "", "", fmt.Errorf("invalid image name %q", name)
	}
	if !tagRe.MatchString(tag) {
		return "", "", fmt.Errorf("invalid tag %q", tag)
	}
	return name, tag, nil
}

// ValidRef returns an error unless ref parses as an image reference.
func ValidRef(ref string) error {
	_, _, err := ParseRef(ref)
	return err
}

func (s *Store) layersDir() string { return filepath.Join(s.Root, "layers", "sha256") }

// LayerDir is where the layer with this digest is unpacked.
func (s *Store) LayerDir(digest string) string {
	return filepath.Join(s.layersDir(), strings.TrimPrefix(digest, "sha256:"))
}

// ContainerDir holds a running container's overlay directories.
func (s *Store) ContainerDir(name string) string {
	return filepath.Join(s.Root, "containers", name)
}

func (s *Store) imageFile(name, tag string) string {
	return filepath.Join(s.Root, "images", filepath.FromSlash(name), tag+".json")
}

// HasLayer reports whether the layer with this digest is stored.
func (s *Store) HasLayer(digest string) bool {
	_, err := os.Stat(s.LayerDir(digest))
	return err == nil
}

// ImportLayer unpacks a layer and returns its digest: the SHA-256 of the
// bytes exactly as read, which is how registries name layers too. A
// layer that's already stored is not unpacked twice, and two images that
// share a layer share its directory.
func (s *Store) ImportLayer(r io.Reader) (string, error) {
	return s.ImportLayerVerified(r, "", "")
}

// ImportLayerVerified is ImportLayer with checks: if wantDigest or
// wantDiffID is set, the blob's digest or the uncompressed tar's diff ID
// must match, or the layer is thrown away before it gets a name.
func (s *Store) ImportLayerVerified(r io.Reader, wantDigest, wantDiffID string) (string, error) {
	if err := os.MkdirAll(s.layersDir(), 0o700); err != nil {
		return "", err
	}
	// Unpack into a temporary directory and rename it into place at the
	// end, so a half-unpacked layer never has a real digest name.
	tmp, err := os.MkdirTemp(s.layersDir(), "tmp-")
	if err != nil {
		return "", err
	}
	h := sha256.New()
	tee := io.TeeReader(r, h)
	diffID, err := Unpack(tee, tmp)
	if err != nil {
		os.RemoveAll(tmp)
		return "", err
	}
	// Hash whatever the unpacker didn't need (tar padding, gzip trailer),
	// so the digest covers every byte.
	if _, err := io.Copy(io.Discard, tee); err != nil {
		os.RemoveAll(tmp)
		return "", err
	}
	digest := "sha256:" + hex.EncodeToString(h.Sum(nil))
	if wantDigest != "" && digest != wantDigest {
		os.RemoveAll(tmp)
		return "", fmt.Errorf("layer digest mismatch: expected %s, got %s", wantDigest, digest)
	}
	if wantDiffID != "" && diffID != wantDiffID {
		os.RemoveAll(tmp)
		return "", fmt.Errorf("layer %s: uncompressed content doesn't match the image config: expected diff ID %s, got %s",
			digest, wantDiffID, diffID)
	}
	final := s.LayerDir(digest)
	if _, err := os.Stat(final); err == nil {
		os.RemoveAll(tmp)
		return digest, nil
	}
	if err := os.Chmod(tmp, 0o755); err != nil { // MkdirTemp makes it 0700
		os.RemoveAll(tmp)
		return "", err
	}
	if err := os.Rename(tmp, final); err != nil {
		os.RemoveAll(tmp)
		return "", err
	}
	return digest, nil
}

// Save writes the image record, replacing any image with the same name
// and tag (like `docker tag` moving a tag).
func (s *Store) Save(img Image) error {
	p := s.imageFile(img.Name, img.Tag)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	b, err := json.MarshalIndent(img, "", "  ")
	if err != nil {
		return err
	}
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, p) // atomic: readers see the old or the new record, never half
}

// Lookup finds an image by reference and checks its layers are present.
func (s *Store) Lookup(ref string) (*Image, error) {
	name, tag, err := ParseRef(ref)
	if err != nil {
		return nil, err
	}
	b, err := os.ReadFile(s.imageFile(name, tag))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("no image %s:%s (see `hull images`)", name, tag)
	}
	if err != nil {
		return nil, err
	}
	var img Image
	if err := json.Unmarshal(b, &img); err != nil {
		return nil, fmt.Errorf("image %s:%s: %w", name, tag, err)
	}
	for _, d := range img.Layers {
		if _, err := os.Stat(s.LayerDir(d)); err != nil {
			return nil, fmt.Errorf("image %s:%s: layer %s is missing", name, tag, d)
		}
	}
	return &img, nil
}

// List returns every stored image, sorted by reference.
func (s *Store) List() ([]Image, error) {
	var imgs []Image
	root := filepath.Join(s.Root, "images")
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if errors.Is(err, fs.ErrNotExist) && p == root {
			return filepath.SkipDir
		}
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".json") {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		var img Image
		if err := json.Unmarshal(b, &img); err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
		imgs = append(imgs, img)
		return nil
	})
	sort.Slice(imgs, func(i, j int) bool { return imgs[i].Ref() < imgs[j].Ref() })
	return imgs, err
}

// LowerDirsFile is written into each running container's directory and
// lists the layer directories it uses, so RemoveImage never deletes a
// layer out from under a running container.
const LowerDirsFile = "lowerdirs"

// RemoveImage deletes an image record, then every layer that no other
// image and no running container uses. It returns the removed layers.
//
// This is a tiny mark-and-sweep garbage collector: mark every layer
// something still refers to, sweep the rest. `docker image prune` and
// containerd's garbage collector work on the same idea.
func (s *Store) RemoveImage(ref string) ([]string, error) {
	img, err := s.Lookup(ref)
	if err != nil {
		return nil, err
	}
	if err := os.Remove(s.imageFile(img.Name, img.Tag)); err != nil {
		return nil, err
	}

	// Mark.
	used := map[string]bool{}
	imgs, err := s.List()
	if err != nil {
		return nil, err
	}
	for _, other := range imgs {
		for _, d := range other.Layers {
			used[s.LayerDir(d)] = true
		}
	}
	containers, _ := filepath.Glob(filepath.Join(s.Root, "containers", "*", LowerDirsFile))
	for _, f := range containers {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		for _, dir := range strings.Fields(string(b)) {
			used[dir] = true
		}
	}

	// Sweep: only the layers of the image we removed can have become unused.
	var removed []string
	for _, d := range img.Layers {
		if dir := s.LayerDir(d); !used[dir] {
			if err := os.RemoveAll(dir); err != nil {
				return removed, err
			}
			used[dir] = true // an image can list the same layer twice
			removed = append(removed, d)
		}
	}
	return removed, nil
}

// LayerDirs returns the image's layer directories, bottom layer first.
func (s *Store) LayerDirs(img *Image) []string {
	dirs := make([]string, len(img.Layers))
	for i, d := range img.Layers {
		dirs[i] = s.LayerDir(d)
	}
	return dirs
}

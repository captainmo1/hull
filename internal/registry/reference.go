// Package registry pulls images from OCI registries (Docker Hub, GHCR,
// Amazon ECR Public, ...) using the OCI distribution API: plain HTTPS
// and JSON, standard library only. Start with docs/WALKTHROUGH.md,
// chapter 6.
package registry

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/captainmo1/hull/internal/image"
)

// Docker Hub's names. "docker.io" is what people type; the API lives at
// registry-1.docker.io; one-word images are in the "library" namespace.
const (
	dockerHubName = "docker.io"
	dockerHubAPI  = "registry-1.docker.io"
)

// Reference is a parsed image reference:
//
//	alpine                         -> registry-1.docker.io  library/alpine  latest
//	busybox:1.37                   -> registry-1.docker.io  library/busybox 1.37
//	ghcr.io/owner/app:v2           -> ghcr.io               owner/app       v2
//	alpine@sha256:4bcff6...        -> pinned to one manifest, whatever the tag says now
type Reference struct {
	Registry   string // API host, e.g. "registry-1.docker.io"
	Repository string // e.g. "library/alpine"
	Tag        string
	Digest     string // "sha256:...", if the reference pins one
	Local      string // name in the local store, e.g. "alpine" or "ghcr.io/owner/app"
}

var digestRe = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// ParseReference parses what a user types after `hull pull`.
func ParseReference(s string) (Reference, error) {
	var ref Reference
	if name, digest, ok := strings.Cut(s, "@"); ok {
		if !digestRe.MatchString(digest) {
			return ref, fmt.Errorf("invalid digest %q: want sha256:<64 hex characters>", digest)
		}
		s, ref.Digest = name, digest
	}

	name, tag := s, "latest"
	if i := strings.LastIndex(s, ":"); i > strings.LastIndex(s, "/") {
		name, tag = s[:i], s[i+1:]
	}

	// The first component is a registry host if it looks like one: it has
	// a dot or a port, or it's "localhost". Otherwise it's Docker Hub.
	repo := name
	ref.Registry = dockerHubName
	if first, rest, ok := strings.Cut(name, "/"); ok && (strings.ContainsAny(first, ".:") || first == "localhost") {
		ref.Registry, repo = first, rest
	}

	switch ref.Registry {
	case dockerHubName, "index.docker.io", dockerHubAPI:
		ref.Registry = dockerHubAPI
		if !strings.Contains(repo, "/") {
			repo = "library/" + repo
		}
		ref.Local = strings.TrimPrefix(repo, "library/")
	default:
		ref.Local = ref.Registry + "/" + repo
	}
	ref.Repository, ref.Tag = repo, tag

	// The local name must be a valid store name: that also rejects
	// uppercase, empty components and anything path-like such as "..".
	if _, _, err := image.ParseRef(ref.Local + ":" + ref.Tag); err != nil {
		return Reference{}, fmt.Errorf("invalid image reference %q: %w", s, err)
	}
	return ref, nil
}

// String renders the reference the way people usually write it in full.
func (r Reference) String() string {
	host := r.Registry
	if host == dockerHubAPI {
		host = dockerHubName
	}
	s := host + "/" + r.Repository + ":" + r.Tag
	if r.Digest != "" {
		s += "@" + r.Digest
	}
	return s
}

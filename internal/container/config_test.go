package container

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNewConfig(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "not-a-dir")
	if err := os.WriteFile(file, nil, 0o644); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name       string
		positional []string
		hostname   string
		wantErr    string // substring; empty means success
	}{
		{"ok", []string{dir, "/bin/sh", "-c", "echo hi"}, "box", ""},
		{"missing command", []string{dir}, "box", "need a rootfs"},
		{"nothing at all", nil, "box", "need a rootfs"},
		{"rootfs does not exist", []string{filepath.Join(dir, "nope"), "/bin/sh"}, "box", "no such file"},
		{"rootfs is a file", []string{file, "/bin/sh"}, "box", "not a directory"},
		{"bad hostname", []string{dir, "/bin/sh"}, "under_score", "letters, digits and hyphens"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg, err := NewConfig(tt.positional, tt.hostname)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("got err %v, want one containing %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !filepath.IsAbs(cfg.Rootfs) {
				t.Errorf("rootfs %q is not absolute", cfg.Rootfs)
			}
			if got, want := strings.Join(cfg.Args, " "), "/bin/sh -c echo hi"; got != want {
				t.Errorf("args = %q, want %q", got, want)
			}
		})
	}
}

func TestNewConfigMakesRootfsAbsolute(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	if err := os.Mkdir("rootfs", 0o755); err != nil {
		t.Fatal(err)
	}
	cfg, err := NewConfig([]string{"rootfs", "/bin/true"}, "box")
	if err != nil {
		t.Fatal(err)
	}
	// t.TempDir can sit behind a symlink (macOS /var -> /private/var), so
	// compare against the directory as the process sees it.
	wd, _ := os.Getwd()
	if want := filepath.Join(wd, "rootfs"); cfg.Rootfs != want {
		t.Errorf("rootfs = %q, want %q", cfg.Rootfs, want)
	}
}

func TestValidateHostname(t *testing.T) {
	valid := []string{"a", "hull", "web-1", "ABC123", strings.Repeat("x", 63)}
	invalid := []string{"", "-lead", "trail-", "has space", "dot.ted", "émoji", strings.Repeat("x", 64)}

	for _, h := range valid {
		if err := validateHostname(h); err != nil {
			t.Errorf("validateHostname(%q) = %v, want nil", h, err)
		}
	}
	for _, h := range invalid {
		if err := validateHostname(h); err == nil {
			t.Errorf("validateHostname(%q) = nil, want an error", h)
		}
	}
}

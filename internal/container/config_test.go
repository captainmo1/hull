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
		{"missing command", []string{dir}, "box", "no command"},
		{"nothing at all", nil, "box", "need a rootfs directory or an image"},
		{"rootfs does not exist", []string{filepath.Join(dir, "nope"), "/bin/sh"}, "box", "no such file"},
		{"rootfs is a file", []string{file, "/bin/sh"}, "box", "not a directory"},
		{"bad hostname", []string{dir, "/bin/sh"}, "under_score", "letters, digits and hyphens"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg, err := NewConfig(tt.positional, Options{Hostname: tt.hostname})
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
	cfg, err := NewConfig([]string{"rootfs", "/bin/true"}, Options{Hostname: "box"})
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

func TestNewConfigNameAndLimits(t *testing.T) {
	dir := t.TempDir()
	cfg, err := NewConfig([]string{dir, "/bin/sh"}, Options{Hostname: "box", Memory: "64m", CPUs: "0.5", Pids: 32, Stats: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Name) != 12 {
		t.Errorf("default name %q should be 12 hex characters", cfg.Name)
	}
	if cfg.Resources.MemoryBytes != 64<<20 || cfg.Resources.CPUs != 0.5 || cfg.Resources.PidsMax != 32 {
		t.Errorf("resources = %+v", cfg.Resources)
	}
	if !cfg.NeedsCgroup() {
		t.Error("limits set, but NeedsCgroup() is false")
	}

	other, _ := NewConfig([]string{dir, "/bin/sh"}, Options{Hostname: "box"})
	if other.Name == cfg.Name {
		t.Error("two containers got the same random name")
	}
	if other.NeedsCgroup() {
		t.Error("no limits and no --stats, but NeedsCgroup() is true")
	}

	for _, opts := range []Options{
		{Hostname: "box", Memory: "1k"},
		{Hostname: "box", CPUs: "lots"},
		{Hostname: "box", Pids: 3},
		{Hostname: "box", Name: "../escape"},
		{Hostname: "box", Name: ".hidden"},
	} {
		if _, err := NewConfig([]string{dir, "/bin/sh"}, opts); err == nil {
			t.Errorf("NewConfig(%+v) succeeded, want an error", opts)
		}
	}
}

func TestNewConfigNetwork(t *testing.T) {
	dir := t.TempDir()
	cfg, err := NewConfig([]string{dir, "/bin/sh"}, Options{Hostname: "box"})
	if err != nil || cfg.Network.Mode != NetNone {
		t.Fatalf("default network = %+v, %v; want none", cfg.Network, err)
	}
	cfg, err = NewConfig([]string{dir, "/bin/sh"}, Options{Hostname: "box", Net: "bridge", IP: "10.77.0.50"})
	if err != nil || cfg.Network.Mode != NetBridge || cfg.Network.RequestedIP != "10.77.0.50" {
		t.Errorf("bridge with --ip = %+v, %v", cfg.Network, err)
	}
	for _, opts := range []Options{
		{Hostname: "box", Net: "overlay"},
		{Hostname: "box", Net: "none", IP: "10.77.0.50"},
		{Hostname: "box", Net: "bridge", IP: "not-an-ip"},
		{Hostname: "box", Net: "bridge", IP: "fd00::1"},
	} {
		if _, err := NewConfig([]string{dir, "/bin/sh"}, opts); err == nil {
			t.Errorf("NewConfig(%+v) succeeded, want an error", opts)
		}
	}
}

func TestMergeEnv(t *testing.T) {
	got, err := mergeEnv(
		[]string{"PATH=/bin", "HOME=/root"},
		[]string{"PATH=/app:/bin", "APP=1"},
		[]string{"APP=2", "EMPTY="},
	)
	want := "PATH=/app:/bin HOME=/root APP=2 EMPTY="
	if err != nil || strings.Join(got, " ") != want {
		t.Errorf("mergeEnv = %v, %v; want %s", got, err, want)
	}
	if _, err := mergeEnv([]string{"NOEQUALS"}); err == nil {
		t.Error("an entry without = was accepted")
	}
}

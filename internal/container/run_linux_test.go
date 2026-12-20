package container

import (
	"os/exec"
	"testing"
)

func TestExitCode(t *testing.T) {
	tests := []struct {
		script string
		want   int
	}{
		{"exit 0", 0},
		{"exit 3", 3},
		// On the host, the shell is not a namespace's PID 1, so it can be
		// killed by a signal; shells report that as 128 + signal number.
		{"kill -KILL $$", 128 + 9},
		{"kill -TERM $$", 128 + 15},
	}
	for _, tt := range tests {
		t.Run(tt.script, func(t *testing.T) {
			got, err := exitCode(exec.Command("/bin/sh", "-c", tt.script).Run())
			if err != nil {
				t.Fatal(err)
			}
			if got != tt.want {
				t.Errorf("exitCode = %d, want %d", got, tt.want)
			}
		})
	}
}

func TestExitCodeStartFailure(t *testing.T) {
	// An error that isn't an exit status (here: the program doesn't
	// exist) must come back as an error, not as some made-up code.
	err := exec.Command("/definitely/not/here").Run()
	if _, gotErr := exitCode(err); gotErr == nil {
		t.Fatal("want an error for a command that never started")
	}
}

func TestContainerEnvDoesNotLeakHost(t *testing.T) {
	t.Setenv("AWS_SECRET_ACCESS_KEY", "do-not-leak")
	t.Setenv("TERM", "xterm-256color")
	env := containerEnv()
	for _, kv := range env {
		if kv == "AWS_SECRET_ACCESS_KEY=do-not-leak" {
			t.Fatal("host secret leaked into the container environment")
		}
	}
	if env[len(env)-1] != "TERM=xterm-256color" {
		t.Errorf("TERM not passed through: %v", env)
	}
}

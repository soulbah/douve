package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestCIChangeClassification(t *testing.T) {
	tests := []struct {
		name, input, want string
	}{
		{"readme", "README.md\x00", "full=false\nunix=false\nwindows=false\npages=false\n"},
		{"agent guidance", "AGENTS.md\x00", "full=false\nunix=false\nwindows=false\npages=false\n"},
		{"readme and diagram", "README.md\x00docs/assets/douve-sequence.svg\x00", "full=false\nunix=false\nwindows=false\npages=false\n"},
		{"diagram with goreleaser", "docs/assets/douve-sequence.svg\x00.goreleaser.yaml\x00", "full=true\nunix=false\nwindows=false\npages=false\n"},
		{"diagram with archive test", "docs/assets/douve-sequence.svg\x00tools/release/docs_test.go\x00", "full=true\nunix=false\nwindows=false\npages=false\n"},
		{"unknown diagram", "docs/assets/other.svg\x00", "full=true\nunix=false\nwindows=false\npages=false\n"},
		{"documentation", "docs/privacy.md\x00examples/README.md\x00", "full=false\nunix=false\nwindows=false\npages=false\n"},
		{"unix installer", "install.sh\x00", "full=false\nunix=true\nwindows=false\npages=true\n"},
		{"windows installer", "install.ps1\x00", "full=false\nunix=false\nwindows=true\npages=true\n"},
		{"mixed installers", "README.md\x00install.sh\x00install.ps1\x00", "full=false\nunix=true\nwindows=true\npages=true\n"},
		{"mixed code", "README.md\x00internal/proxy/proxy.go\x00", "full=true\nunix=false\nwindows=false\npages=false\n"},
		{"workflow", ".github/workflows/ci.yml\x00", "full=true\nunix=false\nwindows=false\npages=true\n"},
		{"dependencies", "go.sum\x00", "full=true\nunix=false\nwindows=false\npages=false\n"},
		{"unknown markdown", "internal/unknown.md\x00", "full=true\nunix=false\nwindows=false\npages=false\n"},
		{"rename code to docs", "internal/old.go\x00docs/new.md\x00", "full=true\nunix=false\nwindows=false\npages=false\n"},
		{"deletion", "install.sh\x00", "full=false\nunix=true\nwindows=false\npages=true\n"},
		{"newline in path", "docs/synthetic\nname.md\x00", "full=false\nunix=false\nwindows=false\npages=false\n"},
		{"empty diff", "", "full=true\nunix=false\nwindows=false\npages=false\n"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cmd := exec.Command("bash", "../../scripts/classify-ci.sh")
			cmd.Stdin = strings.NewReader(tt.input)
			got, err := cmd.Output()
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != tt.want {
				t.Fatalf("got %q, want %q", got, tt.want)
			}
		})
	}
	for _, input := range []string{"README.md", "\x00"} {
		cmd := exec.Command("bash", "../../scripts/classify-ci.sh")
		cmd.Stdin = strings.NewReader(input)
		if output, err := cmd.Output(); err == nil {
			t.Fatalf("accepted malformed input %q: %q", input, output)
		}
	}

}

func TestCIClassificationGitRenameAndDeletion(t *testing.T) {
	isolateGitEnvironment(t)
	dir := t.TempDir()
	t.Setenv("GIT_AUTHOR_NAME", "Example")
	t.Setenv("GIT_AUTHOR_EMAIL", "example@example.invalid")
	t.Setenv("GIT_COMMITTER_NAME", "Example")
	t.Setenv("GIT_COMMITTER_EMAIL", "example@example.invalid")
	git := func(args ...string) []byte {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
		return out
	}
	git("init", "-q")
	if err := os.Mkdir(filepath.Join(dir, "docs"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"old.go", "install.sh"} {
		if err := os.WriteFile(filepath.Join(dir, path), []byte("synthetic\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	git("add", "old.go", "install.sh")
	git("-c", "core.hooksPath=/dev/null", "commit", "-qm", "test: fixture")
	git("mv", "old.go", "docs/new.md")
	git("rm", "-q", "install.sh")
	changes := git("diff", "--cached", "--name-only", "--no-renames", "-z", "HEAD", "--")
	cmd := exec.Command("bash", "../../scripts/classify-ci.sh")
	cmd.Stdin = strings.NewReader(string(changes))
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	if got, want := string(out), "full=true\nunix=true\nwindows=false\npages=true\n"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

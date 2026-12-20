package main

import (
	"os"
	"os/exec"
	"testing"
)

func TestInternalPath(t *testing.T) {
	for _, name := range []string{"agents.md", "docs/AGENTS.md", ".github/copilot-instructions.md", ".github/skills/example/SKILL.md", "docs/development.md", "docs/plans/feature.md"} {
		if !internalPath(name) {
			t.Errorf("allowed %q", name)
		}
	}
	for _, name := range []string{"AGENTS.md", "README.md", "docs/distribution.md", ".github/workflows/ci.yml", "internal/policy/config.go"} {
		if internalPath(name) {
			t.Errorf("rejected %q", name)
		}
	}
}

func TestPublicationRejectsRemovedInternalHistory(t *testing.T) {
	isolateGitEnvironment(t)
	dir := t.TempDir()
	old, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(old) })
	t.Setenv("GIT_AUTHOR_NAME", "Example")
	t.Setenv("GIT_AUTHOR_EMAIL", "example@example.invalid")
	t.Setenv("GIT_COMMITTER_NAME", "Example")
	t.Setenv("GIT_COMMITTER_EMAIL", "example@example.invalid")
	runGit := func(args ...string) {
		t.Helper()
		if output, err := exec.Command("git", args...).CombinedOutput(); err != nil {
			t.Fatalf("git failed: %s", output)
		}
	}
	runGit("init", "-q")
	if err := os.WriteFile("README.md", []byte("Example\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit("add", "README.md")
	runGit("-c", "core.hooksPath=/dev/null", "commit", "-qm", "docs: initialize")
	if err := checkPublication(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile("AGENTS.md", []byte("Public guidance\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit("add", "AGENTS.md")
	runGit("-c", "core.hooksPath=/dev/null", "commit", "-qm", "docs: add public guidance")
	if err := checkPublication(); err != nil {
		t.Fatal("rejected public root guidance")
	}
	if err := os.Mkdir("docs", 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile("docs/AGENTS.md", []byte("Synthetic instruction\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit("add", "docs/AGENTS.md")
	runGit("-c", "core.hooksPath=/dev/null", "commit", "-qm", "docs: add instruction")
	runGit("rm", "-q", "docs/AGENTS.md")
	runGit("-c", "core.hooksPath=/dev/null", "commit", "-qm", "docs: remove instruction")
	if err := checkPublication(); err == nil {
		t.Fatal("allowed removed internal file in history")
	}
}

package main

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRemoteReleaseFindsDraftAcrossPages(t *testing.T) {
	dir := t.TempDir()
	script := `#!/bin/sh
set -eu
case "$3" in
  */releases/tags/*) printf 'HTTP/2 404 Not Found\r\n\r\n{}'; exit 1 ;;
  *'page=1') printf 'HTTP/2 200 OK\r\n\r\n%s' "$PAGE_1" ;;
  *'page=2') printf 'HTTP/2 %s\r\n\r\n%s' "${PAGE_2_STATUS:-200 OK}" "$PAGE_2"
    [ "${PAGE_2_STATUS:-200 OK}" = '200 OK' ] ;;
  *) exit 1 ;;
esac
`
	if err := os.WriteFile(filepath.Join(dir, "gh"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	first := make([]map[string]any, 100)
	for i := range first {
		first[i] = map[string]any{"tag_name": fmt.Sprintf("other-%d", i), "draft": false, "prerelease": false}
	}
	firstJSON, err := json.Marshal(first)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("PAGE_1", string(firstJSON))
	t.Setenv("PAGE_2", `[{"tag_name":"v2026.1215.2","draft":true,"prerelease":false}]`)
	state, err := remoteRelease("example/repo", "v2026.1215.2")
	if err != nil || state == nil || !state.Draft || state.Prerelease {
		t.Fatalf("draft not found: %+v, %v", state, err)
	}
	t.Setenv("PAGE_2", `[]`)
	state, err = remoteRelease("example/repo", "v2026.1215.2")
	if err != nil || state != nil {
		t.Fatalf("unexpected release: %+v, %v", state, err)
	}
	t.Setenv("PAGE_2", `[{"tag_name":"v2026.1215.2"}]`)
	if _, err := remoteRelease("example/repo", "v2026.1215.2"); err == nil {
		t.Fatal("accepted incomplete release")
	}
	t.Setenv("PAGE_2_STATUS", "403 Forbidden")
	if _, err := remoteRelease("example/repo", "v2026.1215.2"); err == nil {
		t.Fatal("accepted unavailable releases list")
	}
}

func TestPlanAndResumeRelease(t *testing.T) {
	isolateGitEnvironment(t)
	dir := t.TempDir()
	repo := filepath.Join(dir, "repo")
	if err := os.Mkdir(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	old, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(repo); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(old) })
	t.Setenv("GIT_AUTHOR_NAME", "Example")
	t.Setenv("GIT_AUTHOR_EMAIL", "example@example.invalid")
	t.Setenv("GIT_COMMITTER_NAME", "Example")
	t.Setenv("GIT_COMMITTER_EMAIL", "example@example.invalid")
	gitTest := func(args ...string) {
		t.Helper()
		if output, err := exec.Command("git", args...).CombinedOutput(); err != nil {
			t.Fatalf("git failed: %s", output)
		}
	}
	gitTest("init", "-q")
	commitFile := func(message string) string {
		t.Helper()
		if err := os.WriteFile("fixture", []byte(message), 0o600); err != nil {
			t.Fatal(err)
		}
		gitTest("add", "fixture")
		gitTest("-c", "core.hooksPath=/dev/null", "commit", "-q", "-m", message)
		head, err := git("rev-parse", "HEAD")
		if err != nil {
			t.Fatal(err)
		}
		return head
	}
	commitFile("feat: first release")
	gitTest("tag", "v2026.1215.1")
	head := commitFile("docs: update guide")
	fake := filepath.Join(dir, "gh")
	script := `#!/bin/sh
set -eu
printf '%s\n' "$*" >> "$FAKE_TRACE"
if [ "$1" = api ] && [ "$2" = --include ]; then
  case "$3" in
    */commits/main) printf 'HTTP/2 200 OK\r\n\r\n{"sha":"%s"}' "$FAKE_HEAD" ;;
    */git/ref/tags/*) printf 'HTTP/2 200 OK\r\n\r\n{"object":{"type":"commit","sha":"%s"}}' "${FAKE_TAG_SHA:-$FAKE_HEAD}" ;;
    */releases/tags/v2026.1215.1) printf 'HTTP/2 200 OK\r\n\r\n{"draft":false,"prerelease":false}' ;;
    */releases/tags/v2026.1215.2) if [ "${FAKE_DRAFT2:-true}" = true ]; then
      printf 'HTTP/2 404 Not Found\r\n\r\n{}'; exit 1
      else printf 'HTTP/2 200 OK\r\n\r\n{"draft":false,"prerelease":false}'; fi ;;
    */releases/tags/v2026.1215.3) if [ "${FAKE_RELEASE3:-missing}" = published ]; then
      printf 'HTTP/2 200 OK\r\n\r\n{"draft":false,"prerelease":false}'
      else printf 'HTTP/2 404 Not Found\r\n\r\n{}'; exit 1; fi ;;
    */releases/tags/*) printf 'HTTP/2 404 Not Found\r\n\r\n{}'; exit 1 ;;
    *'/releases?per_page=100&page=1') printf 'HTTP/2 200 OK\r\n\r\n[{"tag_name":"v2026.1215.2","draft":%s,"prerelease":false}]' "${FAKE_DRAFT2:-true}" ;;
    *) exit 1 ;;
  esac
fi
`
	if err := os.WriteFile(fake, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	trace := filepath.Join(dir, "trace")
	t.Setenv("FAKE_TRACE", trace)
	t.Setenv("FAKE_HEAD", head)
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	notes := filepath.Join(dir, "notes")
	tag, resume, err := plan("example/repo", head, notes, now)
	if err != nil || tag != "" || resume {
		t.Fatalf("docs-only plan: %q, %t, %v", tag, resume, err)
	}
	head = commitFile("feat(cli): add option")
	t.Setenv("FAKE_HEAD", head)
	tag, resume, err = plan("example/repo", head, notes, now)
	if err != nil || tag != "v2026.1215.2" || resume {
		t.Fatalf("feature plan: %q, %t, %v", tag, resume, err)
	}
	data, err := os.ReadFile(notes)
	if err != nil || !strings.Contains(string(data), "add option") || strings.Contains(string(data), "update guide") {
		t.Fatalf("invalid notes: %v", err)
	}
	gitTest("tag", tag)
	tag, resume, err = plan("example/repo", head, notes, now)
	if err != nil || tag != "v2026.1215.2" || !resume {
		t.Fatalf("resume plan: %q, %t, %v", tag, resume, err)
	}
	t.Setenv("FAKE_HEAD", strings.Repeat("a", 40))
	tag, resume, err = plan("example/repo", head, notes, now)
	if err != nil || tag != "v2026.1215.2" || !resume {
		t.Fatalf("obsolete draft resume plan: %q, %t, %v", tag, resume, err)
	}
	t.Setenv("FAKE_HEAD", head)
	dist := filepath.Join(dir, "dist")
	if err := os.Mkdir(dist, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"douve_2026.1215.2_darwin_arm64.tar.gz", "douve_2026.1215.2_linux_amd64.tar.gz", "douve_2026.1215.2_linux_arm64.tar.gz", "douve_2026.1215.2_windows_amd64.zip", "douve_2026.1215.2_windows_arm64.zip", "install.sh", "install.ps1", "SHA256SUMS"} {
		if err := os.WriteFile(filepath.Join(dist, name), []byte("fixture"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("FAKE_TAG_SHA", strings.Repeat("a", 40))
	if err := publish("example/repo", head, tag, dist, notes, true); err == nil {
		t.Fatal("resumed a tag pointing to a different commit")
	}
	t.Setenv("FAKE_TAG_SHA", head)
	if err := publish("example/repo", head, tag, dist, notes, true); err != nil {
		t.Fatal(err)
	}
	operations, err := os.ReadFile(trace)
	if err != nil || !strings.Contains(string(operations), "release upload "+tag) || !strings.Contains(string(operations), "release edit "+tag+" --draft=false --latest") {
		t.Fatalf("draft not resumed: %v", err)
	}
	t.Setenv("FAKE_DRAFT2", "false")
	head = commitFile("fix(cli): handle failure")
	t.Setenv("FAKE_HEAD", head)
	tag, resume, err = plan("example/repo", head, notes, now)
	if err != nil || tag != "v2026.1215.3" || resume {
		t.Fatalf("second release plan: %q, %t, %v", tag, resume, err)
	}
	data, err = os.ReadFile(notes)
	if err != nil || !strings.Contains(string(data), "handle failure") || strings.Contains(string(data), "add option") {
		t.Fatalf("second release includes old changes: %v", err)
	}
	for _, name := range []string{"douve_2026.1215.3_darwin_arm64.tar.gz", "douve_2026.1215.3_linux_amd64.tar.gz", "douve_2026.1215.3_linux_arm64.tar.gz", "douve_2026.1215.3_windows_amd64.zip", "douve_2026.1215.3_windows_arm64.zip"} {
		if err := os.WriteFile(filepath.Join(dist, name), []byte("fixture"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("FAKE_HEAD", strings.Repeat("a", 40))
	if err := publish("example/repo", head, tag, dist, notes, false); err == nil {
		t.Fatal("published after main moved")
	}
	t.Setenv("FAKE_HEAD", head)
	t.Setenv("FAKE_TAG_SHA", head)
	if err := publish("example/repo", head, tag, dist, notes, false); err != nil {
		t.Fatal(err)
	}
	operations, err = os.ReadFile(trace)
	if err != nil || !strings.Contains(string(operations), "api --method POST repos/example/repo/git/refs -f ref=refs/tags/"+tag+" -f sha="+head) ||
		!strings.Contains(string(operations), "release create "+tag) {
		t.Fatalf("new release not created: %v", err)
	}
	gitTest("tag", tag)
	t.Setenv("FAKE_RELEASE3", "published")
	tag, resume, err = plan("example/repo", head, notes, now)
	if err != nil || tag != "" || resume {
		t.Fatalf("published release recreated: %q, %t, %v", tag, resume, err)
	}
	gitTest("checkout", "-q", "--detach", "v2026.1215.1")
	oldHead, err := git("rev-parse", "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	tag, resume, err = plan("example/repo", oldHead, notes, now)
	if err != nil || tag != "" || resume {
		t.Fatalf("obsolete published run not skipped: %q, %t, %v", tag, resume, err)
	}
}

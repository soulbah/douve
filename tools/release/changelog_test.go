package main

import (
	"strings"
	"testing"
)

func TestValidScopedSubject(t *testing.T) {
	for _, subject := range []string{"fix(proxy): reject invalid responses", "docs(ci): add guidance (#123)", "chore(deps-dev): update dependency", "fix(x): x"} {
		if !validScopedSubject(subject) {
			t.Errorf("rejected valid subject %q", subject)
		}
	}
	for _, subject := range []string{"", "fix: missing scope", "fix(): empty scope", "Fix(proxy): uppercase", "fix(proxy): ", "fix(proxy): trailing ", "fix(proxy): first\nsecond", "fix(proxy): tab\ttext", "fix(proxy)!: unsupported"} {
		if validScopedSubject(subject) {
			t.Errorf("accepted invalid subject %q", subject)
		}
	}
}

func TestReleaseNotes(t *testing.T) {
	commits := []commit{
		{message: "feat(cli): add option"},
		{message: "fix(cli): handle failure"},
		{message: "refactor(api)!: remove old API"},
		{message: "chore(api): change interface\n\nBREAKING CHANGE: clients must migrate"},
		{message: "docs: update guide"},
	}
	notes, release := releaseNotes(commits, false)
	if !release {
		t.Fatal("expected release")
	}
	for _, text := range []string{"add option", "handle failure", "remove old API", "clients must migrate"} {
		if !strings.Contains(notes, text) {
			t.Errorf("missing %q", text)
		}
	}
	if strings.Contains(notes, "update guide") {
		t.Fatal("included internal-only change")
	}
	initial, release := releaseNotes(commits, true)
	if !release || strings.Contains(initial, "handle failure") || !strings.Contains(initial, "clients must migrate") {
		t.Fatal("initial release notes are incorrect")
	}
	if _, release := releaseNotes([]commit{{message: "docs: update guide"}}, false); release {
		t.Fatal("documentation-only commit created a release")
	}
}

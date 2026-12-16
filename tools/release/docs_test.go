package main

import (
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"testing"
)

func TestArchiveDocumentationLinks(t *testing.T) {
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]bool{}
	for _, pattern := range []string{"LICENSE", "README.md", "CONTRIBUTING.md", "SECURITY.md", "docs/*.md", "docs/assets/douve-sequence.svg", "examples/README.md", "examples/*.yaml"} {
		matches, err := filepath.Glob(filepath.Join(root, pattern))
		if err != nil {
			t.Fatal(err)
		}
		for _, match := range matches {
			files[match] = true
		}
	}
	links := regexp.MustCompile(`\]\(([^ )]+)(?:\s+[^)]*)?\)`)
	for file := range files {
		if filepath.Ext(file) != ".md" {
			continue
		}
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, match := range links.FindAllStringSubmatch(string(data), -1) {
			target, err := url.Parse(match[1])
			if err != nil {
				t.Fatal(err)
			}
			if target.IsAbs() || target.Host != "" || target.Path == "" {
				continue
			}
			if !files[filepath.Clean(filepath.Join(filepath.Dir(file), target.Path))] {
				t.Errorf("archive link %s from %s has no packaged target", match[1], filepath.Base(file))
			}
		}
	}
}

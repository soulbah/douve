package main

import (
	"bufio"
	"errors"
	"io"
	"os/exec"
	"path"
	"regexp"
	"strings"
	"unicode/utf8"
)

var internalName = regexp.MustCompile(`(?i)^(plans?|notes?|reports?|roadmap|todo|progress|tracking)([._-].*)?$`)

func internalPath(name string) bool {
	if name == "AGENTS.md" {
		return false
	}
	lower := strings.ToLower(name)
	switch lower {
	case "agents.md", "claude.md", ".github/copilot-instructions.md", "docs/development.md", "examples/docker-sandboxes.md":
		return true
	}
	if strings.HasPrefix(lower, ".github/skills/") {
		return true
	}
	for _, part := range strings.Split(lower, "/") {
		if part == "agents.md" || part == "claude.md" || internalName.MatchString(part) {
			return true
		}
	}
	return false
}

func checkPublication() error {
	for _, args := range [][]string{
		{"ls-files", "-z"},
		{"log", "-m", "--root", "--format=", "--name-only", "--no-renames", "-z", "HEAD"},
	} {
		cmd := exec.Command("git", args...)
		output, err := cmd.StdoutPipe()
		if err != nil {
			return errors.New("unable to inspect publication history")
		}
		if err := cmd.Start(); err != nil {
			return errors.New("unable to inspect publication history")
		}
		reader := bufio.NewReaderSize(output, 4097)
		var failure error
		for {
			raw, readErr := reader.ReadSlice(0)
			if readErr == io.EOF && len(raw) == 0 {
				break
			}
			if readErr != nil {
				failure = errors.New("unable to inspect publication history")
				break
			}
			name := string(raw[:len(raw)-1])
			if len(name) > 4096 || !utf8.ValidString(name) || (name != "" && (internalPath(name) || path.Clean(name) != name)) {
				failure = errors.New("publication history contains internal files")
				break
			}
		}
		if failure != nil {
			_ = cmd.Process.Kill()
		}
		if err := cmd.Wait(); failure != nil {
			return failure
		} else if err != nil {
			return errors.New("unable to inspect publication history")
		}
	}
	return nil
}

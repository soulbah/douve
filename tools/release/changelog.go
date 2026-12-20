package main

import (
	"fmt"
	"regexp"
	"strings"
	"unicode"
)

var (
	conventionalSubject = regexp.MustCompile(`^([a-z]+)(\([^)]+\))?(!)?: (.+)$`)
	breakingFooter      = regexp.MustCompile(`(?m)^BREAKING[ -]CHANGE: +(.+)$`)
	scopedSubject       = regexp.MustCompile(`^[a-z]+\([a-z0-9][a-z0-9-]*\): [^[:space:][:cntrl:]](.*[^[:space:][:cntrl:]])?$`)
)

func validScopedSubject(subject string) bool {
	return !strings.ContainsFunc(subject, unicode.IsControl) && scopedSubject.MatchString(subject)
}

type commit struct {
	hash    string
	message string
}

func releaseNotes(commits []commit, initial bool) (string, bool) {
	var breaking, features, fixes []string
	for _, c := range commits {
		subject, _, _ := strings.Cut(c.message, "\n")
		parts := conventionalSubject.FindStringSubmatch(subject)
		footer := breakingFooter.FindStringSubmatch(c.message)
		isBreaking := len(footer) > 0 || len(parts) > 0 && parts[3] == "!"
		if isBreaking {
			description := subject
			if len(footer) > 0 {
				description = footer[1]
			} else if len(parts) > 0 {
				description = parts[4]
			}
			breaking = append(breaking, "- "+description)
		}
		if len(parts) == 0 {
			continue
		}
		item := "- " + parts[4]
		if parts[2] != "" {
			item = fmt.Sprintf("- **%s:** %s", strings.Trim(parts[2], "()"), parts[4])
		}
		switch parts[1] {
		case "feat":
			features = append(features, item)
		case "fix":
			fixes = append(fixes, item)
		}
	}
	if initial && len(features) > 0 {
		fixes = nil
	}
	var result strings.Builder
	for _, section := range []struct {
		title string
		items []string
	}{{"Breaking changes", breaking}, {"Features", features}, {"Bug fixes", fixes}} {
		if len(section.items) > 0 {
			fmt.Fprintf(&result, "### %s\n\n%s\n\n", section.title, strings.Join(section.items, "\n"))
		}
	}
	return strings.TrimSpace(result.String()), len(breaking)+len(features)+len(fixes) > 0
}

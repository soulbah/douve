package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

var (
	repositoryPattern = regexp.MustCompile(`^[\w.-]+/[\w.-]+$`)
	shaPattern        = regexp.MustCompile(`^[a-f0-9]{40}$`)
)

type taggedCommit struct {
	releaseTag
	sha string
}

type releaseState struct {
	Draft      bool `json:"draft"`
	Prerelease bool `json:"prerelease"`
}

func api(endpoint string, missingOK bool) ([]byte, bool, error) {
	output, err := exec.Command("gh", "api", "--include", endpoint).Output()
	line, _, ok := bytes.Cut(output, []byte("\n"))
	fields := strings.Fields(string(line))
	if !ok || len(fields) < 2 {
		return nil, false, errors.New("invalid GitHub API response")
	}
	status, parseErr := strconv.Atoi(fields[1])
	if parseErr != nil {
		return nil, false, errors.New("invalid GitHub API status")
	}
	if status == 404 && missingOK {
		return nil, false, nil
	}
	if err != nil || status < 200 || status >= 300 {
		return nil, false, errors.New("GitHub API request failed")
	}
	body := bytes.SplitN(output, []byte("\r\n\r\n"), 2)
	if len(body) != 2 {
		body = bytes.SplitN(output, []byte("\n\n"), 2)
	}
	if len(body) != 2 {
		return nil, false, errors.New("invalid GitHub API response")
	}
	return body[1], true, nil
}

func remoteMain(repo string) (string, error) {
	body, _, err := api("repos/"+repo+"/commits/main", false)
	if err != nil {
		return "", err
	}
	var result struct {
		SHA string `json:"sha"`
	}
	if json.Unmarshal(body, &result) != nil || !shaPattern.MatchString(result.SHA) {
		return "", errors.New("invalid remote revision")
	}
	return result.SHA, nil
}

func remoteRelease(repo, tag string) (*releaseState, error) {
	body, exists, err := api("repos/"+repo+"/releases/tags/"+tag, true)
	if err != nil {
		return nil, err
	}
	if !exists {
		return findDraftRelease(repo, tag)
	}
	var response struct {
		Draft      *bool `json:"draft"`
		Prerelease *bool `json:"prerelease"`
	}
	if err := json.Unmarshal(body, &response); err != nil || response.Draft == nil || response.Prerelease == nil {
		return nil, errors.New("invalid release state")
	}
	return &releaseState{Draft: *response.Draft, Prerelease: *response.Prerelease}, nil
}

func findDraftRelease(repo, tag string) (*releaseState, error) {
	var found *releaseState
	for page := 1; ; page++ {
		body, _, err := api(fmt.Sprintf("repos/%s/releases?per_page=100&page=%d", repo, page), false)
		if err != nil {
			return nil, err
		}
		var releases []struct {
			Tag        *string `json:"tag_name"`
			Draft      *bool   `json:"draft"`
			Prerelease *bool   `json:"prerelease"`
		}
		if err := json.Unmarshal(body, &releases); err != nil || releases == nil {
			return nil, errors.New("invalid releases response")
		}
		for _, release := range releases {
			if release.Tag == nil || release.Draft == nil || release.Prerelease == nil {
				return nil, errors.New("invalid release state")
			}
			if *release.Tag == tag {
				if found != nil {
					return nil, errors.New("duplicate release tag")
				}
				found = &releaseState{Draft: *release.Draft, Prerelease: *release.Prerelease}
			}
		}
		if len(releases) < 100 {
			return found, nil
		}
	}
}

func remoteTag(repo, tag string) (string, error) {
	body, _, err := api("repos/"+repo+"/git/ref/tags/"+tag, false)
	if err != nil {
		return "", err
	}
	var response struct {
		Object struct {
			SHA  string `json:"sha"`
			Type string `json:"type"`
		} `json:"object"`
	}
	if json.Unmarshal(body, &response) != nil || response.Object.Type != "commit" || !shaPattern.MatchString(response.Object.SHA) {
		return "", errors.New("invalid remote tag")
	}
	return response.Object.SHA, nil
}

func tags(head string) ([]taggedCommit, error) {
	output, err := git("tag", "--list", "v[0-9]*")
	if err != nil {
		return nil, err
	}
	var result []taggedCommit
	if output == "" {
		return result, nil
	}
	for _, name := range strings.Split(output, "\n") {
		tag, err := parseTag(name)
		if err != nil {
			return nil, err
		}
		sha, err := git("rev-list", "-n", "1", name)
		if err != nil || !shaPattern.MatchString(sha) || !ancestor(sha, head) {
			return nil, errors.New("release tag is outside the checked history")
		}
		result = append(result, taggedCommit{releaseTag: tag, sha: sha})
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].date.Equal(result[j].date) {
			return result[i].revision < result[j].revision
		}
		return result[i].date.Before(result[j].date)
	})
	for i := 1; i < len(result); i++ {
		if result[i-1].sha == result[i].sha || !ancestor(result[i-1].sha, result[i].sha) {
			return nil, errors.New("release tags are inconsistent")
		}
	}
	return result, nil
}

func commitsSince(previous, head string) ([]commit, error) {
	rangeArg := head
	if previous != "" {
		rangeArg = previous + ".." + head
	}
	output, err := run("git", "log", "--no-merges", "--format=%H%x00%B%x00", rangeArg)
	if err != nil {
		return nil, err
	}
	fields := bytes.Split(output, []byte{0})
	var result []commit
	for i := 0; i+1 < len(fields); i += 2 {
		hash := strings.TrimSpace(string(fields[i]))
		if !shaPattern.MatchString(hash) {
			return nil, errors.New("invalid commit history")
		}
		result = append(result, commit{hash: hash, message: strings.TrimSpace(string(fields[i+1]))})
	}
	if len(bytes.TrimSpace(fields[len(fields)-1])) != 0 {
		return nil, errors.New("invalid commit history")
	}
	return result, nil
}

func plan(repo, head, notesPath string, now time.Time) (tag string, resume bool, err error) {
	if !repositoryPattern.MatchString(repo) || !shaPattern.MatchString(head) {
		return "", false, errors.New("invalid repository or revision")
	}
	actual, err := git("rev-parse", "HEAD")
	if err != nil || actual != head {
		return "", false, errors.New("checkout does not match verified revision")
	}
	current, err := remoteMain(repo)
	if err != nil {
		return "", false, err
	}
	if current != head {
		pointing, err := git("tag", "--points-at", head, "--list", "v[0-9]*")
		if err != nil {
			return "", false, err
		}
		if pointing == "" {
			return "", false, nil
		}
		if _, err := parseTag(pointing); err != nil {
			return "", false, errors.New("invalid tag on obsolete revision")
		}
		state, err := remoteRelease(repo, pointing)
		if err != nil || state != nil && state.Prerelease {
			return "", false, errors.New("cannot inspect obsolete release")
		}
		if state != nil && !state.Draft {
			return "", false, nil
		}
	}
	all, err := tags(head)
	if err != nil {
		return "", false, err
	}
	var previous *taggedCommit
	if len(all) > 0 {
		previous = &all[len(all)-1]
		if previous.sha == head {
			tag, resume = previous.name, true
			previous = nil
			if len(all) > 1 {
				previous = &all[len(all)-2]
			}
		}
	}
	if current != head && !resume {
		return "", false, nil
	}
	if previous != nil {
		state, err := remoteRelease(repo, previous.name)
		if err != nil || state == nil || state.Draft || state.Prerelease {
			return "", false, errors.New("previous release is not published")
		}
	}
	if resume {
		state, err := remoteRelease(repo, tag)
		if err != nil || state != nil && state.Prerelease {
			return "", false, errors.New("cannot resume release")
		}
		if state != nil && !state.Draft {
			return "", false, nil
		}
	} else {
		var last *releaseTag
		if previous != nil {
			last = &previous.releaseTag
		}
		tag, err = nextTag(now, last)
		if err != nil {
			return "", false, err
		}
	}
	base := ""
	if previous != nil {
		base = previous.sha
	}
	commits, err := commitsSince(base, head)
	if err != nil {
		return "", false, err
	}
	notes, publish := releaseNotes(commits, previous == nil)
	if !publish {
		if resume {
			return "", false, errors.New("unpublished tag has no releasable commits")
		}
		return "", false, nil
	}
	if err := os.WriteFile(notesPath, []byte(notes+"\n"), 0o600); err != nil {
		return "", false, errors.New("unable to write release notes")
	}
	return tag, resume, nil
}

func writePlanOutput(tag string, resume bool) error {
	output := os.Getenv("GITHUB_OUTPUT")
	if output == "" {
		return errors.New("missing workflow output")
	}
	file, err := os.OpenFile(output, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		return errors.New("unable to write workflow output")
	}
	defer file.Close()
	_, err = fmt.Fprintf(file, "tag=%s\nresume=%t\n", tag, resume)
	return err
}

func preview() error {
	head, err := git("rev-parse", "HEAD")
	if err != nil || !shaPattern.MatchString(head) {
		return errors.New("invalid checkout revision")
	}
	all, err := tags(head)
	if err != nil {
		return err
	}
	base := ""
	if len(all) > 0 {
		base = all[len(all)-1].sha
	}
	commits, err := commitsSince(base, head)
	if err != nil {
		return err
	}
	notes, publish := releaseNotes(commits, base == "")
	if !publish {
		fmt.Println("No releasable commits.")
		return nil
	}
	fmt.Println(notes)
	return nil
}

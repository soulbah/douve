package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
)

func publish(repo, head, tag, dist, notes string, resume bool) error {
	if !repositoryPattern.MatchString(repo) || !shaPattern.MatchString(head) {
		return errors.New("invalid repository or revision")
	}
	if _, err := parseTag(tag); err != nil {
		return err
	}
	actual, err := git("rev-parse", "HEAD")
	if err != nil || actual != head {
		return errors.New("checkout does not match verified revision")
	}
	version := strings.TrimPrefix(tag, "v")
	assets := []string{
		filepath.Join(dist, "douve_"+version+"_darwin_arm64.tar.gz"),
		filepath.Join(dist, "douve_"+version+"_linux_amd64.tar.gz"),
		filepath.Join(dist, "douve_"+version+"_linux_arm64.tar.gz"),
		filepath.Join(dist, "douve_"+version+"_windows_amd64.zip"),
		filepath.Join(dist, "douve_"+version+"_windows_arm64.zip"),
		filepath.Join(dist, "install.sh"),
		filepath.Join(dist, "install.ps1"),
		filepath.Join(dist, "SHA256SUMS"),
	}
	for _, file := range append(assets, notes) {
		info, err := os.Stat(file)
		if err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
			return errors.New("release artifact missing")
		}
	}
	if !resume {
		current, err := remoteMain(repo)
		if err != nil || current != head {
			return errors.New("main moved before tag creation")
		}
		if _, err := run("gh", "api", "--method", "POST", "repos/"+repo+"/git/refs",
			"-f", "ref=refs/tags/"+tag, "-f", "sha="+head); err != nil {
			return err
		}
	}
	tagSHA, err := remoteTag(repo, tag)
	if err != nil || tagSHA != head {
		return errors.New("remote tag does not match verified revision")
	}
	state, err := remoteRelease(repo, tag)
	if err != nil {
		return err
	}
	if state != nil && (!state.Draft || state.Prerelease) {
		return errors.New("release is already published")
	}
	if state != nil {
		args := append([]string{"release", "upload", tag}, assets...)
		args = append(args, "--clobber", "--repo", repo)
		if _, err := run("gh", args...); err != nil {
			return err
		}
		if _, err := run("gh", "release", "edit", tag, "--notes-file", notes, "--repo", repo); err != nil {
			return err
		}
	} else {
		args := append([]string{"release", "create", tag}, assets...)
		args = append(args, "--draft", "--verify-tag", "--title", tag, "--notes-file", notes, "--repo", repo)
		if _, err := run("gh", args...); err != nil {
			return err
		}
	}
	_, err = run("gh", "release", "edit", tag, "--draft=false", "--latest", "--repo", repo)
	return err
}

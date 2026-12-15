package main

import (
	"errors"
	"os/exec"
	"strings"
)

func run(name string, args ...string) ([]byte, error) {
	output, err := exec.Command(name, args...).Output()
	if err != nil {
		return nil, errors.New("release command failed")
	}
	return output, nil
}

func git(args ...string) (string, error) {
	output, err := run("git", args...)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(output)), nil
}

func ancestor(base, head string) bool {
	return exec.Command("git", "merge-base", "--is-ancestor", base, head).Run() == nil
}

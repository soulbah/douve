package main

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

func isolateGitEnvironment(t *testing.T) {
	t.Helper()
	output, err := exec.Command("git", "rev-parse", "--local-env-vars").Output()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range strings.Fields(string(output)) {
		value, present := os.LookupEnv(name)
		if !present {
			continue
		}
		if err := os.Unsetenv(name); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := os.Setenv(name, value); err != nil {
				t.Error(err)
			}
		})
	}
}

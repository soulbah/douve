package main

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestVersionAndHelpOutput(t *testing.T) {
	stdout := &writeBuffer{Buffer: &bytes.Buffer{}}
	stderr := &bytes.Buffer{}
	if code := runWithIO([]string{"--version"}, io.NopCloser(strings.NewReader("")), stdout, stderr, nil, "1.2.3", context.Background()); code != 0 {
		t.Fatalf("version command failed: %d", code)
	}
	if stdout.String() != "mcp-guard 1.2.3\n" || stderr.Len() != 0 {
		t.Fatal("version output included non-product information")
	}

	stdout = &writeBuffer{Buffer: &bytes.Buffer{}}
	if code := runWithIO([]string{"--help"}, io.NopCloser(strings.NewReader("")), stdout, stderr, nil, "test", context.Background()); code != 0 {
		t.Fatalf("help command failed: %d", code)
	}
	if !strings.Contains(stdout.String(), "mcp-guard --check-config FILE") ||
		!strings.Contains(stdout.String(), "empty list denies every tool") ||
		strings.Contains(stdout.String(), "Docker") {
		t.Fatal("help omitted key usage or included an unsupported product concept")
	}
}

func TestCheckConfigIsStandaloneAndDoesNotRevealPath(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "policy.yaml")
	if err := os.WriteFile(configPath, []byte("version: 1\ntools: {allow: []}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	stdout := &writeBuffer{Buffer: &bytes.Buffer{}}
	stderr := &bytes.Buffer{}
	code := runWithIO(
		[]string{"--check-config", configPath},
		io.NopCloser(strings.NewReader("")),
		stdout,
		stderr,
		[]string{"PATH=/usr/bin:/bin"},
		"test",
		context.Background(),
	)
	if code != 0 || stdout.String() != "configuration valid\n" || stderr.Len() != 0 {
		t.Fatal("standalone config check failed")
	}

	stdout = &writeBuffer{Buffer: &bytes.Buffer{}}
	stderr.Reset()
	secretPath := "/synthetic/private/policy.yaml"
	code = runWithIO(
		[]string{"--check-config", secretPath},
		io.NopCloser(strings.NewReader("")),
		stdout,
		stderr,
		nil,
		"test",
		context.Background(),
	)
	if code == 0 || strings.Contains(stderr.String(), secretPath) {
		t.Fatal("configuration diagnostics disclosed the local path")
	}
}

func TestParseSeparatesCommandWithoutShellInterpretation(t *testing.T) {
	options, command, separator, err := parseArgs([]string{
		"--config", "policy.yaml", "--", "./mcp-server", "argument;$(not-a-command)",
	})
	if err != nil || !separator || options.configPath != "policy.yaml" ||
		len(command) != 2 || command[0] != "./mcp-server" || command[1] != "argument;$(not-a-command)" {
		t.Fatal("CLI did not preserve the command argv")
	}
}

type writeBuffer struct {
	*bytes.Buffer
}

func (*writeBuffer) Close() error { return nil }

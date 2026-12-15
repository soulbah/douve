package main

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestVersionAndHelpOutput(t *testing.T) {
	stdout := &writeBuffer{Buffer: &bytes.Buffer{}}
	stderr := &bytes.Buffer{}
	if code := runWithIO([]string{"--version"}, io.NopCloser(strings.NewReader("")), stdout, stderr, nil, "1.2.3", context.Background()); code != 0 {
		t.Fatalf("version command failed: %d", code)
	}
	if stdout.String() != "douve 1.2.3\n" || stderr.Len() != 0 {
		t.Fatal("version output included non-product information")
	}

	stdout = &writeBuffer{Buffer: &bytes.Buffer{}}
	if code := runWithIO([]string{"--help"}, io.NopCloser(strings.NewReader("")), stdout, stderr, nil, "test", context.Background()); code != 0 {
		t.Fatalf("help command failed: %d", code)
	}
	if !strings.Contains(stdout.String(), "douve check FILE") ||
		!strings.Contains(stdout.String(), "empty list denies every tool") ||
		strings.Contains(stdout.String(), "Docker") {
		t.Fatal("help omitted key usage or included an unsupported product concept")
	}

	stdout = &writeBuffer{Buffer: &bytes.Buffer{}}
	if code := runWithIO([]string{"check", "--help"}, io.NopCloser(strings.NewReader("")), stdout, stderr, nil, "test", context.Background()); code != 0 {
		t.Fatalf("check help command failed: %d", code)
	}
	if !strings.Contains(stdout.String(), "douve check FILE") || !strings.Contains(stdout.String(), "without starting an upstream server") || stderr.Len() != 0 {
		t.Fatal("check help omitted its standalone usage")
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
		[]string{"check", configPath},
		failOnRead{t},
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
		[]string{"check", secretPath},
		failOnRead{t},
		stdout,
		stderr,
		nil,
		"test",
		context.Background(),
	)
	if code != 2 || stdout.Len() != 0 || strings.Contains(stderr.String(), secretPath) {
		t.Fatal("configuration diagnostics disclosed the local path")
	}
}

func TestCheckRejectsInvalidAndUnsupportedPolicies(t *testing.T) {
	for _, tt := range []struct {
		name, data, diagnostic string
	}{
		{"invalid", "version: 2\n", "configuration is invalid or unreadable"},
		{"unsupported", "version: 1\nlimits:\n  max_depth: 129\n", "configuration is not supported by this build"},
		{"missing rules", "version: 1\nredaction:\n  rules_file: private-rules.toml\n", "custom redaction rules are invalid"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			configPath := filepath.Join(t.TempDir(), "private-policy.yaml")
			if err := os.WriteFile(configPath, []byte(tt.data), 0600); err != nil {
				t.Fatal(err)
			}
			stdout := &writeBuffer{Buffer: &bytes.Buffer{}}
			stderr := &bytes.Buffer{}
			code := runWithIO([]string{"check", configPath}, failOnRead{t}, stdout, stderr, nil, "test", context.Background())
			if code != 2 || stdout.Len() != 0 || strings.TrimSpace(stderr.String()) != tt.diagnostic {
				t.Fatalf("unexpected check result: code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
			}
		})
	}
}

func TestInvalidCommandLinesFailWithoutExposingArguments(t *testing.T) {
	for _, args := range [][]string{
		nil,
		{"check"},
		{"check", ""},
		{"check", "--version"},
		{"check", "--help", "SYNTHETIC_PRIVATE_PATH"},
		{"check", "SYNTHETIC_PRIVATE_PATH", "extra"},
		{"check", "SYNTHETIC_PRIVATE_PATH", "--", "server"},
		{"--check-config", "SYNTHETIC_PRIVATE_PATH"},
		{"--config"},
		{"--config", "--help"},
		{"--config", "--version", "--", "server"},
		{"--config="},
		{"--config", "first", "--config=second", "--", "server"},
		{"--help", "--help"},
		{"--version", "--version"},
		{"--help", "--version"},
		{"--help", "--", "server"},
		{"--version", "--config", "SYNTHETIC_PRIVATE_PATH"},
		{"--config", "SYNTHETIC_PRIVATE_PATH", "--", "server"},
		{"SYNTHETIC_PRIVATE_PATH"},
		{"--"},
		{"--", ""},
	} {
		t.Run(strings.Join(args, "_"), func(t *testing.T) {
			stdout := &writeBuffer{Buffer: &bytes.Buffer{}}
			stderr := &bytes.Buffer{}
			code := runWithIO(args, failOnRead{t}, stdout, stderr, nil, "test", context.Background())
			if code != 2 || stdout.Len() != 0 || stderr.Len() == 0 || strings.Contains(stderr.String(), "SYNTHETIC_PRIVATE_PATH") {
				t.Fatalf("unexpected invalid-command result: code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
			}
		})
	}
}

func TestParseSeparatesCommandWithoutShellInterpretation(t *testing.T) {
	options, command, separator, err := parseArgs([]string{
		"--config=policy.yaml", "--", "./mcp-server", "argument;$(not-a-command)", "", "--help", "--",
	})
	if err != nil || !separator || options.configPath != "policy.yaml" ||
		!reflect.DeepEqual(command, []string{"./mcp-server", "argument;$(not-a-command)", "", "--help", "--"}) {
		t.Fatal("CLI did not preserve the command argv")
	}
}

type failOnRead struct{ t *testing.T }

func (r failOnRead) Read([]byte) (int, error) {
	r.t.Fatal("standalone command read from stdin")
	return 0, io.EOF
}

func (failOnRead) Close() error { return nil }

type writeBuffer struct {
	*bytes.Buffer
}

func (*writeBuffer) Close() error { return nil }

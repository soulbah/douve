package policy

import (
	"encoding/base64"
	"errors"
	"slices"
	"strings"
	"testing"
)

func TestWindowsEnvironment(t *testing.T) {
	env, err := (*Config)(nil).Environment([]string{"Path=C:\\tools", "SystemRoot=C:\\Windows", "=C:=C:\\work", "SECRET=hidden"})
	if err != nil || !slices.Contains(env, "Path=C:\\tools") || !slices.Contains(env, "SystemRoot=C:\\Windows") || len(env) != 2 {
		t.Fatalf("unexpected environment: %v, %v", env, err)
	}

	if _, err := (*Config)(nil).Environment([]string{"Path=first", "PATH=second"}); !errors.Is(err, ErrConfig) {
		t.Fatalf("case-insensitive duplicate accepted: %v", err)
	}
}

func TestWindowsPrivacyEnvironmentNames(t *testing.T) {
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	if !PseudonymKeyConflicts("douve_pseudonym_key", "anything", nil) ||
		!PseudonymKeyConflicts("OTHER", key, []string{"douve_pseudonym_key=" + key}) {
		t.Fatal("case-insensitive key conflict not detected")
	}
	config, err := Load(strings.NewReader("version: 1\nupstream: {pass_env: [douve_pseudonym_key]}\nprivacy: {pseudonym_fields: [email]}\n"))
	if err == nil || config != nil {
		t.Fatal("case-insensitive forwarding of pseudonym key accepted")
	}
}

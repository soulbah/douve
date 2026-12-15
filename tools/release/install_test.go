package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

type archiveEntry struct {
	name, content, link string
	kind                byte
}

func installFixture(t *testing.T, target string, entries []archiveEntry) (string, string, string, []string) {
	t.Helper()
	dir := t.TempDir()
	script, err := filepath.Abs("../../install.sh")
	if err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{
		"curl": `#!/bin/sh
set -eu
output= url=
while [ "$#" -gt 0 ]; do
  case "$1" in
    -o) shift; output=$1 ;;
    https://*) url=$1 ;;
  esac
  shift
done
case "$url" in
  */releases/latest) printf '%s' "${LATEST_URL:-https://github.com/soulbah/douve/releases/tag/v2026.1215.1}" ;;
  */install.sh) cat "$INSTALLER" ;;
  */releases/download/*) cp "$FIXTURES/${url##*/}" "$output" ;;
  *) exit 1 ;;
esac
`,
		"uname": `#!/bin/sh
case "$1" in
  -s) printf '%s\n' "$FAKE_SYSTEM" ;;
  -m) printf '%s\n' "$FAKE_MACHINE" ;;
  *) exit 1 ;;
esac
`,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	archive := filepath.Join(dir, "douve_2026.1215.1_"+target+".tar.gz")
	writeArchive(t, archive, entries)
	env := append(os.Environ(), "PATH="+dir+string(os.PathListSeparator)+os.Getenv("PATH"),
		"FIXTURES="+dir, "INSTALLER="+script, "FAKE_SYSTEM=Linux", "FAKE_MACHINE=x86_64")
	return dir, script, archive, env
}

func writeArchive(t *testing.T, name string, entries []archiveEntry) {
	t.Helper()
	var data bytes.Buffer
	compressed := gzip.NewWriter(&data)
	tarball := tar.NewWriter(compressed)
	for _, entry := range entries {
		kind := entry.kind
		if kind == 0 {
			kind = tar.TypeReg
		}
		header := &tar.Header{Name: entry.name, Mode: 0o755, Typeflag: kind, Linkname: entry.link}
		if kind == tar.TypeReg {
			header.Size = int64(len(entry.content))
		}
		if err := tarball.WriteHeader(header); err != nil {
			t.Fatal(err)
		}
		if _, err := tarball.Write([]byte(entry.content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tarball.Close(); err != nil {
		t.Fatal(err)
	}
	if err := compressed.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, data.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data.Bytes())
	if err := os.WriteFile(filepath.Join(filepath.Dir(name), "SHA256SUMS"), []byte(fmt.Sprintf("%x  %s\n", sum, filepath.Base(name))), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestInstallerPlatforms(t *testing.T) {
	for _, platform := range []struct{ system, machine, target string }{
		{"Darwin", "arm64", "darwin_arm64"},
		{"Linux", "x86_64", "linux_amd64"},
		{"Linux", "aarch64", "linux_arm64"},
	} {
		t.Run(platform.target, func(t *testing.T) {
			dir, script, archive, env := installFixture(t, platform.target, []archiveEntry{{name: "douve", content: "synthetic executable"}})
			env = append(env, "FAKE_SYSTEM="+platform.system, "FAKE_MACHINE="+platform.machine)
			prefix := filepath.Join(dir, "prefix")
			cmd := exec.Command("sh", script, "--prefix", prefix)
			cmd.Env = env
			if output, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("install failed: %s", output)
			}
			binary, err := os.ReadFile(filepath.Join(prefix, "bin", "douve"))
			if err != nil || string(binary) != "synthetic executable" {
				t.Fatalf("incorrect binary: %v", err)
			}
			expected, _ := os.ReadFile(archive)
			got, err := os.ReadFile(filepath.Join(prefix, "share", "douve", filepath.Base(archive)))
			if err != nil || !bytes.Equal(got, expected) {
				t.Fatalf("incorrect retained archive: %v", err)
			}
		})
	}
}

func TestInstallerRejectsInvalidAssets(t *testing.T) {
	dir, script, archive, env := installFixture(t, "linux_amd64", []archiveEntry{{name: "douve", content: "original"}})
	prefix := filepath.Join(dir, "prefix")
	runInstall := func() ([]byte, error) {
		t.Helper()
		cmd := exec.Command("sh", script, "--prefix", prefix, "--version", "v2026.1215.1")
		cmd.Env = env
		return cmd.CombinedOutput()
	}
	if output, err := runInstall(); err != nil {
		t.Fatalf("initial install failed: %s", output)
	}
	assertFailure := func() {
		t.Helper()
		output, err := runInstall()
		if err == nil || strings.Contains(string(output), dir) {
			t.Fatalf("invalid asset accepted or path leaked: %s", output)
		}
		data, err := os.ReadFile(filepath.Join(prefix, "bin", "douve"))
		if err != nil || string(data) != "original" {
			t.Fatalf("existing binary changed: %v", err)
		}
	}
	if err := os.WriteFile(archive, []byte("tampered"), 0o600); err != nil {
		t.Fatal(err)
	}
	assertFailure()
	for _, entries := range [][]archiveEntry{
		nil, {{name: "other", content: "x"}}, {{name: "douve", content: "a"}, {name: "douve", content: "b"}},
		{{name: "douve", kind: tar.TypeSymlink, link: "target"}},
		{{name: "douve", kind: tar.TypeLink, link: "target"}},
	} {
		writeArchive(t, archive, entries)
		assertFailure()
	}
	writeArchive(t, archive, []archiveEntry{{name: "douve", content: "replacement"}})
	sums := filepath.Join(dir, "SHA256SUMS")
	valid, err := os.ReadFile(sums)
	if err != nil {
		t.Fatal(err)
	}
	for _, content := range []string{"", string(valid) + string(valid), "not-a-hash  " + filepath.Base(archive) + "\n", strings.TrimSpace(string(valid)) + " extra\n"} {
		if err := os.WriteFile(sums, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		assertFailure()
	}
	if err := os.Remove(sums); err != nil {
		t.Fatal(err)
	}
	assertFailure()
	writeArchive(t, archive, []archiveEntry{{name: "douve", content: "replacement"}})
	invalidPrefix := filepath.Join(dir, "not-a-directory")
	if err := os.WriteFile(invalidPrefix, []byte("fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sh", script, "--prefix", invalidPrefix, "--version", "v2026.1215.1")
	cmd.Env = env
	output, err := cmd.CombinedOutput()
	if err == nil || strings.Contains(string(output), dir) {
		t.Fatalf("invalid destination accepted or path leaked: %s", output)
	}
}

func TestInstallerRejectsBadInputsAndTruncatedStream(t *testing.T) {
	dir, script, _, env := installFixture(t, "linux_amd64", []archiveEntry{{name: "douve", content: "fixture"}})
	prefix := filepath.Join(dir, "prefix")
	for _, version := range []string{"v2026.229.1", "v2026.431.1", "v2026.1200.1", "v2026.1215.0", "v2026.01215.1", "../bad"} {
		cmd := exec.Command("sh", script, "--prefix", prefix, "--version", version)
		cmd.Env = env
		if err := cmd.Run(); err == nil {
			t.Fatalf("accepted version %q", version)
		}

	}
	for _, variable := range []string{"FAKE_MACHINE=unsupported", "LATEST_URL=https://example.invalid/tag/v2026.1215.1"} {
		cmd := exec.Command("sh", script, "--prefix", prefix)
		cmd.Env = append(env, variable)
		if err := cmd.Run(); err == nil {
			t.Fatalf("accepted %s", variable)
		}
	}
	data, err := os.ReadFile(script)
	if err != nil {
		t.Fatal(err)
	}
	for _, offset := range []int{0, 1, len(data) / 2, bytes.LastIndex(data, []byte(`main "$@"`))} {
		cmd := exec.Command("sh", "-s", "--", "--prefix", prefix)
		cmd.Env = env
		cmd.Stdin = bytes.NewReader(data[:offset])
		_ = cmd.Run()
		if _, err := os.Stat(prefix); !os.IsNotExist(err) {
			t.Fatal("truncated stream installed files")
		}
	}
}

func TestInstallerRealArchive(t *testing.T) {
	source := os.Getenv("DOUVE_TEST_ARCHIVES")
	if source == "" {
		t.Skip("real archives not supplied")
	}
	target := runtime.GOOS + "_" + runtime.GOARCH
	machine := runtime.GOARCH
	if machine == "amd64" {
		machine = "x86_64"
	}
	system := map[string]string{"darwin": "Darwin", "linux": "Linux"}[runtime.GOOS]
	if system == "" {
		t.Skip("unsupported host")
	}
	dir, script, archive, env := installFixture(t, target, nil)
	for _, name := range []string{filepath.Base(archive), "SHA256SUMS"} {
		data, err := os.ReadFile(filepath.Join(source, name))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	env = append(env, "FAKE_SYSTEM="+system, "FAKE_MACHINE="+machine)
	prefix := filepath.Join(dir, "prefix")
	install := func() error {
		cmd := exec.Command("sh", script, "--prefix", prefix, "--version", "v2026.1215.1")
		cmd.Env = env
		return cmd.Run()
	}
	if err := install(); err != nil {
		t.Fatal(err)
	}
	binary := filepath.Join(prefix, "bin", "douve")
	version, err := exec.Command(binary, "--version").Output()
	if err != nil || strings.TrimSpace(string(version)) != "douve 2026.1215.1" {
		t.Fatalf("incorrect installed version: %s (%v)", version, err)
	}
	original, err := os.ReadFile(binary)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(archive, []byte("tampered"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := install(); err == nil {
		t.Fatal("tampered archive accepted")
	}
	current, err := os.ReadFile(binary)
	if err != nil || !bytes.Equal(current, original) {
		t.Fatalf("existing binary changed: %v", err)
	}
}

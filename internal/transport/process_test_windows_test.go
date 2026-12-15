package transport

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

func ignoreTermination() {}

func processGone(pid int) error {
	handle, err := windows.OpenProcess(windows.SYNCHRONIZE, false, uint32(pid))
	if errors.Is(err, windows.ERROR_INVALID_PARAMETER) {
		return nil
	}
	if err != nil {
		return err
	}
	defer windows.CloseHandle(handle)
	state, err := windows.WaitForSingleObject(handle, 0)
	if err != nil {
		return err
	}
	if state != windows.WAIT_OBJECT_0 {
		return errors.New("process is still running")
	}
	return nil
}

func TestWindowsStartFailureCanRetry(t *testing.T) {
	tr := childCommand(t, "env")
	executable := tr.Path
	tr.Path = filepath.Join(t.TempDir(), "missing.exe")
	if _, err := tr.Connect(context.Background()); !errors.Is(err, ErrProcess) {
		t.Fatalf("unexpected start error: %v", err)
	}
	tr.Path = executable
	conn, err := tr.Connect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Read(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestWindowsEnvironmentAndExecutableResolution(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.exe")
	if err := os.WriteFile(path, []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}

	env, search, err := childEnv([]string{"Path=" + dir, "SystemRoot=C:\\Windows"})
	if err != nil || search != dir || len(env) != 3 {
		t.Fatalf("unexpected environment: %v %v", env, err)
	}
	resolved, err := resolveExecutable("server", search)
	if err != nil || resolved != path {
		t.Fatalf("unexpected executable: %q, %v", resolved, err)
	}
	if resolved, err := resolveExecutable(filepath.Join(dir, "server"), ""); err != nil || resolved != path {
		t.Fatalf("unexpected explicit executable: %q, %v", resolved, err)
	}
	if _, _, err := childEnv([]string{"Path=first", "PATH=second"}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("case-insensitive duplicate accepted: %v", err)
	}
	if _, err := resolveExecutable("server", "."); err == nil {
		t.Fatal("relative PATH entry accepted")
	}
}

func TestWindowsBearerEnvironmentNames(t *testing.T) {
	value, err := BearerFromEnvironment("TOKEN", []string{"Token=synthetic"})
	if err != nil || value != "synthetic" {
		t.Fatalf("case-insensitive token lookup failed: %v", err)
	}
	if _, err := BearerFromEnvironment("TOKEN", []string{"Token=one", "TOKEN=two"}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("case-insensitive duplicate token accepted: %v", err)
	}
}

package transport

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Command is a single-use client transport. Its fields are trusted host
// configuration and must never be populated from an MCP request.
type Command struct {
	Lifetime context.Context
	Path     string
	Args     []string
	// Env contains explicit NAME=value entries; other process variables are not inherited.
	Env    []string
	Limits Limits
	Grace  time.Duration

	mu   sync.Mutex
	used bool
}

const MaxGrace = 30 * time.Second

func (t *Command) Connect(ctx context.Context) (mcp.Connection, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.used || t.Lifetime == nil || t.Path == "" || strings.ContainsRune(t.Path, 0) || !t.Limits.valid() || t.Grace <= 0 || t.Grace > MaxGrace {
		return nil, ErrInvalidConfig
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := t.Lifetime.Err(); err != nil {
		return nil, err
	}
	for _, arg := range t.Args {
		if strings.ContainsRune(arg, 0) {
			return nil, ErrInvalidConfig
		}
	}
	env, path, err := childEnv(t.Env)
	if err != nil {
		return nil, err
	}
	executable, err := resolveExecutable(t.Path, path)
	if err != nil {
		return nil, ErrProcess
	}
	cmd := exec.Command(executable, t.Args...)
	cmd.Env = env
	cmd.WaitDelay = t.Grace
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	stderr, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		return nil, ErrProcess
	}
	cmd.Stderr = stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		_ = stderr.Close()
		return nil, ErrProcess
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		_ = stdin.Close()
		_ = stderr.Close()
		return nil, ErrProcess
	}
	if err := cmd.Start(); err != nil {
		_ = stdin.Close()
		_ = stdout.Close()
		_ = stderr.Close()
		return nil, ErrProcess
	}
	_ = stderr.Close()
	t.used = true
	p := &process{cmd: cmd, stdin: stdin, stdout: stdout, grace: t.Grace}
	conn := newConnection(stdout, stdin, t.Limits, p.close)
	lifetime := t.Lifetime
	go func() {
		select {
		case <-lifetime.Done():
			_ = conn.Close()
		case <-conn.closed:
		}
	}()
	if err := ctx.Err(); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}

func childEnv(values []string) ([]string, string, error) {
	path := "/usr/bin:/bin"
	lang := "C"
	seen := make(map[string]bool)
	var extra []string
	for _, entry := range values {
		name, value, ok := strings.Cut(entry, "=")
		if !ok || !validEnvName(name) || seen[name] || strings.ContainsRune(value, 0) {
			return nil, "", ErrInvalidConfig
		}
		seen[name] = true
		switch name {
		case "PATH":
			path = value
		case "LANG":
			lang = value
		default:
			extra = append(extra, entry)
		}
	}
	env := []string{"PATH=" + path, "LANG=" + lang}
	return append(env, extra...), path, nil
}

func validEnvName(name string) bool {
	if name == "" {
		return false
	}
	for i, r := range name {
		if r == '_' || r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || i > 0 && r >= '0' && r <= '9' {
			continue
		}
		return false
	}
	return true
}

func resolveExecutable(name, path string) (string, error) {
	if strings.ContainsRune(name, '/') {
		return name, nil
	}
	for _, dir := range filepath.SplitList(path) {
		if !filepath.IsAbs(dir) {
			continue
		}
		candidate := filepath.Join(dir, name)
		info, err := os.Stat(candidate)
		if err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0111 != 0 {
			return candidate, nil
		}
	}
	return "", ErrProcess
}

type process struct {
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	stdout io.ReadCloser
	grace  time.Duration
}

func (p *process) close() error {
	stdinErr := p.stdin.Close()
	// Keep the direct child unreaped until after group cleanup so its process
	// group ID cannot be reused for an unrelated process.
	time.Sleep(p.grace)
	termErr := syscall.Kill(-p.cmd.Process.Pid, syscall.SIGTERM)
	time.Sleep(p.grace)
	killErr := syscall.Kill(-p.cmd.Process.Pid, syscall.SIGKILL)
	done := make(chan error, 1)
	go func() { done <- p.cmd.Wait() }()
	timer := time.NewTimer(p.grace)
	defer timer.Stop()
	var waitErr error
	select {
	case waitErr = <-done:
	case <-timer.C:
		_ = p.stdout.Close()
		return ErrProcess
	}
	_ = p.stdout.Close()
	if stdinErr != nil || !acceptableSignalError(termErr) || !acceptableSignalError(killErr) {
		return ErrProcess
	}
	// On macOS, signaling a group containing only an exited child can return
	// EPERM. After reaping, a non-mutating probe must confirm the group is gone.
	if (errors.Is(termErr, syscall.EPERM) || errors.Is(killErr, syscall.EPERM)) &&
		!errors.Is(syscall.Kill(-p.cmd.Process.Pid, 0), syscall.ESRCH) {
		return ErrProcess
	}
	if waitErr != nil {
		var exit *exec.ExitError
		if !errors.As(waitErr, &exit) {
			return ErrProcess
		}
		status, ok := exit.Sys().(syscall.WaitStatus)
		if !ok || !status.Signaled() || (status.Signal() != syscall.SIGTERM && status.Signal() != syscall.SIGKILL) {
			return ErrProcess
		}
	}
	return nil
}

func acceptableSignalError(err error) bool {
	return err == nil || errors.Is(err, syscall.ESRCH) || errors.Is(err, syscall.EPERM)
}

package transport

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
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
	p, err := startProcess(executable, t.Args, env, t.Grace)
	if err != nil {
		return nil, ErrProcess
	}
	t.used = true
	conn := newConnection(p.stdout, p.stdin, t.Limits, p.close)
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
	if runtime.GOOS == "windows" {
		path = ""
	}
	lang := "C"
	seen := make(map[string]bool)
	var extra []string
	for _, entry := range values {
		name, value, ok := strings.Cut(entry, "=")
		key := name
		if runtime.GOOS == "windows" {
			key = strings.ToUpper(name)
		}
		if !ok || !validEnvName(name) || seen[key] || strings.ContainsRune(value, 0) {
			return nil, "", ErrInvalidConfig
		}
		seen[key] = true
		switch key {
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
	if strings.ContainsRune(name, '/') || runtime.GOOS == "windows" && (strings.ContainsRune(name, '\\') || filepath.VolumeName(name) != "") {
		if runtime.GOOS == "windows" && filepath.Ext(name) == "" {
			if info, err := os.Stat(name + ".exe"); err == nil && info.Mode().IsRegular() {
				return name + ".exe", nil
			}
		}
		return name, nil
	}
	for _, dir := range filepath.SplitList(path) {
		if !filepath.IsAbs(dir) {
			continue
		}
		candidates := []string{name}
		if runtime.GOOS == "windows" && filepath.Ext(name) == "" {
			candidates = append(candidates, name+".exe")
		}
		for _, candidate := range candidates {
			candidate = filepath.Join(dir, candidate)
			info, err := os.Stat(candidate)
			if err == nil && info.Mode().IsRegular() && (runtime.GOOS == "windows" || info.Mode().Perm()&0111 != 0) {
				return candidate, nil
			}
		}
	}
	return "", ErrProcess
}
